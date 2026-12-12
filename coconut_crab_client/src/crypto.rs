use std::{
    borrow::Cow,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    str,
};

use anyhow::{Context, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use coconut_crab_lib::file::write_to_file;
#[cfg(all(unix, not(target_vendor = "apple")))]
use nix::unistd::{PathconfVar, pathconf};
use purecrypto::{rng::OsRng, rsa::BoxedRsaPublicKey};
use rind::{aead, rand};
use tracing::{debug, error};

const FALLBACK_FILENAME_LIMIT: usize = 255;

#[cfg(windows)]
const FILENAME_LIMIT_UNIT: &str = "UTF-16 code units";
#[cfg(not(windows))]
const FILENAME_LIMIT_UNIT: &str = "bytes";

#[cfg(windows)]
fn filename_len(name: &str) -> usize {
    name.encode_utf16().count()
}

#[cfg(not(windows))]
const fn filename_len(name: &str) -> usize {
    name.len()
}

#[cfg(any(windows, target_vendor = "apple"))]
fn max_filename_len(_source: &Path) -> usize {
    FALLBACK_FILENAME_LIMIT
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn max_filename_len(source: &Path) -> usize {
    let parent = source
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    pathconf(parent, PathconfVar::NAME_MAX)
        .ok()
        .flatten()
        .and_then(|limit| usize::try_from(limit).ok())
        .filter(|limit| *limit > 0)
        .unwrap_or(FALLBACK_FILENAME_LIMIT)
}

#[cfg(not(any(unix, windows, target_vendor = "apple")))]
fn max_filename_len(_source: &Path) -> usize {
    FALLBACK_FILENAME_LIMIT
}

pub(crate) fn generate_sym_key() -> anyhow::Result<[u8; 32]> {
    let mut key = [0u8; 32];
    rand::fill(&mut key).map_err(|error| anyhow!("system random source failed: {error}"))?;
    debug!("Generated symmetric key");
    Ok(key)
}

pub(crate) fn encrypted_file_path(
    source: &Path,
    nonce: &[u8; 24],
    extension: &str,
) -> anyhow::Result<PathBuf> {
    let file_name = source
        .file_name()
        .map_or(Cow::Borrowed(""), |file_name| file_name.to_string_lossy());

    let mut nonce_b64 = [0_u8; 32];
    let nonce_len = URL_SAFE_NO_PAD
        .encode_slice(nonce, &mut nonce_b64)
        .map_err(|error| anyhow!("failed to encode nonce: {error}"))?;
    let nonce_str =
        str::from_utf8(&nonce_b64[..nonce_len]).expect("base64 output is always valid UTF-8");

    let mut encrypted_name =
        String::with_capacity(file_name.len() + 1 + nonce_str.len() + 1 + extension.len());
    encrypted_name.push_str(file_name.as_ref());
    encrypted_name.push('.');
    encrypted_name.push_str(nonce_str);
    encrypted_name.push('.');
    encrypted_name.push_str(extension);

    let name_len = filename_len(&encrypted_name);
    let limit = max_filename_len(source);
    if name_len > limit {
        bail!(
            "encrypted file name is {name_len} {FILENAME_LIMIT_UNIT}; it exceeds the {limit}-{FILENAME_LIMIT_UNIT} filesystem limit"
        );
    }

    let mut path = source.to_path_buf();
    path.set_file_name(&encrypted_name);
    Ok(path)
}

pub(crate) fn parse_encrypted_file_name(
    file_name: &str,
    expected_ext: &str,
) -> Option<(String, [u8; 24])> {
    let mut parts = file_name.rsplitn(3, '.');
    let extension = parts.next()?;
    let nonce_str = parts.next()?;
    let original = parts.next()?;
    if extension != expected_ext {
        return None;
    }
    let nonce: [u8; 24] = URL_SAFE_NO_PAD.decode(nonce_str).ok()?.try_into().ok()?;
    Some((original.to_owned(), nonce))
}

pub(crate) fn aead_encrypt_file(
    source_file_path: &Path,
    key: &[u8; 32],
    aad: &[u8],
    max_file_bytes: u64,
    extension: &str,
) -> anyhow::Result<(PathBuf, [u8; 24])> {
    let cipher = aead::RandomizedNonceKey::new(key);
    let mut source = File::open(source_file_path)
        .with_context(|| format!("failed to open file {}", source_file_path.display()))?;
    let source_len = source
        .metadata()
        .with_context(|| format!("failed to read metadata of {}", source_file_path.display()))?
        .len();
    if source_len > max_file_bytes {
        bail!(
            "file size {source_len} exceeds in-memory encryption limit {max_file_bytes}; skipping"
        );
    }
    let mut data = Vec::with_capacity(usize::try_from(source_len).unwrap_or(0));
    source
        .read_to_end(&mut data)
        .with_context(|| format!("failed to read file {}", source_file_path.display()))?;
    let nonce = cipher
        .seal_in_place_append_tag(aad, &mut data)
        .map_err(|error| anyhow!("failed to encrypt file: {error}"))?;
    let nonce: [u8; 24] = nonce
        .as_ref()
        .try_into()
        .map_err(|_| anyhow!("unexpected XChaCha20-Poly1305 nonce length"))?;
    let destination_file_path = encrypted_file_path(source_file_path, &nonce, extension)?;
    write_to_file(&data, &destination_file_path)
        .with_context(|| format!("failed to write file {}", destination_file_path.display()))?;
    Ok((destination_file_path, nonce))
}

pub(crate) fn aead_decrypt_file(
    source_file_path: &Path,
    destination_file_path: &Path,
    key: &[u8; 32],
    full_nonce_bytes: &[u8; 24],
    aad: &[u8],
    max_file_bytes: u64,
) -> anyhow::Result<()> {
    let cipher = aead::RandomizedNonceKey::new(key);
    let mut source = File::open(source_file_path)
        .with_context(|| format!("failed to open file {}", source_file_path.display()))?;
    let source_len = source
        .metadata()
        .with_context(|| format!("failed to read metadata of {}", source_file_path.display()))?
        .len();
    if source_len > max_file_bytes.saturating_add(16) {
        bail!("encrypted file size {source_len} exceeds in-memory decryption limit; skipping");
    }
    let mut data = Vec::with_capacity(usize::try_from(source_len).unwrap_or(0));
    source
        .read_to_end(&mut data)
        .with_context(|| format!("failed to read file {}", source_file_path.display()))?;
    if data.len() < 16 {
        bail!("encrypted file shorter than Poly1305 tag");
    }
    let plaintext = cipher
        .open_in_place(aead::RandomNonce::from(*full_nonce_bytes), aad, &mut data)
        .map_err(|_| anyhow!("XChaCha20-Poly1305 authentication failed"))?;
    write_to_file(plaintext, destination_file_path)
        .with_context(|| format!("failed to write file {}", destination_file_path.display()))?;
    Ok(())
}

pub(crate) fn encrypt_string(
    source: &str,
    key: &[u8; 32],
    aad: &[u8],
) -> anyhow::Result<(Vec<u8>, [u8; 16], [u8; 24])> {
    let mut source_data = source.as_bytes().to_vec();
    let cipher = aead::RandomizedNonceKey::new(key);
    let nonce = cipher
        .seal_in_place_append_tag(aad, &mut source_data)
        .map_err(|error| anyhow!("failed to encrypt string: {error}"))?;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&source_data[source_data.len() - 16..]);
    source_data.truncate(source_data.len() - 16);
    let nonce: [u8; 24] = nonce
        .as_ref()
        .try_into()
        .map_err(|_| anyhow!("unexpected XChaCha20-Poly1305 nonce length"))?;
    debug!(bytes = source_data.len(), "String encrypted");
    Ok((source_data, tag, nonce))
}

pub(crate) fn decrypt_string(
    ciphertext: &[u8],
    key: &[u8; 32],
    full_nonce_bytes: &[u8; 24],
    tag: &[u8; 16],
    aad: &[u8],
) -> Option<String> {
    let mut source_data = ciphertext.to_vec();
    source_data.extend_from_slice(tag);
    aead::RandomizedNonceKey::new(key)
        .open_in_place(
            aead::RandomNonce::from(*full_nonce_bytes),
            aad,
            &mut source_data,
        )
        .ok()?;
    source_data.truncate(source_data.len() - 16);
    match String::from_utf8(source_data) {
        Ok(string) => {
            debug!(chars = string.len(), "Successfully decoded bytes to string");
            Some(string)
        }
        Err(error) => {
            error!(error = ?error, "Failed to decode bytes to string");
            None
        }
    }
}

pub(crate) fn encrypt_sym_key(
    asym_pub_key: &BoxedRsaPublicKey,
    sym_key: &[u8; 32],
) -> anyhow::Result<Vec<u8>> {
    let mut rng = OsRng;
    asym_pub_key
        .encrypt_pkcs1v15(sym_key, &mut rng)
        .context("failed to encrypt symmetric key")
}

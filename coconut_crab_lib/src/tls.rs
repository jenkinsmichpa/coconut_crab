use std::sync::Arc;

use rind::{
    rand,
    rsa::{
        KeyPair as RsaKeyPair, PublicKey as RsaPublicKey, SigningAlgorithm, VerificationAlgorithm,
        sign, verify,
    },
};
use rind_rustls::{cipher_suite, kx_group};
use rustls::{
    SignatureAlgorithm, SignatureScheme,
    crypto::{
        CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms,
    },
    pki_types::{
        AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
        SubjectPublicKeyInfoDer, alg_id,
    },
    sign::{Signer, SigningKey},
};
use tracing::debug;

pub fn install() {
    if provider().install_default().is_err() {
        debug!("rustls default provider already installed; keeping the existing provider");
    }
}

#[must_use]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
        signature_verification_algorithms: RSA_SHA256_ALGORITHMS,
        secure_random: &Rng,
        key_provider: &RsaKeyProvider,
    }
}

#[derive(Debug)]
struct Rng;

impl SecureRandom for Rng {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        rand::fill(bytes).map_err(|_| GetRandomFailed)
    }
}

#[derive(Debug)]
struct RsaVerify {
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
    algorithm: &'static VerificationAlgorithm,
}

impl SignatureVerificationAlgorithm for RsaVerify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        RsaPublicKey::new(public_key)
            .and_then(|key| key.verify(self.algorithm, message, signature))
            .map_err(|_| InvalidSignature)
    }
}

static RSA_PSS_SHA256: RsaVerify = RsaVerify {
    public_key_alg_id: alg_id::RSA_ENCRYPTION,
    signature_alg_id: alg_id::RSA_PSS_SHA256,
    algorithm: &verify::PSS_SHA256,
};

static RSA_PKCS1_SHA256: RsaVerify = RsaVerify {
    public_key_alg_id: alg_id::RSA_ENCRYPTION,
    signature_alg_id: alg_id::RSA_PKCS1_SHA256,
    algorithm: &verify::PKCS1_SHA256,
};

static RSA_PKCS1_SHA256_ABSENT_PARAMS: RsaVerify = RsaVerify {
    public_key_alg_id: alg_id::RSA_ENCRYPTION,
    signature_alg_id: AlgorithmIdentifier::from_slice(&[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ]),
    algorithm: &verify::PKCS1_SHA256,
};

static RSA_SHA256_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &RSA_PSS_SHA256,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA256_ABSENT_PARAMS,
    ],
    mapping: &[
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[&RSA_PKCS1_SHA256, &RSA_PKCS1_SHA256_ABSENT_PARAMS],
        ),
    ],
};

static RSA_SCHEMES: [(SignatureScheme, &SigningAlgorithm); 2] = [
    (SignatureScheme::RSA_PSS_SHA256, &sign::PSS_SHA256),
    (SignatureScheme::RSA_PKCS1_SHA256, &sign::PKCS1_SHA256),
];

struct RsaSigner {
    key: Arc<RsaKeyPair>,
    scheme: SignatureScheme,
    algorithm: &'static SigningAlgorithm,
}

impl std::fmt::Debug for RsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaSigner").finish_non_exhaustive()
    }
}

impl Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.key
            .sign(self.algorithm, message)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|err| rustls::Error::General(format!("signing failed: {err}")))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

struct RsaSigningKey(Arc<RsaKeyPair>);

impl std::fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaSigningKey").finish_non_exhaustive()
    }
}

impl SigningKey for RsaSigningKey {
    fn choose_scheme(&self, schemes: &[SignatureScheme]) -> Option<Box<dyn Signer + 'static>> {
        let (scheme, algorithm) = RSA_SCHEMES
            .into_iter()
            .find(|(scheme, _)| schemes.contains(scheme))?;
        Some(Box::new(RsaSigner {
            key: Arc::clone(&self.0),
            scheme,
            algorithm,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'static>> {
        Some(SubjectPublicKeyInfoDer::from(
            self.0.public_key().to_spki().as_ref().to_vec(),
        ))
    }
}

#[derive(Debug)]
struct RsaKeyProvider;

impl KeyProvider for RsaKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        let key = match key_der {
            PrivateKeyDer::Pkcs1(pkcs1) => RsaKeyPair::from_pkcs1(pkcs1.secret_pkcs1_der()),
            PrivateKeyDer::Pkcs8(pkcs8) => RsaKeyPair::from_pkcs8(pkcs8.secret_pkcs8_der()),
            _ => {
                return Err(rustls::Error::General(
                    "not an RSA key encoding".to_string(),
                ));
            }
        }
        .map_err(|err| rustls::Error::General(format!("RSA key: {err}")))?;
        if key.public_key().modulus_bits() < 2048 {
            return Err(rustls::Error::General("RSA key is too small".to_string()));
        }
        Ok(Arc::new(RsaSigningKey(Arc::new(key))))
    }
}

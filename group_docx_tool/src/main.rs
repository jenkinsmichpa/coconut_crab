use std::{fmt::Write as _, fs, process::ExitCode};

use anyhow::{Context, bail};
use docx_rs::{DocumentChild, Docx, Paragraph, Run, read_docx};
use hex::encode;
use rand::{SeedableRng, rngs::SmallRng, seq::IndexedRandom};
use rind::hmac;

mod config;

const KEY_WORD_COUNT: usize = 16;
const HASH_HEX_LEN: usize = 64;

const WORDLIST: &str = include_str!("../assets/words_alpha_4_8.txt");

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    let words = load_wordlist()?;
    let mut rng_cheap = SmallRng::from_rng(&mut rand::rng());

    for group in config::GROUPS {
        let file_name = format!("Group {group} Important Document.docx");
        let hash = group_hash(group);
        if fs::metadata(&file_name).is_ok() {
            verify_docx(&file_name, &hash)?;
        } else {
            create_docx(&file_name, &hash, &words, &mut rng_cheap)?;
        }
    }
    Ok(())
}

fn load_wordlist() -> anyhow::Result<Vec<String>> {
    let words: Vec<String> = WORDLIST
        .lines()
        .map(str::trim)
        .filter(|word| word.len() >= config::MIN_WORD_SIZE && word.len() <= config::MAX_WORD_SIZE)
        .map(str::to_string)
        .collect();
    if words.len() < KEY_WORD_COUNT {
        bail!("vendored wordlist is too small to sample keys");
    }
    Ok(words)
}

fn group_hash(group: u8) -> String {
    let key = hmac::Key::new(&hmac::HMAC_SHA256, config::SECRET);
    let tag = hmac::sign(&key, &[group]);
    encode(tag.as_ref())
}

fn docx_text(file_name: &str) -> anyhow::Result<String> {
    let data = fs::read(file_name).context("failed to read DOCX file")?;
    let docx = read_docx(&data).context("failed to parse DOCX file")?;
    Ok(docx
        .document
        .children
        .iter()
        .filter_map(|child| match child {
            DocumentChild::Paragraph(paragraph) => Some(paragraph.raw_text()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

fn verify_docx(file_name: &str, hash: &str) -> anyhow::Result<()> {
    println!("File '{file_name}' already exists. Checking file...");
    let file_text = docx_text(file_name)?;
    let file_words: Vec<&str> = file_text.split_whitespace().collect();

    let Some(random_words) = file_words.get(0..KEY_WORD_COUNT) else {
        bail!("File {file_name} does not match {hash} (unable to parse random word key)");
    };
    let Some(hash_words) = file_words.get(KEY_WORD_COUNT..) else {
        bail!("File {file_name} does not match {hash} (unable to parse encoding words)");
    };
    if hash_words.len() != HASH_HEX_LEN {
        bail!(
            "File {file_name} does not match {hash} (expected {HASH_HEX_LEN} encoding words, found {})",
            hash_words.len()
        );
    }

    let mut word_hash = String::with_capacity(hash.len());
    for hash_word in hash_words {
        let Some(index) = random_words.iter().position(|word| word == hash_word) else {
            bail!("File {file_name} does not match {hash} (unable to decode word: {hash_word})");
        };
        let _ = write!(word_hash, "{index:x}");
    }
    if hash != word_hash {
        bail!("File {file_name} does not match {hash} ({word_hash})");
    }
    println!("✅ File {file_name} matches {hash}");
    Ok(())
}

fn create_docx(
    file_name: &str,
    hash: &str,
    words: &[String],
    rng: &mut SmallRng,
) -> anyhow::Result<()> {
    println!("File '{file_name}' not found. Creating file...");
    let random_words: Vec<&str> = words
        .sample(rng, KEY_WORD_COUNT)
        .map(String::as_str)
        .collect();
    debug_assert_eq!(random_words.len(), KEY_WORD_COUNT);

    let mut file_content = random_words.join(" ");
    for hex_char in hash.chars() {
        let digit = usize::try_from(
            hex_char
                .to_digit(16)
                .with_context(|| format!("failed to parse hex char: {hex_char}"))?,
        )
        .unwrap_or(0);
        let word = random_words
            .get(digit)
            .context("failed to encode in random word")?;
        file_content.push(' ');
        file_content.push_str(word);
    }

    let docx =
        Docx::new().add_paragraph(Paragraph::new().add_run(Run::new().add_text(file_content)));
    docx.pack(fs::File::create(file_name).context("failed to create DOCX file")?)
        .context("failed to write to file")?;
    Ok(())
}

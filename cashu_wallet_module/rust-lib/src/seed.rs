//! Where the wallet's coins come from: a seed (NUT-13). Every coin's secret and blinding factor
//! is derived from it at `m/129372'/0'/{keyset}'/{counter}'/{0,1}`, so the coins can be found
//! again at the mints (NUT-09) from the seed alone.
//!
//! The seed has a source. Today that is a 12-word BIP39 phrase made on this computer, shown to
//! the user once to write down. The seam for other sources (a Keycard, a Logos keystore module)
//! is [`SeedSource`]: such a source hands the wallet its 64 bytes when asked and keeps the words
//! itself; the wallet keeps only the bytes it derives from and the name of the source.
//!
//! The seed is kept in the wallet file, which is private to the user (0600, directory 0700) but
//! not encrypted. Encrypting the file at rest is a follow-up.

use std::str::FromStr;

use bip39::{Language, Mnemonic};
use cashu::nuts::{Id, SecretKey};
use cashu::secret::Secret;
use serde::{Deserialize, Serialize};

/// Where a wallet's seed comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeedSource {
    /// A BIP39 phrase made here; the user writes it down.
    Phrase,
    /// A phrase the user typed in to restore a wallet.
    Restored,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeedInfo {
    pub source: SeedSource,
    /// The phrase, for a source that is a phrase. A device-backed source keeps it elsewhere.
    pub words: Option<String>,
    /// The 64 bytes coins are derived from (BIP39 seed, empty passphrase), hex.
    pub seed: String,
    pub created_at: u64,
    /// The user said they wrote the phrase down (or restored from it).
    pub confirmed: bool,
}

/// Never the words or the seed in debug output (S11).
impl std::fmt::Debug for SeedInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedInfo").field("source", &self.source).field("created_at", &self.created_at).field("confirmed", &self.confirmed).finish_non_exhaustive()
    }
}

impl SeedInfo {
    /// A new 12-word phrase from the system's randomness.
    pub fn generate(now: u64) -> Result<SeedInfo, String> {
        let mut entropy = [0u8; 16];
        getrandom::fill(&mut entropy).map_err(|e| e.to_string())?;
        let m = Mnemonic::from_entropy_in(Language::English, &entropy).map_err(|e| e.to_string())?;
        Ok(SeedInfo::of(&m, SeedSource::Phrase, now, false))
    }

    /// The seed of words the user typed: spaces, case and line breaks don't matter, the
    /// checksum does.
    pub fn from_words(words: &str, now: u64) -> Result<SeedInfo, String> {
        let m = parse(words)?;
        Ok(SeedInfo::of(&m, SeedSource::Restored, now, true))
    }

    fn of(m: &Mnemonic, source: SeedSource, now: u64, confirmed: bool) -> SeedInfo {
        SeedInfo { source, words: Some(m.to_string()), seed: hex::encode(m.to_seed("")), created_at: now, confirmed }
    }

    /// A short id of the seed (not secret: a hash of it), written on outputs so a counter is only
    /// ever given back to the seed it came from.
    pub fn fingerprint(&self) -> String {
        use sha2::Digest;
        let d = sha2::Sha256::digest(format!("cashu-wallet seed id {}", self.seed).as_bytes());
        hex::encode(&d[..8])
    }

    pub fn bytes(&self) -> Result<[u8; 64], String> {
        let v = hex::decode(&self.seed).map_err(|e| e.to_string())?;
        v.try_into().map_err(|_| "the wallet seed is damaged".to_string())
    }
}

pub fn parse(words: &str) -> Result<Mnemonic, String> {
    let norm = words.split_whitespace().map(|w| w.to_lowercase()).collect::<Vec<_>>().join(" ");
    let n = norm.split(' ').filter(|w| !w.is_empty()).count();
    if ![12, 15, 18, 21, 24].contains(&n) {
        return Err(format!("a recovery phrase has 12 (or 24) words; this has {n}"));
    }
    Mnemonic::from_str(&norm).map_err(|e| match e {
        bip39::Error::UnknownWord(i) => format!("word {} is not a recovery-phrase word", i + 1),
        bip39::Error::InvalidChecksum => "the words don't fit together (a word is wrong or in the wrong place)".to_string(),
        e => e.to_string(),
    })
}

/// The secret and blinding factor of coin `counter` in `keyset` (NUT-13).
pub fn derive(seed: &[u8; 64], keyset: Id, counter: u32) -> Result<(Secret, SecretKey), String> {
    let secret = Secret::from_seed(seed, keyset, counter).map_err(|e| e.to_string())?;
    let r = SecretKey::from_seed(seed, keyset, counter).map_err(|e| e.to_string())?;
    Ok((secret, r))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str = "half depart obvious quality work element tank gorilla view sugar picture humble";

    /// NUT-13's own test vectors.
    #[test]
    fn nut13_vectors() {
        let s = SeedInfo::from_words(WORDS, 0).unwrap().bytes().unwrap();
        let id = Id::from_str("009a1f293253e41e").unwrap();
        let secrets = [
            "485875df74771877439ac06339e284c3acfcd9be7abf3bc20b516faeadfe77ae",
            "8f2b39e8e594a4056eb1e6dbb4b0c38ef13b1b2c751f64f810ec04ee35b77270",
            "bc628c79accd2364fd31511216a0fab62afd4a18ff77a20deded7b858c9860c8",
            "59284fd1650ea9fa17db2b3acf59ecd0f2d52ec3261dd4152785813ff27a33bf",
            "576c23393a8b31cc8da6688d9c9a96394ec74b40fdaf1f693a6bb84284334ea0",
        ];
        let rs = [
            "ad00d431add9c673e843d4c2bf9a778a5f402b985b8da2d5550bf39cda41d679",
            "967d5232515e10b81ff226ecf5a9e2e2aff92d66ebc3edf0987eb56357fd6248",
            "b20f47bb6ae083659f3aa986bfa0435c55c6d93f687d51a01f26862d9b9a4899",
            "fb5fca398eb0b1deb955a2988b5ac77d32956155f1c002a373535211a2dfdc29",
            "5f09bfbfe27c439a597719321e061e2e40aad4a36768bb2bcc3de547c9644bf9",
        ];
        for i in 0..5 {
            let (secret, r) = derive(&s, id, i as u32).unwrap();
            assert_eq!(secret.to_string(), secrets[i]);
            assert_eq!(r.to_secret_hex(), rs[i]);
        }
    }

    /// keyset_id_int for a version-2 (33-byte) keyset id: the derivation must not fail and must
    /// differ from another keyset's.
    #[test]
    fn v2_keyset_ids_derive() {
        let s = SeedInfo::from_words(WORDS, 0).unwrap().bytes().unwrap();
        let a = Id::from_str("01adc013fa9d85171586660abab27579888611659d357bc86bc09cb26eee8bc035").unwrap();
        let b = Id::from_str("009a1f293253e41e").unwrap();
        assert_ne!(derive(&s, a, 0).unwrap().0, derive(&s, b, 0).unwrap().0);
    }

    #[test]
    fn phrases() {
        let g = SeedInfo::generate(1).unwrap();
        let words = g.words.clone().unwrap();
        assert_eq!(words.split(' ').count(), 12);
        assert!(!g.confirmed);
        // the same words, typed sloppily, give the same seed
        let typed = format!("  {}\n", words.to_uppercase().replace(' ', "   "));
        assert_eq!(SeedInfo::from_words(&typed, 2).unwrap().seed, g.seed);
        assert!(parse("half depart obvious").unwrap_err().contains("12"));
        let wrong = WORDS.replace("humble", "picture");
        assert!(parse(&wrong).is_err());
        assert!(parse(&WORDS.replace("half", "halff")).unwrap_err().contains("word 1"));
    }
}

//! Encryption at rest and the on-disk store format.
//!
//! store.json:
//!   { "v": 1 or 2, "salt": "<hex>", "kdf": { "N", "r", "p" },
//!     "ct": "<base64 iv(12) || ciphertext || tag(16)>" }
//!
//! Sealed with ChaCha20-Poly1305 (RFC 8439) after scrypt(passphrase, salt).
//! Version 1 is compatible with the original TypeScript release. Version 2
//! protects settings older writers would otherwise silently discard.

use std::fs;
use std::io::Write;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::store::Item;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Kdf {
    #[serde(rename = "N")]
    pub n: u32,
    pub r: u32,
    pub p: u32,
}

impl Default for Kdf {
    /// 128 MiB of scrypt memory per guess. Files written before this carried
    /// N=2^15 (32 MiB); they open unchanged because the parameters travel in
    /// the file header, and `ai-vault rekey` moves them up.
    fn default() -> Self {
        Kdf { n: 1 << 17, r: 8, p: 1 }
    }
}

/// The weakest KDF a file may carry and still be accepted: the old default.
/// Anything below it is a downgrade, not a legacy file.
pub const KDF_FLOOR: Kdf = Kdf { n: 1 << 15, r: 8, p: 1 };

fn at_or_above_floor(kdf: Kdf) -> bool {
    kdf.n >= KDF_FLOOR.n && kdf.r >= KDF_FLOOR.r && kdf.p >= KDF_FLOOR.p
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreFile {
    pub v: u32,
    pub salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<Kdf>,
    /// A plaintext hint that the store's unlock policy is `every`: the CLI
    /// must ask for the password *before* it can read the policy, which lives
    /// inside the ciphertext. It is only a prompt to ask — whether a call is
    /// allowed is still decided by the settings under the key — so editing it
    /// cannot lower protection: cleared, the CLI finds no token and refuses;
    /// set, the CLI asks for a password it would not otherwise have asked for.
    #[serde(default, rename = "askEvery", skip_serializing_if = "std::ops::Not::not")]
    pub ask_every: bool,
    pub ct: String,
}

impl StoreFile {
    pub fn kdf(&self) -> Kdf {
        self.kdf.unwrap_or_default()
    }
}

#[derive(Debug)]
pub enum OpenError {
    /// Wrong master password (the AEAD tag did not verify).
    WrongPassword,
    /// Right password, but the file is not a store this version understands.
    Broken(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::WrongPassword => write!(f, "wrong master password"),
            OpenError::Broken(msg) => write!(f, "{msg}"),
        }
    }
}

pub type Key = Zeroizing<[u8; 32]>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).expect("the OS random generator must work");
    buf
}

/// scrypt(passphrase, salt, N/r/p) -> 32-byte key.
pub fn derive_key(passphrase: &str, salt: &[u8], kdf: Kdf) -> Result<Key, OpenError> {
    if !at_or_above_floor(kdf) {
        return Err(OpenError::Broken("vault KDF parameters are below the supported minimum".into()));
    }
    let log_n = u8::try_from(kdf.n.trailing_zeros()).map_err(|_| OpenError::Broken("bad KDF parameters".into()))?;
    if kdf.n == 0 || (1u32 << log_n) != kdf.n {
        return Err(OpenError::Broken("bad KDF parameters".into()));
    }
    let params = scrypt::Params::new(log_n, kdf.r, kdf.p, 32)
        .map_err(|e| OpenError::Broken(format!("bad KDF parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, key.as_mut())
        .map_err(|e| OpenError::Broken(format!("key derivation failed: {e}")))?;
    Ok(key)
}

/// Fingerprint of the store's salt: it changes only when the vault is
/// re-created, so a session token from before that is rejected instead of
/// decrypting garbage. (It must not cover the ciphertext: every save rewrites
/// that.)
pub fn store_id(store: &StoreFile) -> String {
    let mut hasher = Sha256::new();
    hasher.update(store.salt.as_bytes());
    let digest = hasher.finalize();
    digest.iter().take(12).map(|b| format!("{b:02x}")).collect()
}

/// What the ciphertext holds: the entries and the settings together, so the
/// settings are protected by the same key as the passwords and cannot be
/// edited on disk. `v: 1` files (before settings moved in) hold a bare array
/// of items and are read as "all defaults".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payload {
    pub items: Vec<Item>,
    #[serde(default)]
    pub config: crate::config::Config,
}

fn store_aad(version: u32) -> Result<&'static [u8], OpenError> {
    match version {
        1 => Ok(b""),
        2 => Ok(b"ai-vault:store:v2"),
        _ => Err(OpenError::Broken("unsupported vault format".into())),
    }
}

pub fn seal(
    salt: &[u8],
    kdf: Kdf,
    key: &[u8; 32],
    items: &[Item],
    config: &crate::config::Config,
) -> Result<StoreFile, String> {
    let v = if config.session_epoch.is_some() { 2 } else { 1 };
    let plaintext = serde_json::to_vec(&Payload { items: items.to_vec(), config: config.clone() })
        .map_err(|e| format!("cannot serialize vault: {e}"))?;
    let iv = random_bytes::<12>();
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| format!("bad key: {e}"))?;
    let body = cipher
        .encrypt(Nonce::from_slice(&iv), AeadPayload { msg: &plaintext, aad: store_aad(v).map_err(|e| e.to_string())? })
        .map_err(|_| "encryption failed".to_string())?;
    let mut blob = Vec::with_capacity(12 + body.len());
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&body);
    Ok(StoreFile {
        v,
        salt: salt.iter().map(|b| format!("{b:02x}")).collect(),
        kdf: Some(kdf),
        ask_every: config.unlock.mode == crate::config::UnlockMode::Every,
        ct: B64.encode(blob),
    })
}

pub fn open_with_key(store: &StoreFile, key: &[u8; 32]) -> Result<Payload, OpenError> {
    let aad = store_aad(store.v)?;
    let blob =
        B64.decode(store.ct.as_bytes()).map_err(|_| OpenError::Broken("vault file is not valid base64".into()))?;
    if blob.len() < 12 + 16 {
        return Err(OpenError::Broken("vault file is truncated".into()));
    }
    let (iv, body) = blob.split_at(12);
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| OpenError::Broken("bad key".into()))?;
    let plaintext =
        cipher.decrypt(Nonce::from_slice(iv), AeadPayload { msg: body, aad }).map_err(|_| OpenError::WrongPassword)?;
    // A bare array is a v1 store written before settings lived inside; the
    // defaults apply to it. A wrong password cannot reach here (the tag
    // fails first), so a parse error really is a format problem.
    if store.v == 1 {
        if let Ok(items) = serde_json::from_slice::<Vec<Item>>(&plaintext) {
            return Ok(Payload { items, config: crate::config::Config::default() });
        }
    }
    let payload: Payload = serde_json::from_slice(&plaintext)
        .map_err(|_| OpenError::Broken("vault contents are not a store this version understands".into()))?;
    if store.v == 2 && payload.config.session_epoch.is_none() {
        return Err(OpenError::Broken("vault session epoch is missing".into()));
    }
    Ok(payload)
}

pub fn open_with_passphrase(store: &StoreFile, passphrase: &str) -> Result<(Payload, Key), OpenError> {
    let salt = hex_to_bytes(&store.salt).ok_or_else(|| OpenError::Broken("vault salt is not hex".into()))?;
    let key = derive_key(passphrase, &salt, store.kdf())?;
    let payload = open_with_key(store, &key)?;
    Ok((payload, key))
}

pub fn hex_to_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

pub fn read_store(path: &Path) -> Result<Option<StoreFile>, String> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map(Some).map_err(|e| format!("cannot parse {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Write through a temp file, fsync it, rename, then fsync the directory.
/// Mode is 0600 from the moment the temp file exists.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    crate::perms::restrict_dir(dir);

    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("store.json"),
        std::process::id(),
        B64.encode(random_bytes::<6>()).replace(['/', '+', '='], "")
    ));
    let mut file = crate::perms::open_private(&tmp)
        .map_err(|e| format!("cannot create a temp file next to {}: {e}", path.display()))?;
    let outcome = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if let Err(e) = outcome {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    crate::perms::sync_dir(dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Draft;

    fn sample() -> Vec<Item> {
        let mut items = Vec::new();
        crate::store::apply(
            &mut items,
            Draft {
                name: "GitHub".into(),
                username: Some("octo".into()),
                password: "hunter2".into(),
                uris: Some(vec!["https://github.com".into()]),
                ..Default::default()
            },
            "2026-01-01T00:00:00.000Z",
        );
        items
    }

    /// The old cost, so the tests below stay fast; correctness is the same.
    fn fast() -> Kdf {
        KDF_FLOOR
    }

    #[test]
    fn round_trip() {
        let salt = random_bytes::<16>();
        let kdf = fast();
        let key = derive_key("correct horse", &salt, kdf).unwrap();
        let sealed = seal(&salt, kdf, &key, &sample(), &Default::default()).unwrap();
        let opened = open_with_key(&sealed, &key).unwrap();
        assert_eq!(opened.items.len(), 1);
        assert_eq!(opened.items[0].password, "hunter2");
        let (again, _) = open_with_passphrase(&sealed, "correct horse").unwrap();
        assert_eq!(again.items[0].username.as_deref(), Some("octo"));
    }

    #[test]
    fn wrong_password_is_distinguishable() {
        let salt = random_bytes::<16>();
        let kdf = fast();
        let key = derive_key("right", &salt, kdf).unwrap();
        let sealed = seal(&salt, kdf, &key, &sample(), &Default::default()).unwrap();
        assert!(matches!(open_with_passphrase(&sealed, "wrong"), Err(OpenError::WrongPassword)));
    }

    #[test]
    fn each_seal_uses_a_fresh_iv() {
        let salt = random_bytes::<16>();
        let key = derive_key("pw", &salt, fast()).unwrap();
        let a = seal(&salt, fast(), &key, &sample(), &Default::default()).unwrap();
        let b = seal(&salt, fast(), &key, &sample(), &Default::default()).unwrap();
        assert_ne!(a.ct, b.ct);
    }

    #[test]
    fn settings_live_inside_the_ciphertext() {
        let salt = random_bytes::<16>();
        let kdf = fast();
        let key = derive_key("pw", &salt, kdf).unwrap();
        let mut config = crate::config::Config::default();
        config.unlock.confirm = false;
        let sealed = seal(&salt, kdf, &key, &sample(), &config).unwrap();
        let text = serde_json::to_string(&sealed).unwrap();
        assert!(!text.contains("confirm"), "the settings must not be readable on disk");
        let opened = open_with_key(&sealed, &key).unwrap();
        assert!(!opened.config.unlock.confirm);
    }

    #[test]
    fn an_epoch_store_authenticates_its_format() {
        let config = crate::config::Config { session_epoch: Some(42), ..Default::default() };
        let key = [1; 32];
        let store = seal(&[2; 16], fast(), &key, &sample(), &config).unwrap();
        assert_eq!(store.v, 2);
        assert_eq!(open_with_key(&store, &key).unwrap().config.session_epoch, Some(42));
        assert!(open_with_key(&StoreFile { v: 1, ..store }, &key).is_err());
    }

    #[test]
    fn a_v1_bare_array_store_still_opens() {
        use base64::Engine as _;
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};
        let salt = random_bytes::<16>();
        let kdf = fast();
        let key = derive_key("pw", &salt, kdf).unwrap();
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
        let iv = random_bytes::<12>();
        let plain = serde_json::to_vec(&sample()).unwrap();
        let body = cipher.encrypt(Nonce::from_slice(&iv), plain.as_slice()).unwrap();
        let mut blob = iv.to_vec();
        blob.extend_from_slice(&body);
        let v1 = StoreFile {
            v: 1,
            salt: salt.iter().map(|b| format!("{b:02x}")).collect(),
            kdf: Some(kdf),
            ask_every: false,
            ct: base64::engine::general_purpose::STANDARD.encode(blob),
        };
        let (payload, _) = open_with_passphrase(&v1, "pw").unwrap();
        assert_eq!(payload.items[0].name, "GitHub");
        // A store from before the switch carries no `confirm`; it reads as the
        // default, which is off: the unlock is the approval.
        assert!(!payload.config.unlock.confirm);
    }

    #[test]
    fn refuses_a_downgraded_kdf() {
        let weak = Kdf { n: 1 << 12, r: 8, p: 1 };
        assert!(matches!(derive_key("pw", &random_bytes::<16>(), weak), Err(OpenError::Broken(_))));
        assert_eq!(Kdf::default().n, 1 << 17);
    }

    #[test]
    fn parses_the_typescript_format() {
        // Written by the TS release, with the default KDF.
        let salt = "00112233445566778899aabbccddeeff";
        let key = derive_key("pw", &hex_to_bytes(salt).unwrap(), fast()).unwrap();
        let sealed = seal(&hex_to_bytes(salt).unwrap(), fast(), &key, &sample(), &Default::default()).unwrap();
        let json = serde_json::json!({ "v": 1, "salt": salt, "kdf": { "N": 32768, "r": 8, "p": 1 }, "ct": sealed.ct });
        let store: StoreFile = serde_json::from_value(json).unwrap();
        assert_eq!(open_with_passphrase(&store, "pw").unwrap().0.items[0].name, "GitHub");
    }
}

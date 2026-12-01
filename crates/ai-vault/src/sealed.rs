//! Secrets kept on disk for `*.unlock = never | time`: the `bw` session key
//! and Ente's `ENTE_CLI_VAULT_KEY`.
//!
//! `bw unlock` hands back a bearer key for the *whole* Bitwarden vault, so the
//! file is sealed: ChaCha20-Poly1305 under a random 256-bit key in
//! `<dir>/.wrap` (0600, same directory and owner as the store). Copying the
//! session file away therefore yields nothing; it opens only together with
//! the directory that already holds the ai-vault store. It is never printed
//! unless `bw-session get` is asked for it.

use std::{fs, path::{Path, PathBuf}};

use serde::{Deserialize, Serialize};

use crate::config::{self, UnlockMode};
use crate::crypto;
use crate::paths::Paths;
use crate::session::now_ms;

/// Which secret this file holds. They are sealed the same way but carry
/// different names and different policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bitwarden,
    Ente,
}

impl Kind {
    fn file(self) -> &'static str {
        match self {
            Kind::Bitwarden => "bitwarden.session.json",
            Kind::Ente => "ente.session.json",
        }
    }

}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    #[serde(rename = "savedAt")]
    pub saved_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "expiresAt")]
    pub expires_at: Option<i64>,
    /// Legacy files were written even for unsupported provider policies.
    #[serde(default)]
    policy_checked: bool,
    /// base64(iv(12) || ciphertext || tag(16)) of the key, under the wrap key.
    pub sealed: String,
}

/// Load the wrap key, creating it on first use. It is a plain random file:
/// its protection is the directory (0700) and the owner, like the store.
fn wrap_key(paths: &Paths) -> Result<crypto::Key, String> {
    let path = paths.wrap_key();
    match fs::read(&path) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut key = crypto::Key::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        Ok(_) => {
            // Wrong size: corrupt or foreign. Replace rather than fail; the
            // only thing it protects is a session that can be re-unlocked.
            let _ = fs::remove_file(&path);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    }
    let fresh = crypto::random_bytes::<32>();
    fs::create_dir_all(&paths.dir).map_err(|e| format!("cannot create {}: {e}", paths.dir.display()))?;
    crate::perms::restrict_dir(&paths.dir);
    crypto::write_atomic(&path, &fresh)?;
    crate::perms::restrict_file(&path);
    Ok(crypto::Key::new(fresh))
}

/// The wrap key as hex, for signing a non-host session file.
pub fn wrap_key_hex(paths: &Paths) -> Result<String, String> {
    let key = wrap_key(paths)?;
    Ok(key.iter().map(|b| format!("{b:02x}")).collect())
}

/// Verification never needs to create or replace a wrap key.
pub fn existing_wrap_key_hex(paths: &Paths) -> Option<String> {
    let bytes = zeroize::Zeroizing::new(fs::read(paths.wrap_key()).ok()?);
    (bytes.len() == 32).then(|| bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn seal(wrap: &crypto::Key, plain: &str, aad: &[u8]) -> Result<String, String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let iv = crypto::random_bytes::<12>();
    let cipher = ChaCha20Poly1305::new_from_slice(wrap.as_ref()).map_err(|e| format!("wrap key: {e}"))?;
    let body = cipher
        .encrypt(Nonce::from_slice(&iv), Payload { msg: plain.as_bytes(), aad })
        .map_err(|_| "cannot seal session".to_string())?;
    let mut blob = Vec::with_capacity(12 + body.len());
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&body);
    use base64::Engine as _;
    Ok(base64::engine::general_purpose::STANDARD.encode(blob))
}

fn unseal(wrap: &crypto::Key, sealed: &str, aad: &[u8]) -> Result<String, String> {
    use base64::Engine as _;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let blob = base64::engine::general_purpose::STANDARD
        .decode(sealed.as_bytes())
        .map_err(|_| "sealed session is not base64".to_string())?;
    if blob.len() < 12 + 16 {
        return Err("sealed session is truncated".into());
    }
    let (iv, body) = blob.split_at(12);
    let cipher = ChaCha20Poly1305::new_from_slice(wrap.as_ref()).map_err(|e| format!("wrap key: {e}"))?;
    cipher
        .decrypt(Nonce::from_slice(iv), Payload { msg: body, aad })
        .map_err(|_| "sealed session does not open under the wrap key".to_string())
        .and_then(|plain| String::from_utf8(plain).map_err(|_| "sealed session is not UTF-8".to_string()))
}

impl Stored {
    pub fn expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|deadline| now >= deadline)
    }

    pub fn needs_policy_check(&self) -> bool {
        !self.policy_checked
    }

    fn aad(&self, kind: Kind) -> String {
        if self.policy_checked {
            format!("ai-vault:v1:{}:{}:{:?}", kind.file(), self.saved_at, self.expires_at)
        } else {
            String::new()
        }
    }

    pub fn key(&self, paths: &Paths, kind: Kind) -> Result<String, String> {
        let bytes = zeroize::Zeroizing::new(fs::read(paths.wrap_key()).map_err(|e| format!("cannot read wrap key: {e}"))?);
        let key = bytes.as_slice().try_into().map_err(|_| "invalid wrap key")?;
        unseal(&crypto::Key::new(key), &self.sealed, self.aad(kind).as_bytes())
    }
}

/// Store a key, honouring the current `bitwarden.unlock` policy. `session`
/// means "do not persist": the caller keeps it in memory instead.
pub fn save(paths: &Paths, kind: Kind, secret: &str, policy: config::StorePolicy) -> Result<Option<i64>, String> {
    if matches!(policy.unlock, UnlockMode::Session | UnlockMode::Every) {
        clear_checked(paths, kind)?;
        return Err(format!(
            "{}.unlock is \"session\": nothing is kept on disk",
            match kind {
                Kind::Bitwarden => "bitwarden",
                Kind::Ente => "ente",
            }
        ));
    }
    let now = now_ms();
    // The Bitwarden and Ente keys have no `every`: their CLI keeps its own
    // session, and "ask on every call" is not a thing a bw session can do.
    let expires_at = match policy.unlock {
        UnlockMode::Never => None,
        UnlockMode::Time => Some(time_deadline(now, policy)),
        UnlockMode::Session | UnlockMode::Every => None,
    };
    let mut stored = Stored { saved_at: now, expires_at, policy_checked: true, sealed: String::new() };
    write(paths, kind, &mut stored, secret)?;
    Ok(expires_at)
}

fn time_deadline(saved_at: i64, policy: config::StorePolicy) -> i64 {
    saved_at.saturating_add(policy.hours.clamp(1, 24 * 90) * 3_600_000)
}

fn write(paths: &Paths, kind: Kind, stored: &mut Stored, secret: &str) -> Result<(), String> {
    let bytes = reseal(paths, kind, stored, secret)?;
    crypto::write_atomic(&paths.dir.join(kind.file()), &bytes)
}

fn reseal(paths: &Paths, kind: Kind, stored: &mut Stored, secret: &str) -> Result<Vec<u8>, String> {
    stored.sealed = seal(&wrap_key(paths)?, secret, stored.aad(kind).as_bytes())?;
    serde_json::to_vec(stored).map_err(|e| format!("cannot serialize session: {e}"))
}

pub fn load(paths: &Paths, kind: Kind) -> Result<Option<Stored>, String> {
    Ok(read(&paths.dir.join(kind.file()))?
        .and_then(|bytes| serde_json::from_slice::<Stored>(&bytes).ok())
        .filter(|stored| !stored.expired(now_ms())))
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

pub struct PolicyChange {
    path: PathBuf,
    previous: Vec<u8>,
    replacement: Option<Vec<u8>>,
}

impl PolicyChange {
    fn apply(&self) -> Result<(), String> {
        match &self.replacement {
            Some(bytes) => crypto::write_atomic(&self.path, bytes),
            None => remove(&self.path).map(|_| ()),
        }
    }

    pub fn commit(self, write_config: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        self.apply()?;
        if let Err(err) = write_config() {
            crypto::write_atomic(&self.path, &self.previous)
                .map_err(|restore| format!("{err}; could not restore provider file: {restore}"))?;
            return Err(err);
        }
        Ok(())
    }
}

/// Prepare a provider file update under the store lock. Policy changes can
/// only tighten an existing key's deadline; a fresh put uses the new policy.
pub fn policy_change(paths: &Paths, kind: Kind, policy: config::StorePolicy) -> Result<Option<PolicyChange>, String> {
    let path = paths.dir.join(kind.file());
    let Some(previous) = read(&path)? else { return Ok(None) };
    let replacement = if matches!(policy.unlock, UnlockMode::Time | UnlockMode::Never) {
        let Ok(mut stored) = serde_json::from_slice::<Stored>(&previous) else { return Ok(None) };
        let expires_at = if policy.unlock == UnlockMode::Time {
            let deadline = time_deadline(stored.saved_at, policy);
            Some(stored.expires_at.map_or(deadline, |existing| existing.min(deadline)))
        } else {
            stored.expires_at
        };
        if expires_at.is_some_and(|deadline| deadline <= now_ms()) {
            None
        } else if stored.needs_policy_check() || stored.expires_at != expires_at {
            let key = zeroize::Zeroizing::new(stored.key(paths, kind)?);
            stored.expires_at = expires_at;
            stored.policy_checked = true;
            Some(reseal(paths, kind, &mut stored, &key)?)
        } else {
            return Ok(None);
        }
    } else {
        None
    };
    Ok(Some(PolicyChange { path, previous, replacement }))
}

pub fn reconcile(paths: &Paths, kind: Kind, policy: config::StorePolicy) -> Result<(), String> {
    if let Some(change) = policy_change(paths, kind, policy)? {
        change.apply()?;
    }
    Ok(())
}

/// A settings transition must not promise "session" while a saved key remains.
pub fn clear_checked(paths: &Paths, kind: Kind) -> Result<bool, String> {
    remove(&paths.dir.join(kind.file()))
}

fn remove(path: &Path) -> Result<bool, String> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(dir) = path.parent() {
                crate::perms::sync_dir(dir);
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot clear {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_settings_write_preserves_the_saved_provider_file() {
        let id = crate::store::random_id();
        let paths = Paths { dir: std::env::temp_dir().join(format!("ai-vault-providers-{id}")) };
        let kind = Kind::Bitwarden;
        let never = config::StorePolicy { unlock: UnlockMode::Never, hours: 8 };
        save(&paths, kind, "test key", never).unwrap();
        let original = fs::read(paths.dir.join(kind.file())).unwrap();
        let change = policy_change(&paths, kind, config::StorePolicy::default()).unwrap().unwrap();
        let error = change.commit(|| {
            assert!(load(&paths, kind).unwrap().is_none());
            Err("config write failed".into())
        });
        assert_eq!(error.unwrap_err(), "config write failed");
        assert_eq!(fs::read(paths.dir.join(kind.file())).unwrap(), original);
        fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn legacy_provider_keys_are_kept_only_when_the_policy_allows_persistence() {
        let id = crate::store::random_id();
        let paths = Paths { dir: std::env::temp_dir().join(format!("ai-vault-providers-{id}")) };
        let wrap = wrap_key(&paths).unwrap();
        let old = Stored {
            saved_at: now_ms(),
            expires_at: Some(now_ms() + 3_600_000),
            policy_checked: false,
            sealed: seal(&wrap, "test key", b"").unwrap(),
        };
        let write_legacy = |kind: Kind, stored: &Stored| {
            let mut raw = serde_json::to_value(stored).unwrap();
            raw.as_object_mut().unwrap().remove("policy_checked");
            fs::write(paths.dir.join(kind.file()), serde_json::to_vec(&raw).unwrap()).unwrap();
        };
        for kind in [Kind::Bitwarden, Kind::Ente] {
            write_legacy(kind, &old);
            assert!(load(&paths, kind).unwrap().unwrap().needs_policy_check());
        }

        let recovered: config::Config = serde_json::from_str(
            r#"{"bitwarden":{"unlock":"every"},"ente":{"unlock":"time"}}"#,
        ).unwrap();
        reconcile(&paths, Kind::Bitwarden, recovered.bitwarden.store).unwrap();
        assert!(load(&paths, Kind::Bitwarden).unwrap().is_none());
        reconcile(&paths, Kind::Ente, recovered.ente).unwrap();
        let upgraded = load(&paths, Kind::Ente).unwrap().unwrap();
        assert!(!upgraded.needs_policy_check());
        assert_eq!(upgraded.expires_at, old.expires_at);
        assert_eq!(upgraded.key(&paths, Kind::Ente).unwrap(), "test key");

        let time = config::StorePolicy { unlock: UnlockMode::Time, hours: 1 };
        let unlimited = Stored { saved_at: now_ms(), expires_at: None, ..old };
        write_legacy(Kind::Ente, &unlimited);
        reconcile(&paths, Kind::Ente, time).unwrap();
        let upgraded = load(&paths, Kind::Ente).unwrap().unwrap();
        assert_eq!(upgraded.expires_at, Some(unlimited.saved_at + 3_600_000));
        assert_eq!(upgraded.key(&paths, Kind::Ente).unwrap(), "test key");

        let overdue = Stored { saved_at: now_ms() - 7_200_000, ..unlimited };
        write_legacy(Kind::Ente, &overdue);
        reconcile(&paths, Kind::Ente, time).unwrap();
        assert!(!paths.dir.join(Kind::Ente.file()).exists());

        fs::remove_dir_all(paths.dir).unwrap();
    }
}

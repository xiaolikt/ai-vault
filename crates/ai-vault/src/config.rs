//! Machine-wide settings: when the vault asks for its master password, when
//! the Bitwarden side asks, and whether a Bitwarden hit may be imported
//! without asking.
//!
//! Stored inside the encrypted store. A missing or broken file means the
//! defaults: ask after a few hours, return metadata without importing.

use serde::{Deserialize, Serialize};
use std::fs;

use crate::paths::Paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnlockMode {
    /// Never ask again: the key lives in the store directory, readable by this
    /// user, so agents can read secrets without any window.
    Never,
    /// Ask again after `hours`, counted from the unlock (not from the last use).
    Time,
    /// Ask on every call; no token is ever written, so nothing on disk can
    /// open the store. The opposite end from `Never`.
    Every,
    /// Only for the Bitwarden and Ente keys: keep them in the CLI's own
    /// memory, write nothing. (For the store itself this used to mean "once
    /// per process", which in a multi-tab host was once per tab, once per
    /// `/new`, once per subagent — never what anyone wanted; the store's
    /// modes are now never | time | every.)
    Session,
}

impl UnlockMode {
    pub fn parse(text: &str) -> Option<UnlockMode> {
        match text.trim().to_lowercase().as_str() {
            "never" | "no-password" | "none" | "off" => Some(UnlockMode::Never),
            "time" | "hours" => Some(UnlockMode::Time),
            "every" | "everytime" | "every-time" | "always-ask" | "ask" | "on" => Some(UnlockMode::Every),
            "session" => Some(UnlockMode::Session),
            _ => None,
        }
    }

    /// The modes the store's own unlock policy accepts.
    pub fn parse_store(text: &str) -> Option<UnlockMode> {
        match text.trim().to_lowercase().as_str() {
            // A store set to `session` before the mode was removed: the closest
            // honest meaning is "ask again, but not on every call".
            "session" => Some(UnlockMode::Time),
            other => UnlockMode::parse(other).filter(|m| *m != UnlockMode::Session),
        }
    }

    /// The modes a persisted provider key accepts. Provider credentials are
    /// machine-wide, so there is no per-process `session` mode and no
    /// password-on-every-call `every` mode.
    pub fn parse_provider(text: &str) -> Option<UnlockMode> {
        match UnlockMode::parse(text)? {
            UnlockMode::Never => Some(UnlockMode::Never),
            UnlockMode::Time => Some(UnlockMode::Time),
            UnlockMode::Every | UnlockMode::Session => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            UnlockMode::Never => "never",
            UnlockMode::Time => "time",
            UnlockMode::Every => "every",
            UnlockMode::Session => "session",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImportPolicy {
    /// Show the Bitwarden hit, read it once, then ask whether to import it.
    Ask,
    /// Import whatever is found and hand it back: no window at all.
    Always,
    /// Never write a Bitwarden entry into the store; read one-offs only.
    Never,
}

impl ImportPolicy {
    pub fn parse(text: &str) -> Option<ImportPolicy> {
        match text.trim().to_lowercase().as_str() {
            "ask" | "confirm" => Some(ImportPolicy::Ask),
            "always" | "auto" | "yes" => Some(ImportPolicy::Always),
            "never" | "no" | "off" => Some(ImportPolicy::Never),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ImportPolicy::Ask => "ask",
            ImportPolicy::Always => "always",
            ImportPolicy::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnlockPolicy {
    pub mode: UnlockMode,
    /// `Time` mode only: hours between password prompts.
    #[serde(default = "default_hours")]
    pub hours: i64,
    /// Whether each read of an entry opens a confirm window while the session
    /// is unlocked. Off by default: the master password that opened the
    /// session is the approval (a window the model cannot answer for you),
    /// and every read is still audited entry by entry. On means the second
    /// window on every read, for someone who wants to see each request.
    #[serde(default = "default_confirm")]
    pub confirm: bool,
}

fn default_confirm() -> bool {
    false
}

/// The store's own policy reads its mode the way the settings command does:
/// `session` — the mode that was removed — is `time`, so a legacy file or an
/// older ciphertext cannot carry a per-process policy back to life.
impl<'de> Deserialize<'de> for UnlockPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            mode: Option<UnlockMode>,
            #[serde(default = "default_hours")]
            hours: i64,
            #[serde(default = "default_confirm")]
            confirm: bool,
        }
        let raw = Raw::deserialize(deserializer)?;
        let mode =
            raw.mode.map(|m| if m == UnlockMode::Session { UnlockMode::Time } else { m }).unwrap_or(UnlockMode::Time);
        Ok(UnlockPolicy { mode, hours: raw.hours, confirm: raw.confirm })
    }
}

/// The store's own default: an afternoon's work without asking again.
fn default_hours() -> i64 {
    4
}

/// Provider keys are machine-wide: expire them after a work sitting.
fn default_key_hours() -> i64 {
    8
}

impl Default for UnlockPolicy {
    fn default() -> Self {
        UnlockPolicy { mode: UnlockMode::Time, hours: default_hours(), confirm: default_confirm() }
    }
}

/// How a third-party CLI's credential is kept on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StorePolicy {
    /// `never` keeps the credential in the store directory (sealed), so the
    /// CLI needs no keychain or password; `time` does the same with a
    /// deadline. Provider credentials are machine-wide, never per-process.
    pub unlock: UnlockMode,
    pub hours: i64,
}

impl Default for StorePolicy {
    fn default() -> Self {
        StorePolicy { unlock: default_bw_mode(), hours: default_key_hours() }
    }
}

/// Provider keys have only `never` and `time`. Legacy `session` settings are
/// read as `time`; an invalid `every` falls back to the default rather than
/// silently becoming an unlimited key.
impl<'de> Deserialize<'de> for StorePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default = "default_bw_mode")]
            unlock: UnlockMode,
            #[serde(default = "default_key_hours")]
            hours: i64,
        }
        let raw = Raw::deserialize(deserializer)?;
        let unlock = match raw.unlock {
            UnlockMode::Never => UnlockMode::Never,
            UnlockMode::Time | UnlockMode::Session => UnlockMode::Time,
            UnlockMode::Every => default_bw_mode(),
        };
        Ok(StorePolicy { unlock, hours: raw.hours })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitwardenPolicy {
    #[serde(flatten)]
    pub store: StorePolicy,
    #[serde(default = "default_import")]
    pub import: ImportPolicy,
    /// Ask before each direct Bitwarden secret use (`bw_run`, `bw_inject`,
    /// `bw_clipboard`). `bw_reveal` always asks because it puts the value in
    /// the model context.
    #[serde(default = "default_bw_confirm")]
    pub confirm: bool,
}

fn default_bw_mode() -> UnlockMode {
    UnlockMode::Time
}

fn default_import() -> ImportPolicy {
    ImportPolicy::Never
}

fn default_bw_confirm() -> bool {
    true
}

fn default_ente_confirm() -> bool {
    true
}

impl Default for BitwardenPolicy {
    fn default() -> Self {
        BitwardenPolicy { store: StorePolicy::default(), import: default_import(), confirm: default_bw_confirm() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntePolicy {
    #[serde(flatten)]
    pub store: StorePolicy,
    /// Ask before returning an Ente Auth code to the conversation.
    #[serde(default = "default_ente_confirm")]
    pub confirm: bool,
}

impl Default for EntePolicy {
    fn default() -> Self {
        EntePolicy { store: StorePolicy::default(), confirm: default_ente_confirm() }
    }
}

/// Knobs the pi/omp extension used to keep in its own
/// `~/.bw/pi-extension/config.json`. They live in the store now: one machine,
/// one answer, and inside the ciphertext like every other setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionPolicy {
    /// Minutes of idle before the vault locks and the injected variables go;
    /// 0 = the unlock lasts for the whole session.
    #[serde(default)]
    pub auto_lock_minutes: u32,
    /// Keep the unlock across `/resume`; a `/new` or `/fork` always locks.
    #[serde(default = "default_keep_on_resume")]
    pub keep_on_resume: bool,
    /// Seconds before a copied secret is cleared; 0 = never.
    #[serde(default = "default_clipboard_seconds")]
    pub clipboard_clear_seconds: u32,
    /// Allow `bw_reveal`: the plaintext goes to the model, approved per call.
    #[serde(default)]
    pub allow_reveal: bool,
    /// Most environment variables `bw_inject` may have live at once.
    #[serde(default = "default_max_injected_env")]
    pub max_injected_env: u32,
}

fn default_keep_on_resume() -> bool {
    true
}

fn default_clipboard_seconds() -> u32 {
    30
}

fn default_max_injected_env() -> u32 {
    12
}

impl Default for ExtensionPolicy {
    fn default() -> Self {
        ExtensionPolicy {
            auto_lock_minutes: 0,
            keep_on_resume: default_keep_on_resume(),
            clipboard_clear_seconds: default_clipboard_seconds(),
            allow_reveal: false,
            max_injected_env: default_max_injected_env(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Approvals {
    pub vault_create: bool,
    pub vault_edit: bool,
    pub bw_create: bool,
    pub bw_edit: bool,
    pub bw_allow_ids: Vec<String>,
}

impl Default for Approvals {
    fn default() -> Self {
        Self { vault_create: true, vault_edit: true, bw_create: true, bw_edit: true, bw_allow_ids: Vec::new() }
    }
}

impl Approvals {
    pub fn parse_ids(raw: &str) -> Option<Vec<String>> {
        if raw == "none" {
            return Some(Vec::new());
        }
        let mut ids = Vec::new();
        for part in raw.split(',') {
            let id = part.trim().to_ascii_lowercase();
            if id.len() != 36
                || !id.bytes().enumerate().all(|(i, c)| match i {
                    8 | 13 | 18 | 23 => c == b'-',
                    _ => c.is_ascii_hexdigit(),
                })
            {
                return None;
            }
            ids.push(id);
        }
        ids.sort_unstable();
        ids.dedup();
        Some(ids)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub approvals: Approvals,
    #[serde(default)]
    pub unlock: UnlockPolicy,
    #[serde(default)]
    pub bitwarden: BitwardenPolicy,
    /// Ente's `ENTE_CLI_VAULT_KEY`: `time` expires the sealed key, while
    /// `never` keeps it without an expiry.
    #[serde(default)]
    pub ente: EntePolicy,
    /// The pi/omp extension's own knobs, kept here so every host agrees.
    #[serde(default)]
    pub extension: ExtensionPolicy,
    /// Rotated when the vault revokes all cached unlocks. Not a user setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_epoch: Option<u64>,
}

/// A legacy plaintext config.json from before the settings moved inside the
/// store. Returned once so the next unlock can carry it in; then the file
/// is removed. Only the *defaults-safe* keys migrate; the two that lower
/// protection (`vault.unlock = never`, `vault.confirm = false`,
/// `bitwarden.confirm = false`, `ente.confirm = false`) do not, so an edit
/// made while the file was still plain text grants nothing.
pub fn take_legacy(paths: &Paths) -> Option<Config> {
    let text = fs::read_to_string(paths.config()).ok()?;
    let _ = fs::remove_file(paths.config());
    let Ok(parsed) = serde_json::from_str::<Config>(&text) else {
        return None;
    };
    let mut config = parsed;
    config.session_epoch = None;
    if config.unlock.mode == UnlockMode::Never {
        config.unlock.mode = UnlockMode::Time;
    }
    config.unlock.confirm = true;
    config.approvals = Approvals::default();
    config.bitwarden.import = ImportPolicy::Never;
    config.bitwarden.store.unlock = UnlockMode::Time;
    config.ente.store.unlock = UnlockMode::Time;
    config.extension = ExtensionPolicy::default();
    config.bitwarden.confirm = true;
    config.ente.confirm = true;
    Some(config)
}

/// The pi/omp extension's old plaintext config, returned once so the next
/// unlock can carry its values in; the file is then removed. What lowers
/// protection keeps the default: `allowReveal` comes in off, a clipboard that
/// never clears stays at the default, and the injected-variable cap is not
/// raised, because an agent could have edited the file.
pub fn take_extension_legacy(paths: &Paths) -> Option<ExtensionPolicy> {
    let text = fs::read_to_string(paths.extension_config()).ok()?;
    let _ = fs::remove_file(paths.extension_config());
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Legacy {
        #[serde(default)]
        auto_lock_minutes: u32,
        #[serde(default = "default_keep_on_resume")]
        keep_on_resume: bool,
        #[serde(default = "default_clipboard_seconds")]
        clipboard_clear_seconds: u32,
        #[serde(default = "default_max_injected_env")]
        max_injected_env: u32,
    }
    let legacy: Legacy = serde_json::from_str(&text).ok()?;
    Some(ExtensionPolicy {
        auto_lock_minutes: legacy.auto_lock_minutes,
        keep_on_resume: legacy.keep_on_resume,
        clipboard_clear_seconds: if legacy.clipboard_clear_seconds == 0 {
            default_clipboard_seconds()
        } else {
            legacy.clipboard_clear_seconds
        },
        allow_reveal: false,
        max_injected_env: legacy.max_injected_env.clamp(1, default_max_injected_env()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aliases() {
        assert_eq!(UnlockMode::parse("no-password"), Some(UnlockMode::Never));
        assert_eq!(UnlockMode::parse("every"), Some(UnlockMode::Every));
        assert_eq!(UnlockMode::parse_store("session"), Some(UnlockMode::Time), "an old store setting is read as time");
        assert_eq!(UnlockMode::parse_store("every-time"), Some(UnlockMode::Every));
        assert_eq!(UnlockMode::parse_provider("never"), Some(UnlockMode::Never));
        assert_eq!(UnlockMode::parse_provider("time"), Some(UnlockMode::Time));
        assert_eq!(UnlockMode::parse_provider("session"), None);
        assert_eq!(UnlockMode::parse_provider("every"), None);
        assert_eq!(UnlockMode::parse("2h"), None);
        assert_eq!(ImportPolicy::parse("auto"), Some(ImportPolicy::Always));
        assert_eq!(ImportPolicy::parse("off"), Some(ImportPolicy::Never));
    }

    #[test]
    fn defaults_are_the_cautious_ones() {
        let config = Config::default();
        assert_eq!(config.unlock.mode, UnlockMode::Time);
        assert_eq!(config.unlock.hours, 4);
        assert_eq!(config.bitwarden.store.unlock, UnlockMode::Time);
        assert_eq!(config.ente.store.unlock, UnlockMode::Time);
        assert!(config.ente.confirm);
        assert_eq!(config.bitwarden.import, ImportPolicy::Never);
        assert!(config.bitwarden.confirm);
    }

    #[test]
    fn the_keys_refuse_every_and_migrate_session_to_time() {
        let recovered = serde_json::from_str::<Config>(
            r#"{"unlock":{"mode":"every"},"bitwarden":{"unlock":"every","import":"never"},"ente":{"unlock":"session"}}"#,
        ).unwrap();
        assert_eq!(recovered.unlock.mode, UnlockMode::Every);
        assert_eq!(recovered.bitwarden.store.unlock, UnlockMode::Time);
        assert_eq!(recovered.bitwarden.import, ImportPolicy::Never);
        assert_eq!(recovered.ente.store.unlock, UnlockMode::Time);
        assert!(recovered.ente.confirm);
        let ok = serde_json::from_str::<Config>(r#"{"ente":{"unlock":"time","hours":2}}"#).unwrap();
        assert_eq!(ok.ente.store.unlock, UnlockMode::Time);
        assert!(ok.ente.confirm);
    }

    #[test]
    fn old_configs_still_load() {
        // A config written by the previous version had only `unlock`.
        let parsed: Config = serde_json::from_str(r#"{"unlock":{"mode":"time","hours":4}}"#).unwrap();
        assert_eq!(parsed.unlock.mode, UnlockMode::Time);
        assert!(!parsed.unlock.confirm, "a config from before the switch reads as off: the unlock is the approval");
        assert_eq!(parsed.bitwarden.import, ImportPolicy::Never);
        assert_eq!(parsed.approvals, Approvals::default());
        assert!(parsed.bitwarden.confirm);
        assert_eq!(parsed.bitwarden.store.hours, 8);
    }

    #[test]
    fn the_extension_defaults_match_the_ones_the_extension_had() {
        let extension = Config::default().extension;
        assert_eq!(extension.auto_lock_minutes, 0, "a session-lifetime unlock");
        assert!(extension.keep_on_resume);
        assert_eq!(extension.clipboard_clear_seconds, 30);
        assert!(!extension.allow_reveal);
        assert_eq!(extension.max_injected_env, 12);
    }

    #[test]
    fn extension_knobs_round_trip_in_the_store_format() {
        let config: Config = serde_json::from_str(
            r#"{"extension":{"autoLockMinutes":15,"keepOnResume":false,"clipboardClearSeconds":0,"allowReveal":true,"maxInjectedEnv":4}}"#,
        )
        .unwrap();
        assert_eq!(config.extension.auto_lock_minutes, 15);
        assert!(!config.extension.keep_on_resume);
        assert_eq!(config.extension.clipboard_clear_seconds, 0);
        assert!(config.extension.allow_reveal);
        assert_eq!(config.extension.max_injected_env, 4);
        let written = serde_json::to_value(config).unwrap();
        assert_eq!(written["extension"]["autoLockMinutes"], 15);
    }
}

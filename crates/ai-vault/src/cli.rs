//! Command line surface. Every subcommand is one process: read the store,
//! prove the session token, do one thing, exit. The pi/omp extension calls
//! these commands and never links against the encryption itself.

use std::io::{self, BufRead, Read};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::json;

use crate::config::{self, ImportPolicy, UnlockMode, UnlockPolicy};
use crate::crypto::{self, Kdf};
use crate::dialog::{self, Answer};
use crate::i18n::{tr, tr_owned};
use crate::import;
use crate::paths::{Paths, GRANT_MS_DEFAULT, GRANT_MS_MAX, IDLE_MS_DEFAULT};
use crate::sealed::{self, Kind};
use crate::session::{self, Session, StoreLock};
use crate::store::{self, Draft, Item, ItemType};
use crate::{audit, store::ItemSummary};

#[derive(Parser, Debug)]
#[command(
    name = "ai-vault",
    version,
    about = "Machine-wide encrypted secret store shared by AI coding agents",
    long_about = "One encrypted store per machine (~/.ai-vault), shared by every agent.\n\
                  The master password goes through a desktop dialog, never through the\n\
                  conversation. `unlock` returns a short-lived token; later calls pass it\n\
                  back with --token (or AI_VAULT_TOKEN)."
)]
struct Cli {
    /// Store directory (default: $AI_VAULT_DIR or ~/.ai-vault)
    #[arg(long, global = true, env = "AI_VAULT_DIR", value_name = "DIR")]
    dir: Option<PathBuf>,
    /// The master password, for `vault.unlock = every` (and for any mode
    /// instead of a window): read from stdin. One line.
    #[arg(long, global = true)]
    password_stdin: bool,
    /// Machine-readable JSON on stdout
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Print the store directory
    Path,
    /// Create the store and a fresh session (prompts for a new master password)
    Init {
        /// Read the password from stdin instead of a dialog
        #[arg(long)]
        password_stdin: bool,
        /// Who is unlocking (written to the audit log)
        #[arg(long, default_value = "cli")]
        requester: String,
        /// Idle minutes before the session locks itself
        #[arg(long, value_name = "MIN")]
        idle_min: Option<i64>,
    },
    /// Unlock the store and print a session token
    Unlock {
        /// Read the password from stdin instead of a dialog
        #[arg(long)]
        password_stdin: bool,
        /// Who is unlocking (written to the audit log and the confirm window)
        #[arg(long, default_value = "cli")]
        requester: String,
        /// Idle minutes before the session locks itself
        #[arg(long, value_name = "MIN")]
        idle_min: Option<i64>,
    },
    /// Evaluate provider confirmation policy for one action
    Approval {
        #[arg(value_enum)]
        action: crate::approval::Action,
        /// Resolved Bitwarden item ID for direct use
        #[arg(long)]
        item_id: Option<String>,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Show or change machine-wide settings
    Settings {
        /// Dotted key (vault.*, bitwarden.*, ente.*, extension.*); omit
        /// to print everything
        key: Option<String>,
        /// New value; omit to print the current one
        value: Option<String>,
        /// Read the vault master password from stdin (for the changes that need it)
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Unlock the logged-in Bitwarden CLI and seal its session for ai-vault
    BwUnlock {
        /// Local login holding the Bitwarden master password (otherwise prompt)
        #[arg(long, default_value = "bw-cli", env = "AI_VAULT_BW_ENTRY")]
        entry: String,
        /// Read a one-time Bitwarden password from stdin instead of using a saved login
        #[arg(long, conflicts_with = "password_stdin")]
        bw_password_stdin: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// The persisted `bw` session key (bitwarden.unlock = never | time)
    BwSession {
        /// get | put | clear
        action: String,
        /// `put` reads the policy from the store, so it needs an unlocked session
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Ente's `ENTE_CLI_VAULT_KEY` (ente.unlock = never | time)
    EnteSession {
        /// get | put | clear
        action: String,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Show or change how often the master password is asked for
    Mode {
        /// "get" or "set"
        #[arg(default_value = "get")]
        action: String,
        /// never | time | session (for `set`)
        value: Option<String>,
        /// Hours between prompts in `time` mode
        #[arg(long, value_name = "HOURS")]
        hours: Option<i64>,
        /// Read the master password from stdin (changing the mode needs it)
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Session state, item count, and remaining read grants
    Status {
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
        /// Adopt a live time unlock as a new session owned by this requester.
        #[arg(long, value_name = "ID")]
        requester: Option<String>,
    },
    /// While a host opens a password window, hold the store's prompt lock until stdin closes.
    #[command(hide = true)]
    PromptLock,
    /// Serialize Bitwarden session operations until the host closes stdin.
    #[command(hide = true)]
    BwSessionLock,
    /// A host's native password dialog, cancelled by EOF on stdin. Never unlocks.
    #[command(hide = true)]
    PromptPassword {
        #[arg(long)]
        every: bool,
        /// Set a new master password: ask twice and check its strength
        #[arg(long)]
        init: bool,
    },
    /// Drop one session token, or every session with --all
    Lock {
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Entry metadata only (name, username, URIs) — no passwords
    List {
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Read one entry; the user approves a window unless a grant is live
    Get {
        name: String,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
        /// Why the secret is needed (shown in the confirm window)
        #[arg(long)]
        reason: Option<String>,
        /// Read the approve/deny answer from stdin (host UI already asked).
        /// Requires AI_VAULT_HOST=1 and a matching --approval.
        #[arg(long)]
        answer_stdin: bool,
        /// HMAC-SHA256(hex) of "allow:<token>:<entry>:y|n" under the host
        /// secret, proving a host that holds the secret relayed the answer.
        #[arg(long, value_name = "HEX")]
        approval: Option<String>,
    },
    /// Create or update an entry using a dialog or stdin
    Add {
        #[arg(long)]
        name: String,
        /// login (default) | note | card | identity | sshkey | bankaccount | driverslicense | passport
        #[arg(long, value_name = "TYPE")]
        r#type: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        /// A field of the type, NAME=VALUE; repeatable. A field given as NAME
        /// alone, or any hidden field left out, is typed in a dialog (or sent
        /// on stdin for the primary one with --password-stdin).
        #[arg(long = "field", value_name = "NAME[=VALUE]")]
        fields: Vec<String>,
        /// A hidden field supplied by a host that already asked the user for
        /// it, NAME=VALUE; repeatable. Never printed, never in a window.
        #[arg(long = "secret", value_name = "NAME=VALUE")]
        secrets: Vec<String>,
        /// Read a JSON object of hidden fields from stdin, including on updates
        #[arg(long, conflicts_with_all = ["password_stdin", "secrets"])]
        secrets_stdin: bool,
        /// Read the primary secret from stdin for a create or update
        #[arg(long)]
        password_stdin: bool,
        /// Skip the "save this?" confirm window (the user already approved)
        #[arg(long)]
        yes: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Insert or update many entries from a JSON array on stdin (or --file)
    Save {
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// The caller already approved this write in its own UI
        #[arg(long)]
        yes: bool,
    },
    /// Link only the exact local revision that was exported.
    #[command(hide = true)]
    LinkBitwarden {
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Delete one entry
    Remove {
        name: String,
        #[arg(long)]
        yes: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Allow reads of one entry without a window for a while
    Grant {
        name: String,
        #[arg(long, value_name = "MIN")]
        minutes: Option<i64>,
        /// Read the master password from stdin (it is a standing approval)
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// End grants for one entry, or all of them
    Revoke {
        name: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Recent audit lines (who asked for what)
    Audit {
        #[arg(default_value_t = 30)]
        n: usize,
    },
    /// Import a Bitwarden JSON export (array or { items: [...] })
    Import {
        file: PathBuf,
        #[arg(long)]
        yes: bool,
        #[arg(long, env = "AI_VAULT_TOKEN")]
        token: Option<String>,
    },
    /// Re-encrypt the store under the current default KDF (asks the master password)
    Rekey {
        #[arg(long)]
        password_stdin: bool,
    },
    /// Diagnose paths, session directory and desktop availability
    Doctor,
}

#[derive(Debug)]
enum Fault {
    Error(String),
    Usage(String),
    /// No desktop window could be opened; the host must supply the value.
    NeedsUi(&'static str),
    /// The same, for one named hidden field of a typed entry.
    NeedsUiField(String),
    Denied(String),
    Auth(String),
}

impl Fault {
    fn exit_code(&self) -> i32 {
        match self {
            Fault::Error(_) => 1,
            Fault::Usage(_) => 2,
            Fault::NeedsUi(_) | Fault::NeedsUiField(_) => 3,
            Fault::Denied(_) => 4,
            Fault::Auth(_) => 5,
        }
    }
}

impl From<String> for Fault {
    fn from(message: String) -> Self {
        Fault::Error(message)
    }
}

type Outcome = Result<(), Fault>;

pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };
    let paths = Paths::resolve(cli.dir.clone());
    let _ = MASTER_PASSWORD_STDIN.set(cli.password_stdin);
    migrate_legacy(&paths);
    // Dead token files (expired, unsigned, from an older store) carry keys
    // that open nothing; drop them on sight rather than after a week.
    if paths.sessions().is_dir() {
        session::sweep(&paths);
    }
    let json = cli.json;
    match dispatch(cli.cmd, &paths, json) {
        Ok(()) => 0,
        Err(fault) => {
            match &fault {
                Fault::NeedsUi(step) => {
                    eprintln!("needs-ui: {step}");
                    eprintln!("no desktop window is available; the host must supply this value");
                }
                Fault::NeedsUiField(field) => {
                    eprintln!("needs-ui: password field={field}");
                    eprintln!("no desktop window is available; the host must supply this value");
                }
                // (NeedsUi with a detail is printed by `needs_ui` below)
                Fault::Usage(message) => eprintln!("ai-vault: {message}"),
                Fault::Error(message) | Fault::Denied(message) | Fault::Auth(message) => {
                    eprintln!("ai-vault: {message}")
                }
            }
            fault.exit_code()
        }
    }
}

/// One-time move from the per-agent directory the TypeScript release used
/// (~/.omp/vault). The old file is copied, not removed: rolling back to that
/// extension still works.
fn migrate_legacy(paths: &Paths) {
    // Only the real default directory: AI_VAULT_DIR is an explicit choice and
    // must never inherit another location's store.
    if paths.store().exists() || paths.dir != crate::paths::home().join(".ai-vault") {
        return;
    }
    let legacy = crate::paths::home().join(".omp").join("vault");
    let legacy_store = legacy.join("store.json");
    if !legacy_store.exists() {
        return;
    }
    if std::fs::create_dir_all(&paths.dir).is_err() {
        return;
    }
    if std::fs::copy(&legacy_store, paths.store()).is_err() {
        return;
    }
    crate::perms::restrict_file(&paths.store());
    if legacy.join("audit.log").exists() && !paths.audit().exists() {
        let _ = std::fs::copy(legacy.join("audit.log"), paths.audit());
    }
    eprintln!("ai-vault: 已把共享库从 {} 复制到 {}（旧文件保留）", legacy.display(), paths.dir.display());
}

fn dispatch(cmd: Cmd, paths: &Paths, json: bool) -> Outcome {
    let out = Out { json };
    match cmd {
        Cmd::Path => {
            out.json_value(json!({ "path": paths.store(), "dir": paths.dir, "sessions": paths.sessions() }));
            out.text(paths.store().display().to_string());
            Ok(())
        }
        Cmd::Rekey { password_stdin } => rekey(paths, &out, password_stdin),
        Cmd::Doctor => doctor(paths, &out),
        Cmd::Init { password_stdin, requester, idle_min } => init(paths, &out, password_stdin, &requester, idle_min),
        Cmd::Unlock { password_stdin, requester, idle_min } => {
            unlock(paths, &out, password_stdin, &requester, idle_min)
        }
        Cmd::Approval { action, item_id, token } => {
            let decision = action.decide(item_id.as_deref(), || -> Result<_, Fault> {
                let session = load_session(paths, token.as_deref())?;
                Ok(payload_with(&session, &open_store(paths)?)?.config)
            })?;
            out.value(json!(decision), || format!("{:?} ({})", decision.effect, decision.rule));
            Ok(())
        }
        Cmd::Settings { key, value, password_stdin, token } => {
            settings(paths, &out, token.as_deref(), key.as_deref(), value.as_deref(), None, password_stdin)
        }
        Cmd::BwUnlock { entry, bw_password_stdin, token } => {
            bw_unlock(paths, &out, token.as_deref(), &entry, bw_password_stdin)
        }
        Cmd::BwSession { action, token } => sealed_session(paths, &out, Kind::Bitwarden, &action, token.as_deref()),
        Cmd::EnteSession { action, token } => sealed_session(paths, &out, Kind::Ente, &action, token.as_deref()),
        Cmd::Mode { action, value, hours, password_stdin, token } => {
            mode(paths, &out, token.as_deref(), &action, value.as_deref(), hours, password_stdin)
        }
        Cmd::Status { token, requester } => status(paths, &out, token, requester.as_deref()),
        Cmd::PromptLock => hold_prompt_lock(paths, &out),
        Cmd::BwSessionLock => hold_bw_session_lock(paths, &out),
        Cmd::PromptPassword { every, init } => prompt_password(paths, &out, every, init),
        Cmd::Lock { token, all } => lock(paths, &out, token, all),
        Cmd::List { token } => list(paths, &out, token),
        Cmd::Get { name, token, reason, answer_stdin, approval } => {
            get(paths, &out, token, &name, reason.as_deref(), answer_stdin, approval)
        }
        Cmd::Add { name, r#type, username, uri, notes, fields, secrets, secrets_stdin, password_stdin, yes, token } => {
            add(
                paths,
                &out,
                token,
                AddRequest { name, r#type, username, uri, notes, fields, secrets, secrets_stdin, password_stdin, yes },
            )
        }
        Cmd::LinkBitwarden { token, yes } => link_bitwarden(paths, &out, token.as_deref(), yes),
        Cmd::Save { token, file, yes } => save(paths, &out, token, file, yes),
        Cmd::Remove { name, yes, token } => remove(paths, &out, token, &name, yes),
        Cmd::Grant { name, minutes, password_stdin, token } => {
            grant(paths, &out, token, &name, minutes, password_stdin)
        }
        Cmd::Revoke { name, all, token } => revoke(paths, &out, token, name.as_deref(), all),
        Cmd::Audit { n } => audit_entries(paths, &out, n),
        Cmd::Import { file, yes, token } => import_file(paths, &out, token, &file, yes),
    }
}

struct Out {
    json: bool,
}

impl Out {
    fn json_value(&self, value: serde_json::Value) {
        if self.json {
            println!("{}", serde_json::to_string(&value).unwrap_or_else(|_| "{}".into()));
        }
    }

    fn text(&self, text: impl AsRef<str>) {
        if !self.json {
            println!("{}", text.as_ref());
        }
    }

    fn value(&self, value: serde_json::Value, human: impl FnOnce() -> String) {
        if self.json {
            self.json_value(value);
        } else {
            self.text(human());
        }
    }
}

fn idle_ms(minutes: Option<i64>) -> i64 {
    minutes.map(|m| m.clamp(1, 600) * 60_000).unwrap_or(IDLE_MS_DEFAULT)
}

/// How long a token made now stays valid. `--idle-min` keeps the old
/// idle-based behaviour; otherwise the machine's mode decides:
///   never   -> no deadline (and the token is stored machine-wide)
///   time    -> absolute deadline, `hours` from now
///   session -> no deadline, with a 7-day ceiling in case an agent dies
///              without locking
fn policy(idle_min: Option<i64>, config: &config::Config) -> (i64, Option<i64>, UnlockPolicy) {
    let policy = config.unlock;
    if let Some(minutes) = idle_min {
        return (idle_ms(Some(minutes)), None, policy);
    }
    let now = session::now_ms();
    match policy.mode {
        UnlockMode::Never => (0, None, policy),
        UnlockMode::Time => (0, Some(now + policy.hours.clamp(1, 24 * 90) * 3_600_000), policy),
        UnlockMode::Session => (0, Some(now + 24 * 3_600_000), policy),
        // Every: no token is minted at all (see load_session / unlock).
        UnlockMode::Every => (0, None, policy),
    }
}

// ---------------------------------------------------------------- input

static MASTER_PASSWORD_STDIN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

fn password_from_env() -> Option<zeroize::Zeroizing<String>> {
    std::env::var("AI_VAULT_PASSWORD").ok().filter(|p| !p.is_empty()).map(zeroize::Zeroizing::new)
}

thread_local! {
    /// The password an `every` call was opened with, for the one call only:
    /// a settings change that must verify the master password reuses it
    /// instead of asking for the same password twice.
    static EVERY_PASSWORD: std::cell::RefCell<Option<zeroize::Zeroizing<String>>> = const { std::cell::RefCell::new(None) };
}

/// The master password for this call, in `every` mode. Never written anywhere.
fn master_password_for_call(paths: &Paths) -> Result<zeroize::Zeroizing<String>, Fault> {
    master_password_from(
        paths,
        tr("master password (asked on every call)", "主密码（每次调用都会问）"),
        MASTER_PASSWORD_STDIN.get().copied().unwrap_or(false),
    )
}

/// The password for a verification: the environment a host passed, then
/// stdin, then a window. A host that passed nothing is told to ask.
fn master_password_from(paths: &Paths, why: &str, password_stdin: bool) -> Result<zeroize::Zeroizing<String>, Fault> {
    if let Some(password) = password_from_env() {
        return Ok(password);
    }
    if password_stdin {
        return read_password().map(zeroize::Zeroizing::new);
    }
    if is_host() {
        return Err(Fault::NeedsUi("password"));
    }
    ask_password(paths, tr("ai-vault · master password", "ai-vault · 主密码"), why).map(zeroize::Zeroizing::new)
}

fn read_password() -> Result<String, Fault> {
    let line = read_line()?;
    let password = line.trim_end_matches(['\r', '\n']).to_string();
    if password.is_empty() {
        return Err(Fault::Usage("empty password on stdin".into()));
    }
    Ok(password)
}

fn read_line() -> Result<String, Fault> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|e| Fault::Error(format!("cannot read stdin: {e}")))?;
    Ok(line)
}

fn read_stdin_text() -> Result<String, Fault> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).map_err(|e| Fault::Error(format!("cannot read stdin: {e}")))?;
    Ok(text)
}

/// A yes/no answer from stdin, used when the host UI already asked the user.
/// The answer a host relays is bound to this token, this entry and this
/// yes/no, under the host secret: a replay against another entry, or a
/// flipped answer, fails.
fn approval_ok(secret: &str, token: &str, entry: &str, answer: bool, hex_mac: &str) -> bool {
    use hmac::{Hmac, Mac};
    let message = format!("allow:{token}:{}:{}", entry.to_lowercase(), if answer { "y" } else { "n" });
    let Ok(mut hasher) = <Hmac<sha2::Sha256> as Mac>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    hasher.update(message.as_bytes());
    let expected: String = hasher.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
    expected.len() == hex_mac.len() && expected.bytes().zip(hex_mac.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}

fn read_approval() -> Result<bool, Fault> {
    let answer = read_line()?.trim().to_lowercase();
    Ok(matches!(answer.as_str(), "y" | "yes" | "allow" | "允许" | "1" | "true"))
}

/// The master password, in a window that can show what was typed: a typo in it
/// is expensive.
/// Ask for a master password in a window.
///
/// Takes the store's prompt lock first, so two agents asking at the same
/// moment queue up instead of opening two windows. A window may last ten
/// minutes while a human types, so this does not wait: the second caller is
/// told that a window is already open.
fn acquire_prompt_lock(paths: &Paths) -> Result<session::PromptLock, Fault> {
    session::PromptLock::try_acquire(paths)?.ok_or_else(|| {
        Fault::Error(
            tr(
                "another password window is already open for this store — answer it, or close it, and try again",
                "这个库已经有一个密码窗口开着——先处理它，再重试",
            )
            .into(),
        )
    })
}

/// Race the blocking OS lock against the host disconnecting. This command is a
/// dedicated process, so returning on EOF or timeout also stops a blocked worker.
fn hold_bw_session_lock(paths: &Paths, out: &Out) -> Outcome {
    use std::sync::mpsc;
    use std::time::Duration;

    enum Event {
        Lock(Result<session::PromptLock, String>),
        Closed(io::Result<u64>),
    }
    let paths = Paths { dir: paths.dir.clone() };
    let (tx, events) = mpsc::channel();
    let control = tx.clone();
    std::thread::spawn(move || {
        let result = io::copy(&mut io::stdin().lock(), &mut io::sink());
        let _ = control.send(Event::Closed(result));
    });
    std::thread::spawn(move || {
        let _ = tx.send(Event::Lock(session::PromptLock::bitwarden(&paths)));
    });
    let mut guard = None;
    loop {
        let event = if guard.is_some() {
            events.recv().map_err(|_| Fault::Error("lost Bitwarden lock control pipe".into()))?
        } else {
            events
                .recv_timeout(Duration::from_secs(180))
                .map_err(|_| Fault::Error("cannot acquire Bitwarden session lock within 180 seconds".into()))?
        };
        match event {
            Event::Lock(result) => {
                guard = Some(result?);
                out.value(json!({ "ok": true }), || "ready".into());
            }
            Event::Closed(result) => {
                // A host that queued for the lock and left before it was held
                // never saw "ready": JSON mode still owes its one object.
                if result.is_ok() && guard.is_none() {
                    out.json_value(json!({ "ok": false, "cancelled": true }));
                }
                return result.map(|_| ()).map_err(|e| Fault::Error(format!("cannot read stdin: {e}")));
            }
        }
    }
}

fn hold_prompt_lock(paths: &Paths, out: &Out) -> Outcome {
    let _window = acquire_prompt_lock(paths)?;
    out.value(json!({ "ok": true }), || "ready".into());
    io::copy(&mut io::stdin().lock(), &mut io::sink()).map_err(|e| Fault::Error(format!("cannot read stdin: {e}")))?;
    Ok(())
}

fn prompt_password(paths: &Paths, out: &Out, every: bool, init: bool) -> Outcome {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    if !out.json || !is_host() {
        return Err(Fault::Usage("prompt-password is for a host using --json and a control pipe".into()));
    }
    let _window = acquire_prompt_lock(paths)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let control = Arc::clone(&cancelled);
    std::thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        control.store(true, Ordering::Release);
    });
    let ask = |title: &str, label: &str| -> Result<String, Fault> {
        let answer = dialog::supervised_password(title, label, &cancelled);
        if cancelled.load(Ordering::Acquire) {
            return Err(Fault::Denied("cancelled".into()));
        }
        match answer {
            Answer::Value(password) => Ok(password),
            Answer::Cancelled => Err(Fault::Denied("cancelled".into())),
            Answer::NoUi => Err(Fault::NeedsUi("password")),
        }
    };
    let password = if init {
        let first = ask(
            tr("ai-vault · set master password", "ai-vault · 创建主密码"),
            tr("at least 8 characters", "至少 8 位"),
        )?;
        check_master_password(&first)?;
        let again =
            ask(tr("ai-vault · confirm master password", "ai-vault · 确认主密码"), tr("type it again", "再输入一次"))?;
        if again != first {
            return Err(Fault::Denied("the two passwords do not match".into()));
        }
        first
    } else {
        let label = if every {
            tr("master password (asked on every call)", "主密码（每次调用都会问）")
        } else {
            tr("local store master password", "本地库主密码")
        };
        ask(tr("ai-vault · unlock", "ai-vault · 解锁"), label)?
    };
    out.json_value(json!({ "password": password }));
    Ok(())
}

fn ask_password(paths: &Paths, title: &str, label: &str) -> Result<String, Fault> {
    let _window = acquire_prompt_lock(paths)?;
    match dialog::prompt_secret(title, label, true) {
        Answer::Value(value) => Ok(value),
        Answer::Cancelled => Err(Fault::Denied("cancelled: no password entered".into())),
        Answer::NoUi => Err(Fault::NeedsUi("password")),
    }
}

/// The same, but when no window can open the `needs-ui` line names the field,
/// so a host can title its own dialog and send the value back as `--secret`.
/// The field is reported in the error's text, which the host reads after the
/// `needs-ui: password` line.
fn ask_field_password(field: &str, title: &str, label: &str) -> Result<String, Fault> {
    match dialog::prompt_secret(title, label, false) {
        Answer::Value(value) => Ok(value),
        Answer::Cancelled => Err(Fault::Denied("cancelled: no password entered".into())),
        Answer::NoUi => Err(Fault::NeedsUiField(field.to_string())),
    }
}

// ---------------------------------------------------------------- store access

fn open_store(paths: &Paths) -> Result<crypto::StoreFile, Fault> {
    crypto::read_store(&paths.store())?.ok_or_else(|| {
        Fault::Error(format!("vault is not initialized — run `ai-vault init` (store: {})", paths.store().display()))
    })
}

fn items_with(session: &Session, store: &crypto::StoreFile) -> Result<Vec<Item>, Fault> {
    Ok(payload_with(session, store)?.items)
}

fn payload_with(session: &Session, store: &crypto::StoreFile) -> Result<crypto::Payload, Fault> {
    let key = session.key().ok_or_else(|| Fault::Auth("session token has no usable key — unlock again".into()))?;
    let payload = crypto::open_with_key(store, &key).map_err(|e| match e {
        crypto::OpenError::WrongPassword => {
            Fault::Auth("the store does not open with this session — unlock again".into())
        }
        crypto::OpenError::Broken(message) => Fault::Error(message),
    })?;
    let valid_kind = match payload.config.unlock.mode {
        UnlockMode::Every => session.kind == session::SessionKind::Every,
        UnlockMode::Never => session.kind != session::SessionKind::Every,
        _ => session.kind == session::SessionKind::Normal,
    };
    if session.store_id != crypto::store_id(store) || session.epoch != payload.config.session_epoch || !valid_kind {
        return Err(Fault::Auth("the vault unlock policy changed — unlock again".into()));
    }
    Ok(payload)
}

/// Write the settings back into the store under this session's key.
fn config_write(
    paths: &Paths,
    session: &Session,
    previous: &config::Config,
    config: &config::Config,
    provider: Option<Kind>,
) -> Result<(), Fault> {
    let _guard = StoreLock::acquire(paths)?;
    let store = open_store(paths)?;
    let payload = revalidate_session(paths, session, &store)?;
    if payload.config != *previous {
        return Err(Fault::Error("vault settings changed during this call — try again".into()));
    }
    let key = session.key().ok_or_else(|| Fault::Auth("session token has no usable key — unlock again".into()))?;
    let change = if let Some(kind) = provider {
        let old = provider_policy(previous, kind);
        let new = provider_policy(config, kind);
        // Until both files are committed, an existing key must satisfy both
        // policies. In particular, moving away from session cannot revive it.
        let policy = match (old.unlock, new.unlock) {
            (UnlockMode::Session, _) => old,
            (_, UnlockMode::Session) => new,
            (UnlockMode::Time, UnlockMode::Time) => config::StorePolicy { hours: old.hours.min(new.hours), ..new },
            (UnlockMode::Time, _) => old,
            _ => new,
        };
        sealed::policy_change(paths, kind, policy)?
    } else {
        None
    };
    let bytes = encode_config(&store, &key, &payload.items, config)?;
    match change {
        Some(change) => change.commit(paths, &bytes)?,
        None => crypto::write_atomic(&paths.store(), &bytes)?,
    }
    Ok(())
}

fn write_config(
    paths: &Paths,
    store: &crypto::StoreFile,
    key: &[u8; 32],
    items: &[Item],
    config: &config::Config,
) -> Result<(), String> {
    crypto::write_atomic(&paths.store(), &encode_config(store, key, items, config)?)
}

fn encode_config(
    store: &crypto::StoreFile,
    key: &[u8; 32],
    items: &[Item],
    config: &config::Config,
) -> Result<Vec<u8>, String> {
    let salt = crypto::hex_to_bytes(&store.salt).ok_or_else(|| "vault salt is corrupt".to_string())?;
    let mut sealed = crypto::seal(&salt, store.kdf(), key, items, config)?;
    sealed.salt.clone_from(&store.salt);
    serde_json::to_vec(&sealed).map_err(|e| format!("cannot serialize store: {e}"))
}

/// The secret the host process (pi/omp extension) holds and passes to each
/// CLI call through the environment. A bare `ai-vault` typed by a human has
/// none, which is fine: that caller never needs to relay an approval.
fn host_secret() -> Option<String> {
    std::env::var("AI_VAULT_HOST_SECRET").ok().filter(|s| !s.is_empty())
}

/// What a session file is signed with: the host's memory-only secret when
/// the caller presented one, else the store's wrap key (a human at a terminal).
fn signer(paths: &Paths) -> Result<session::Signer, String> {
    match host_secret() {
        Some(secret) => Ok(session::Signer::Host(secret)),
        None => sealed::wrap_key_hex(paths).map(session::Signer::Wrap),
    }
}

/// Both keys, for checking a file against whichever one signed it.
fn signing_keys(paths: &Paths) -> (Option<String>, Option<String>) {
    (host_secret(), sealed::existing_wrap_key_hex(paths))
}

/// The host integration (the extension) is recognised by the secret it
/// presents: `AI_VAULT_HOST=1` alone only says "I would like to be a host"
/// and is treated like a human caller until it has a secret to sign with.
/// This keeps a half-configured host from getting a session it can neither
/// verify nor relay for.
fn secret_kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Bitwarden => "bitwarden",
        Kind::Ente => "ente",
    }
}

fn is_host() -> bool {
    std::env::var_os("AI_VAULT_HOST").is_some_and(|v| v == "1") && host_secret().is_some()
}

/// The auto session is the `never` mode token: no deadline, no password, and
/// it belongs to the machine rather than to one agent.
fn auto_session(paths: &Paths, store: &crypto::StoreFile) -> Option<Session> {
    let session = session::load_auto(paths).ok().flatten()?;
    payload_with(&session, store).ok().map(|_| session)
}

fn load_session(paths: &Paths, token: Option<&str>) -> Result<Session, Fault> {
    load_session_for(paths, token, None)
}

/// A tokenless command borrows a time unlock without creating a file. Only
/// status with an owning requester creates a session that outlives the call.
fn load_session_for(paths: &Paths, token: Option<&str>, requester: Option<&str>) -> Result<Session, Fault> {
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        let (host, wrap) = signing_keys(paths);
        let saved = session::load(paths, token, host.as_deref(), wrap.as_deref()).map_err(Fault::Auth)?;
        payload_with(&saved, &open_store(paths)?)?;
        return Ok(saved);
    }
    let store = open_store(paths)?;
    if let Some(auto) = auto_session(paths, &store) {
        return Ok(auto);
    }
    let keys = signing_keys(paths);
    if let Some(existing) = session::find_live(paths, &store, &keys, |candidate| {
        payload_with(candidate, &store).is_ok_and(|payload| payload.config.unlock.mode == UnlockMode::Time)
    }) {
        if let Some(requester) = requester {
            let _guard = StoreLock::acquire(paths)?;
            let current = open_store(paths)?;
            let (host, wrap) = signing_keys(paths);
            let source =
                session::load(paths, &existing.token, host.as_deref(), wrap.as_deref()).map_err(Fault::Auth)?;
            if payload_with(&source, &current)?.config.unlock.mode != UnlockMode::Time {
                return Err(Fault::Auth("the vault unlock policy changed — unlock again".into()));
            }
            let key = source.key().ok_or_else(|| Fault::Auth("session has no usable key".into()))?;
            let signer =
                source.resigner(host, wrap).ok_or_else(|| Fault::Auth("session has no usable signer".into()))?;
            let mut own =
                Session::new(requester, source.idle_ms, source.expires_at, &current, &key).with_epoch(source.epoch);
            own.sign(&signer);
            own.save(paths, &signer)?;
            return Ok(own);
        }
        let mut borrowed = existing;
        borrowed.requester = "cli".into();
        borrowed.expires_at = borrowed.expiry();
        borrowed.idle_ms = 0;
        borrowed.grants.clear();
        borrowed.signed_by = None;
        borrowed.mac = None;
        return Ok(borrowed);
    }
    // `vault.unlock = every`: no token exists by design. The password comes
    // with the call, opens the store in memory, and leaves with it. The hint
    // in the file header says to ask; the settings under the key decide.
    if store.ask_every {
        let password = master_password_for_call(paths)?;
        EVERY_PASSWORD.with(|cell| *cell.borrow_mut() = Some(password.clone()));
        let (payload, key) = crypto::open_with_passphrase(&store, &password).map_err(|e| match e {
            crypto::OpenError::WrongPassword => {
                audit::append(&paths.audit(), "every", "unlock_failed", None, Some("bad-password"));
                Fault::Auth("wrong master password".into())
            }
            crypto::OpenError::Broken(message) => Fault::Error(message),
        })?;
        // The hint only said "ask"; the settings under the key decide whether
        // this call is allowed to proceed without a token. A hint set on a
        // store whose real policy is not `every` is ignored (it asked for
        // nothing the policy did not already require).
        if payload.config.unlock.mode != UnlockMode::Every {
            return Err(Fault::Auth("vault is locked (no session token) — unlock first".into()));
        }
        audit::append(&paths.audit(), "every", "unlock", None, Some("every"));
        return Ok(Session::new(requester.unwrap_or("every"), 0, None, &store, &key)
            .with_kind(session::SessionKind::Every)
            .with_epoch(payload.config.session_epoch));
    }
    Err(Fault::Auth("vault is locked (no session token) — unlock first".into()))
}

/// Recheck the source of an unlock before committing a write under the store lock.
/// A borrowed time unlock has no grants, but keeps the source's token for this check.
fn current_session(paths: &Paths, session: &Session) -> Result<Session, Fault> {
    match session.kind {
        session::SessionKind::Normal => {
            let (host, wrap) = signing_keys(paths);
            session::load(paths, &session.token, host.as_deref(), wrap.as_deref()).map_err(Fault::Auth)
        }
        session::SessionKind::Auto => session::load_auto(paths)?
            .filter(|current| current.token == session.token)
            .ok_or_else(|| Fault::Auth("the machine-wide session was locked — unlock again".into())),
        session::SessionKind::Every => Ok(session.clone()),
    }
}

fn revalidate_session(paths: &Paths, session: &Session, store: &crypto::StoreFile) -> Result<crypto::Payload, Fault> {
    payload_with(&current_session(paths, session)?, store)
}

fn reusable(session: &Session) -> bool {
    session.kind == session::SessionKind::Auto
        || (session.kind == session::SessionKind::Normal && session.mac.is_some())
}

/// Apply only this operation's changes to the latest session. In particular,
/// refreshing activity cannot reintroduce a concurrently revoked grant.
fn update_session<F>(paths: &Paths, session: &Session, f: F) -> Result<Session, Fault>
where
    F: FnOnce(&mut Session, &crypto::Payload) -> Result<bool, Fault>,
{
    let _guard = StoreLock::acquire(paths)?;
    let mut current = current_session(paths, session)?;
    let payload = payload_with(&current, &open_store(paths)?)?;
    if !reusable(session) {
        let mut transient = session.clone();
        f(&mut transient, &payload)?;
        return Ok(transient);
    }
    // Resolve the signer before changing fields covered by a legacy MAC.
    let signer = if current.kind == session::SessionKind::Normal {
        let (host, wrap) = signing_keys(paths);
        Some(
            current
                .resigner(host, wrap)
                .ok_or_else(|| Fault::Auth("session has no usable signer — unlock again".into()))?,
        )
    } else {
        None
    };
    current.last_active = session::now_ms();
    current.prune_grants(current.last_active);
    let required = f(&mut current, &payload)?;
    let saved =
        if let Some(signer) = signer { current.save(paths, &signer) } else { session::save_auto(paths, &current) };
    if required {
        saved?;
    }
    Ok(current)
}

fn touch(paths: &Paths, session: &Session) -> Result<Session, Fault> {
    update_session(paths, session, |_, _| Ok(false))
}

/// Read-modify-write under one advisory lock. The closure never opens a dialog
/// (that would block every other agent for minutes).
fn mutate<F>(paths: &Paths, session: &Session, f: F) -> Result<(), Fault>
where
    F: FnOnce(&mut Vec<Item>, &str, &config::Config) -> Result<(), Fault>,
{
    let _guard = StoreLock::acquire(paths)?;
    let store = open_store(paths)?;
    let mut payload = revalidate_session(paths, session, &store)?;
    let now = store::now_iso();
    f(&mut payload.items, &now, &payload.config)?;
    let key = session.key().ok_or_else(|| Fault::Auth("session token has no usable key — unlock again".into()))?;
    write_config(paths, &store, &key, &payload.items, &payload.config)?;
    Ok(())
}

// ---------------------------------------------------------------- commands

/// Bring an older store up to the current KDF cost. Re-derives the key from
/// the password under the new parameters and re-seals; a `never`-mode
/// machine session, which holds the old key, is re-minted.
fn rekey(paths: &Paths, out: &Out, password_stdin: bool) -> Outcome {
    let store = open_store(paths)?;
    let password = if password_stdin {
        read_password()?
    } else {
        ask_password(
            paths,
            tr("ai-vault · upgrade key parameters", "ai-vault · 升级密钥参数"),
            tr("master password", "主密码"),
        )?
    };
    let (_, old_key) = crypto::open_with_passphrase(&store, &password).map_err(|e| match e {
        crypto::OpenError::WrongPassword => Fault::Auth("wrong master password".into()),
        crypto::OpenError::Broken(message) => Fault::Error(message),
    })?;
    let salt = crypto::hex_to_bytes(&store.salt).ok_or_else(|| Fault::Error("vault salt is corrupt".into()))?;
    let kdf = Kdf::default();
    let new_key = crypto::derive_key(&password, &salt, kdf).map_err(|e| Fault::Error(e.to_string()))?;
    let _guard = StoreLock::acquire(paths)?;
    let current = open_store(paths)?;
    let payload = crypto::open_with_key(&current, &old_key)
        .map_err(|_| Fault::Auth("the vault changed during rekey — try again".into()))?;
    let sealed = crypto::seal(&salt, kdf, &new_key, &payload.items, &payload.config)?;
    let bytes = serde_json::to_vec(&sealed).map_err(|e| Fault::Error(format!("cannot serialize store: {e}")))?;
    crypto::write_atomic(&paths.store(), &bytes)?;
    // Other live sessions hold the old key; they cannot open the new file and
    // will be told to unlock again. The machine session is simply re-minted.
    let _ = session::delete_auto(paths);
    if payload.config.unlock.mode == UnlockMode::Never {
        let auto = Session::new("rekey", 0, None, &sealed, &new_key)
            .with_kind(session::SessionKind::Auto)
            .with_epoch(payload.config.session_epoch);
        session::save_auto(paths, &auto)?;
    }
    audit::append(&paths.audit(), "cli", "rekey", None, Some(&format!("N={}", kdf.n)));
    let value = json!({ "ok": true, "kdf": { "N": kdf.n, "r": kdf.r, "p": kdf.p }, "was": { "N": store.kdf().n, "r": store.kdf().r, "p": store.kdf().p } });
    out.value(value, || format!("rekeyed: scrypt N {} -> {}", store.kdf().n, kdf.n));
    Ok(())
}

fn doctor(paths: &Paths, out: &Out) -> Outcome {
    session::ensure_session_dir(paths)?;
    let value = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "dir": paths.dir,
        "store": paths.store(),
        "initialized": paths.store().exists(),
        "sessions": paths.sessions(),
        "audit": paths.audit(),
        "display": dialog::has_display(),
        "zenity": which("zenity"),
        "auto": paths.auto_session().exists(),
        "kdf": crypto::read_store(&paths.store()).ok().flatten().map(|s| s.kdf().n),
    });
    out.value(value.clone(), || {
        let mut lines = Vec::new();
        for (key, item) in value.as_object().into_iter().flatten() {
            lines.push(format!("{key}: {}", item.as_str().map(str::to_string).unwrap_or_else(|| item.to_string())));
        }
        lines.join("\n")
    });
    Ok(())
}

fn which(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

/// What a master password must be, and a word of advice on what it should be.
/// One key derives the store's key, so its strength is the strength of the
/// whole store; the floor is eight characters, as it has always been.
fn check_master_password(password: &str) -> Result<(), Fault> {
    let length = password.chars().count();
    if length < 8 {
        return Err(Fault::Usage(
            tr("the master password must be at least 8 characters", "主密码至少需要 8 个字符").to_string(),
        ));
    }
    let classes = [
        password.chars().any(|c| c.is_ascii_lowercase()),
        password.chars().any(|c| c.is_ascii_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    let strong = length >= 16 || (length >= 12 && classes >= 3);
    if !strong {
        eprintln!(
            "ai-vault: {}",
            tr(
                "advice: a passphrase of four unrelated words is both stronger and easier to remember than a short password.",
                "建议：四个互不相关的词组成的长口令，比短短一个密码既更安全也更好记。",
            )
        );
    }
    Ok(())
}

fn init(paths: &Paths, out: &Out, password_stdin: bool, requester: &str, idle_min: Option<i64>) -> Outcome {
    if paths.store().exists() {
        return Err(Fault::Error(format!("vault already initialized — {}", paths.store().display())));
    }
    let password = if password_stdin {
        read_password()?
    } else {
        let first = ask_password(
            paths,
            tr("ai-vault · set master password", "ai-vault · 创建主密码"),
            tr(
                "Choose a long passphrase, not a word: this one key protects every secret in the store.",
                "请选一句足够长的口令，而不是一个单词：这一把钥匙保护库里所有密码。",
            ),
        )?;
        check_master_password(&first)?;
        let again = ask_password(
            paths,
            tr("ai-vault · confirm master password", "ai-vault · 确认主密码"),
            tr("type it again", "再输入一次"),
        )?;
        if again != first {
            return Err(Fault::Denied("the two passwords do not match".into()));
        }
        first
    };
    if password.len() < 8 {
        return Err(Fault::Usage("the master password must be at least 8 characters".into()));
    }

    let salt = crypto::random_bytes::<16>();
    let kdf = Kdf::default();
    let key = crypto::derive_key(&password, &salt, kdf).map_err(|e| Fault::Error(e.to_string()))?;
    let mut config = config::Config::default();
    if let Some(legacy) = config::take_legacy(paths) {
        config = legacy;
    }
    let sealed = crypto::seal(&salt, kdf, &key, &[], &config)?;
    let _guard = StoreLock::acquire(paths)?;
    if paths.store().exists() {
        return Err(Fault::Error("vault already initialized".into()));
    }
    let bytes = serde_json::to_vec(&sealed).map_err(|e| Fault::Error(format!("cannot serialize store: {e}")))?;
    crypto::write_atomic(&paths.store(), &bytes)?;
    session::ensure_session_dir(paths)?;
    let (idle, deadline, policy) = policy(idle_min, &config);
    let session = Session::new(requester, idle, deadline, &sealed, &key).with_epoch(config.session_epoch);
    match policy.mode {
        UnlockMode::Never => {
            session::save_auto(paths, &session.clone().with_kind(session::SessionKind::Auto))?;
        }
        UnlockMode::Every => {
            // Nothing is kept: every later call brings its own password.
        }
        _ => {
            let signer = signer(paths)?;
            session.save(paths, &signer)?;
        }
    }
    audit::append(&paths.audit(), requester, "init", None, None);
    let value = json!({
        "ok": true,
        "path": paths.store(),
        // In `every` there is no token to hand back; the host asks per call.
        "token": if policy.mode == UnlockMode::Every { None } else { Some(session.token.clone()) },
        "hostSecret": if matches!(policy.mode, UnlockMode::Never | UnlockMode::Every) || !is_host() { None } else { host_secret() },
        "expiresAt": session.expiry(),
        "items": 0,
        "mode": policy.mode.as_str(),
        "auto": policy.mode == UnlockMode::Never,
    });
    out.value(value, || format!("created {}", paths.store().display()));
    Ok(())
}

fn unlock(paths: &Paths, out: &Out, password_stdin: bool, requester: &str, idle_min: Option<i64>) -> Outcome {
    let store = open_store(paths)?;
    let password = if password_stdin {
        read_password()?
    } else {
        ask_password(
            paths,
            tr("ai-vault · unlock", "ai-vault · 解锁"),
            tr("local store master password", "本地库主密码"),
        )?
    };
    let (_, key) = crypto::open_with_passphrase(&store, &password).map_err(|e| match e {
        crypto::OpenError::WrongPassword => {
            audit::append(&paths.audit(), requester, "unlock_failed", None, Some("bad-password"));
            Fault::Auth("wrong master password".into())
        }
        crypto::OpenError::Broken(message) => Fault::Error(message),
    })?;
    let _guard = StoreLock::acquire(paths)?;
    let store = open_store(paths)?;
    let mut payload = crypto::open_with_key(&store, &key)
        .map_err(|_| Fault::Auth("the vault changed during unlock — try again".into()))?;
    // A plaintext config.json from an older version is brought inside the
    // store now that the password has been verified — minus anything that
    // lowers protection, which a file edit must never grant.
    if payload.config.session_epoch.is_none() && payload.config.unlock.mode != UnlockMode::Every {
        if let Some(mut legacy) = config::take_legacy(paths) {
            if legacy.unlock.mode == UnlockMode::Every {
                legacy.session_epoch = Some(u64::from_le_bytes(crypto::random_bytes()));
            }
            payload.config = legacy;
            write_config(paths, &store, &key, &payload.items, &payload.config)?;
            if payload.config.unlock.mode == UnlockMode::Every {
                session::delete_all_of(paths, &store);
                session::delete_auto(paths);
            }
        }
    } else if store.v == 1 && payload.config.session_epoch.is_some() {
        // v0.16.0 wrote epochs into v1 stores. Protect them on the first
        // password unlock, even if no settings or entries need to change.
        write_config(paths, &store, &key, &payload.items, &payload.config)?;
    }
    // The extension's own config.json, from before its knobs moved in here, is
    // carried in on the first password unlock. A switch that lowers protection
    // keeps its default, as above.
    if let Some(extension) = config::take_extension_legacy(paths) {
        if payload.config.extension != extension {
            payload.config.extension = extension;
            write_config(paths, &store, &key, &payload.items, &payload.config)?;
        }
    }
    // A damaged provider file must not stop the local vault from unlocking.
    let _ = sealed::reconcile(paths, Kind::Bitwarden, payload.config.bitwarden.store);
    let _ = sealed::reconcile(paths, Kind::Ente, payload.config.ente.store);
    session::ensure_session_dir(paths)?;
    session::sweep(paths);
    let (idle, deadline, policy) = policy(idle_min, &payload.config);
    // The host brings its own secret (so the same process can sign later
    // calls); everyone else is signed with the wrap key.
    let session = Session::new(requester, idle, deadline, &store, &key).with_epoch(payload.config.session_epoch);
    match policy.mode {
        UnlockMode::Never => {
            session::save_auto(paths, &session.clone().with_kind(session::SessionKind::Auto))?;
        }
        UnlockMode::Every => {
            // Nothing is kept: every later call brings its own password.
        }
        _ => {
            let signer = signer(paths)?;
            session.save(paths, &signer)?;
        }
    }
    audit::append(&paths.audit(), requester, "unlock", None, Some(policy.mode.as_str()));
    let value = json!({
        "ok": true,
        "token": if policy.mode == UnlockMode::Every { None } else { Some(session.token.clone()) },
        "hostSecret": if matches!(policy.mode, UnlockMode::Never | UnlockMode::Every) || !is_host() { None } else { host_secret() },
        "expiresAt": session.expiry(),
        "items": payload.items.len(),
        "requester": requester,
        "mode": policy.mode.as_str(),
        "auto": policy.mode == UnlockMode::Never,
        "path": paths.store(),
    });
    out.value(value, || format!("unlocked {} ({} entries)", paths.store().display(), payload.items.len()));
    Ok(())
}

/// Dotted setting names, with the aliases a human is likely to type.
fn setting_key(raw: &str) -> Option<&'static str> {
    match raw.trim().to_lowercase().as_str() {
        "vault.unlock" | "vault.mode" | "unlock" | "mode" => Some("vault.unlock"),
        "vault.hours" | "hours" => Some("vault.hours"),
        "vault.confirm" | "confirm" => Some("vault.confirm"),
        "vault.confirmcreate" => Some("vault.confirmCreate"),
        "vault.confirmedit" => Some("vault.confirmEdit"),
        "bitwarden.confirmcreate" | "bw.confirmcreate" => Some("bitwarden.confirmCreate"),
        "bitwarden.confirmedit" | "bw.confirmedit" => Some("bitwarden.confirmEdit"),
        "bitwarden.allowids" | "bw.allowids" => Some("bitwarden.allowIds"),
        "bitwarden.unlock" | "bitwarden.mode" | "bw.unlock" | "bw.mode" => Some("bitwarden.unlock"),
        "bitwarden.hours" | "bw.hours" => Some("bitwarden.hours"),
        "bitwarden.import" | "bw.import" | "import" => Some("bitwarden.import"),
        "bitwarden.confirm" | "bw.confirm" => Some("bitwarden.confirm"),
        "ente.unlock" | "ente.mode" => Some("ente.unlock"),
        "ente.hours" => Some("ente.hours"),
        "ente.confirm" => Some("ente.confirm"),
        "extension.autolockminutes" | "extension.autolock" | "autolockminutes" | "autolock" => {
            Some("extension.autoLockMinutes")
        }
        "extension.keeponresume" | "keeponresume" => Some("extension.keepOnResume"),
        "extension.clipboardclearseconds" | "extension.clipboard" => Some("extension.clipboardClearSeconds"),
        "extension.allowreveal" | "allowreveal" => Some("extension.allowReveal"),
        "extension.maxinjecteden" | "maxinjecteden" => Some("extension.maxInjectedEnv"),
        _ => None,
    }
}

/// `true`/`false` as a human types it.
fn parse_bool(raw: &str) -> Option<bool> {
    match raw {
        "true" | "1" | "yes" | "on" | "ask" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn settings_value(config: &config::Config, paths: &Paths) -> serde_json::Value {
    let bw_saved = sealed::load(paths, Kind::Bitwarden).ok().flatten();
    let ente_saved = sealed::load(paths, Kind::Ente).ok().flatten();
    json!({
        "ok": true,
        "vault": {
            "unlock": config.unlock.mode.as_str(),
            "hours": config.unlock.hours,
            "confirm": config.unlock.confirm,
            "confirmCreate": config.approvals.vault_create,
            "confirmEdit": config.approvals.vault_edit,
            "auto": paths.auto_session().exists(),
        },
        "bitwarden": {
            "unlock": config.bitwarden.store.unlock.as_str(),
            "hours": config.bitwarden.store.hours,
            "import": config.bitwarden.import.as_str(),
            "confirm": config.bitwarden.confirm,
            "confirmCreate": config.approvals.bw_create,
            "confirmEdit": config.approvals.bw_edit,
            "allowIds": config.approvals.bw_allow_ids,
            "persisted": bw_saved.is_some(),
            "expiresAt": bw_saved.as_ref().and_then(|s| s.expires_at),
        },
        "ente": {
            "unlock": config.ente.store.unlock.as_str(),
            "hours": config.ente.store.hours,
            "confirm": config.ente.confirm,
            "persisted": ente_saved.is_some(),
            "expiresAt": ente_saved.as_ref().and_then(|s| s.expires_at),
        },
        "extension": {
            "autoLockMinutes": config.extension.auto_lock_minutes,
            "keepOnResume": config.extension.keep_on_resume,
            "clipboardClearSeconds": config.extension.clipboard_clear_seconds,
            "allowReveal": config.extension.allow_reveal,
            "maxInjectedEnv": config.extension.max_injected_env,
        },
    })
}

fn settings_human(config: &config::Config, paths: &Paths) -> String {
    let yes_no = |yes: bool| tr(if yes { "yes" } else { "no" }, if yes { "有" } else { "无" });
    [
        format!("vault.unlock: {}   (every | time | never)", config.unlock.mode.as_str()),
        format!("vault.confirmCreate: {}", config.approvals.vault_create),
        format!("vault.confirmEdit: {}", config.approvals.vault_edit),
        format!("vault.hours: {}{}", config.unlock.hours, tr("   (time mode)", "   (time 模式)")),
        format!(
            "vault.confirm: {}{}",
            config.unlock.confirm,
            tr("   (a window per read while unlocked)", "   （解锁后每次读取弹确认窗）")
        ),
        format!(
            "{} {}",
            tr("vault machine-wide session:", "vault 机器级会话:"),
            if paths.auto_session().exists() { tr("yes (no password)", "有（免密）") } else { tr("no", "无") }
        ),
        format!("bitwarden.unlock: {}   (never | time)", config.bitwarden.store.unlock.as_str()),
        format!("bitwarden.hours: {}", config.bitwarden.store.hours),
        format!("bitwarden.import: {}   (ask | always | never)", config.bitwarden.import.as_str()),
        format!("bitwarden.allowIds: {}", config.approvals.bw_allow_ids.join(",")),
        format!("bitwarden.confirmCreate: {}", config.approvals.bw_create),
        format!("bitwarden.confirmEdit: {}", config.approvals.bw_edit),
        format!(
            "bitwarden.confirm: {}{}",
            config.bitwarden.confirm,
            tr("   (Allow before each direct secret use)", "   （每次直接使用密钥前弹 Allow）")
        ),
        {
            let bw = match sealed::load(paths, Kind::Bitwarden).ok().flatten() {
                Some(saved) => match saved.expires_at {
                    Some(at) => tr_owned(
                        format!("yes (expires in {} min)", ((at - session::now_ms()) / 60_000).max(0)),
                        format!("有（{} 分钟后过期）", ((at - session::now_ms()) / 60_000).max(0)),
                    ),
                    None => tr("yes (no expiry)", "有（不过期）").to_string(),
                },
                None => tr("no", "无").to_string(),
            };
            format!("{} {}", tr("bitwarden persisted session:", "bitwarden 已落盘的会话:"), bw)
        },
        format!("ente.unlock: {}   (never | time)", config.ente.store.unlock.as_str()),
        format!("ente.hours: {}", config.ente.store.hours),
        format!(
            "ente.confirm: {}{}",
            config.ente.confirm,
            tr("   (Allow before each code)", "   （每次读取验证码前弹 Allow）")
        ),
        format!(
            "{} {}",
            tr("ente persisted key:", "ente 已落盘的密钥:"),
            yes_no(sealed::load(paths, Kind::Ente).ok().flatten().is_some())
        ),
        format!(
            "extension.autoLockMinutes: {}{}",
            config.extension.auto_lock_minutes,
            tr("   (0 = the whole session)", "   （0 = 整个会话）")
        ),
        format!("extension.keepOnResume: {}", config.extension.keep_on_resume),
        format!(
            "extension.clipboardClearSeconds: {}{}",
            config.extension.clipboard_clear_seconds,
            tr("   (0 = never clear)", "   （0 = 不自动清除）")
        ),
        format!(
            "extension.allowReveal: {}{}",
            config.extension.allow_reveal,
            tr("   (bw_reveal: plain text to the model)", "   （bw_reveal：明文给模型）")
        ),
        format!("extension.maxInjectedEnv: {}", config.extension.max_injected_env),
    ]
    .join("\n")
}

fn settings(
    paths: &Paths,
    out: &Out,
    token: Option<&str>,
    key: Option<&str>,
    value: Option<&str>,
    hours: Option<i64>,
    password_stdin: bool,
) -> Outcome {
    // The settings live inside the store's ciphertext: reading them needs the
    // store's key, i.e. an unlocked session. That is the whole point — there
    // is no file an agent could edit.
    let session = load_session(paths, token)?;
    let store = open_store(paths)?;
    let previous = payload_with(&session, &store)?.config;
    let mut config = previous.clone();

    let Some(raw_key) = key.filter(|k| !k.trim().is_empty()) else {
        let value = settings_value(&config, paths);
        out.value(value, || settings_human(&config, paths));
        return Ok(());
    };
    let key = setting_key(raw_key).ok_or_else(|| {
        Fault::Usage(format!(
            "unknown setting \"{raw_key}\" — vault.unlock, vault.hours, vault.confirm, vault.confirmCreate, vault.confirmEdit, bitwarden.unlock, bitwarden.hours, bitwarden.import, bitwarden.confirm, bitwarden.allowIds, bitwarden.confirmCreate, bitwarden.confirmEdit, ente.unlock, ente.hours, ente.confirm, extension.autoLockMinutes, extension.keepOnResume, extension.clipboardClearSeconds, extension.allowReveal, extension.maxInjectedEnv"
        ))
    })?;

    let Some(raw_value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        let shown = match key {
            "vault.unlock" => config.unlock.mode.as_str().to_string(),
            "vault.hours" => config.unlock.hours.to_string(),
            "vault.confirm" => config.unlock.confirm.to_string(),
            "vault.confirmCreate" => config.approvals.vault_create.to_string(),
            "vault.confirmEdit" => config.approvals.vault_edit.to_string(),
            "bitwarden.confirmCreate" => config.approvals.bw_create.to_string(),
            "bitwarden.confirmEdit" => config.approvals.bw_edit.to_string(),
            "bitwarden.allowIds" => config.approvals.bw_allow_ids.join(","),
            "bitwarden.unlock" => config.bitwarden.store.unlock.as_str().to_string(),
            "bitwarden.hours" => config.bitwarden.store.hours.to_string(),
            "bitwarden.import" => config.bitwarden.import.as_str().to_string(),
            "bitwarden.confirm" => config.bitwarden.confirm.to_string(),
            "ente.unlock" => config.ente.store.unlock.as_str().to_string(),
            "ente.hours" => config.ente.store.hours.to_string(),
            "ente.confirm" => config.ente.confirm.to_string(),
            "extension.autoLockMinutes" => config.extension.auto_lock_minutes.to_string(),
            "extension.keepOnResume" => config.extension.keep_on_resume.to_string(),
            "extension.clipboardClearSeconds" => config.extension.clipboard_clear_seconds.to_string(),
            "extension.allowReveal" => config.extension.allow_reveal.to_string(),
            "extension.maxInjectedEnv" => config.extension.max_injected_env.to_string(),
            _ => config.bitwarden.import.as_str().to_string(),
        };
        out.value(json!({ "ok": true, "key": key, "value": shown }), || format!("{key}: {shown}"));
        return Ok(());
    };

    match key {
        "vault.unlock" => {
            config = set_unlock_policy(paths, &session, &store, raw_value, hours, password_stdin)?;
        }
        "vault.hours" | "bitwarden.hours" | "ente.hours" => {
            let hours = raw_value
                .parse::<i64>()
                .map_err(|_| Fault::Usage(format!("\"{raw_value}\" is not a number of hours")))?
                .clamp(1, 24 * 90);
            let (current, provider) = match key {
                "bitwarden.hours" => (&mut config.bitwarden.store.hours, Some(Kind::Bitwarden)),
                "ente.hours" => (&mut config.ente.store.hours, Some(Kind::Ente)),
                _ => (&mut config.unlock.hours, None),
            };
            if hours > *current {
                verify_master(paths, &store, password_stdin, tr("extending the unlock duration", "延长解锁时间"))?;
            }
            *current = hours;
            config_write(paths, &session, &previous, &config, provider)?;
        }
        "vault.confirmCreate" | "vault.confirmEdit" | "bitwarden.confirmCreate" | "bitwarden.confirmEdit" => {
            let on =
                parse_bool(raw_value).ok_or_else(|| Fault::Usage(format!("\"{raw_value}\" is not true or false")))?;
            if !on {
                verify_master(paths, &store, password_stdin, &format!("{} {key}", tr("disabling", "关闭")))?;
            }
            match key {
                "vault.confirmCreate" => config.approvals.vault_create = on,
                "vault.confirmEdit" => config.approvals.vault_edit = on,
                "bitwarden.confirmCreate" => config.approvals.bw_create = on,
                _ => config.approvals.bw_edit = on,
            }
            config_write(paths, &session, &previous, &config, None)?;
            audit::append(&paths.audit(), "cli", "settings", None, Some(&format!("{key}={on}")));
        }
        "bitwarden.allowIds" => {
            let ids = config::Approvals::parse_ids(raw_value)
                .ok_or_else(|| Fault::Usage("bitwarden.allowIds expects comma-separated item UUIDs or none".into()))?;
            if ids.iter().any(|id| !config.approvals.bw_allow_ids.contains(id)) {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("allowing Bitwarden items without confirmation", "允许免确认使用 Bitwarden 条目"),
                )?;
            }
            config.approvals.bw_allow_ids = ids;
            config_write(paths, &session, &previous, &config, None)?;
            audit::append(&paths.audit(), "cli", "settings", None, Some("bitwarden.allowIds"));
        }
        "vault.confirm" => {
            // Turning the per-read window off is a security decision, priced
            // like the unlock policy: the master password.
            let on =
                parse_bool(raw_value).ok_or_else(|| Fault::Usage(format!("\"{raw_value}\" is not true or false")))?;
            if !on {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("turn off the per-read confirmation", "关闭每次读取的确认窗"),
                )?;
            }
            config.unlock.confirm = on;
            config_write(paths, &session, &previous, &config, None)?;
            audit::append(&paths.audit(), "cli", "settings", None, Some(if on { "confirm=on" } else { "confirm=off" }));
        }
        "bitwarden.unlock" => {
            let mode = UnlockMode::parse_provider(raw_value)
                .ok_or_else(|| Fault::Usage(format!("unknown mode \"{raw_value}\" — never or time (provider credentials are machine-wide, not per-session)")))?;
            // Keeping the bw session key on disk is a downgrade of its own.
            verify_master(
                paths,
                &store,
                password_stdin,
                tr("keeping the Bitwarden session on disk", "把 Bitwarden 会话落盘"),
            )?;
            config.bitwarden.store.unlock = mode;
            if let Some(hours) = hours {
                config.bitwarden.store.hours = hours.clamp(1, 24 * 90);
            }
            config_write(paths, &session, &previous, &config, Some(Kind::Bitwarden))?;
        }
        "ente.unlock" => {
            let mode = UnlockMode::parse_provider(raw_value)
                .ok_or_else(|| Fault::Usage(format!("unknown mode \"{raw_value}\" — never or time (provider credentials are machine-wide, not per-session)")))?;
            verify_master(paths, &store, password_stdin, tr("keeping the Ente key on disk", "把 Ente 密钥落盘"))?;
            config.ente.store.unlock = mode;
            if let Some(hours) = hours {
                config.ente.store.hours = hours.clamp(1, 24 * 90);
            }
            config_write(paths, &session, &previous, &config, Some(Kind::Ente))?;
        }
        "bitwarden.confirm" => {
            let on =
                parse_bool(raw_value).ok_or_else(|| Fault::Usage(format!("\"{raw_value}\" is not true or false")))?;
            if !on {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("turn off Bitwarden per-use confirmation", "关闭 Bitwarden 每次使用确认"),
                )?;
            }
            config.bitwarden.confirm = on;
            config_write(paths, &session, &previous, &config, None)?;
            audit::append(
                &paths.audit(),
                "cli",
                "settings",
                None,
                Some(if on { "bitwarden.confirm=on" } else { "bitwarden.confirm=off" }),
            );
        }
        "ente.confirm" => {
            let on =
                parse_bool(raw_value).ok_or_else(|| Fault::Usage(format!("\"{raw_value}\" is not true or false")))?;
            if !on {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("turn off Ente per-code confirmation", "关闭 Ente 每次验证码确认"),
                )?;
            }
            config.ente.confirm = on;
            config_write(paths, &session, &previous, &config, None)?;
            audit::append(
                &paths.audit(),
                "cli",
                "settings",
                None,
                Some(if on { "ente.confirm=on" } else { "ente.confirm=off" }),
            );
        }
        "extension.autoLockMinutes" => {
            let minutes: u32 =
                raw_value.parse().map_err(|_| Fault::Usage(format!("\"{raw_value}\" is not a number of minutes")))?;
            let minutes = minutes.min(24 * 60);
            // A longer idle window, or none at all, keeps the key around longer.
            // Weaker = never locking, or a longer idle window than one already set.
            if minutes != config.extension.auto_lock_minutes
                && (minutes == 0
                    || (config.extension.auto_lock_minutes != 0 && minutes > config.extension.auto_lock_minutes))
            {
                verify_master(paths, &store, password_stdin, tr("keeping the vault unlocked longer", "让库解锁更久"))?;
            }
            config.extension.auto_lock_minutes = minutes;
            config_write(paths, &session, &previous, &config, None)?;
        }
        "extension.keepOnResume" => {
            let on =
                parse_bool(raw_value).ok_or_else(|| Fault::Usage(format!("\"{raw_value}\" is not true or false")))?;
            if on && !config.extension.keep_on_resume {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("keeping the unlock across /resume", "在 /resume 后保留解锁"),
                )?;
            }
            config.extension.keep_on_resume = on;
            config_write(paths, &session, &previous, &config, None)?;
        }
        "extension.clipboardClearSeconds" => {
            let seconds: u32 =
                raw_value.parse().map_err(|_| Fault::Usage(format!("\"{raw_value}\" is not a number of seconds")))?;
            let seconds = seconds.min(3600);
            // Never clearing, or clearing later, keeps a secret in the clipboard longer.
            if seconds != config.extension.clipboard_clear_seconds
                && (seconds == 0
                    || (config.extension.clipboard_clear_seconds != 0
                        && seconds > config.extension.clipboard_clear_seconds))
            {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("keeping a copied secret longer", "让复制的密钥留得更久"),
                )?;
            }
            config.extension.clipboard_clear_seconds = seconds;
            config_write(paths, &session, &previous, &config, None)?;
        }
        "extension.allowReveal" => {
            let on =
                parse_bool(raw_value).ok_or_else(|| Fault::Usage(format!("\"{raw_value}\" is not true or false")))?;
            if on && !config.extension.allow_reveal {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("enabling bw_reveal (plain text to the model)", "启用 bw_reveal（明文给模型）"),
                )?;
            }
            config.extension.allow_reveal = on;
            config_write(paths, &session, &previous, &config, None)?;
            audit::append(
                &paths.audit(),
                "cli",
                "settings",
                None,
                Some(if on { "extension.allowReveal=on" } else { "extension.allowReveal=off" }),
            );
        }
        "extension.maxInjectedEnv" => {
            let max: u32 = raw_value.parse().map_err(|_| Fault::Usage(format!("\"{raw_value}\" is not a number")))?;
            let max = max.clamp(1, 64);
            if max > config.extension.max_injected_env {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("allowing more injected variables", "允许更多注入变量"),
                )?;
            }
            config.extension.max_injected_env = max;
            config_write(paths, &session, &previous, &config, None)?;
        }
        _ => {
            let import = ImportPolicy::parse(raw_value)
                .ok_or_else(|| Fault::Usage(format!("unknown import policy \"{raw_value}\" — ask, always or never")))?;
            // "always" imports a Bitwarden hit with no window: a downgrade.
            if import == ImportPolicy::Always {
                verify_master(
                    paths,
                    &store,
                    password_stdin,
                    tr("importing Bitwarden hits without asking", "不询问就导入 Bitwarden 条目"),
                )?;
            }
            config.bitwarden.import = import;
            config_write(paths, &session, &previous, &config, None)?;
            audit::append(
                &paths.audit(),
                "cli",
                "settings",
                None,
                Some(&format!("bitwarden.import={}", import.as_str())),
            );
        }
    }

    let value = settings_value(&config, paths);
    out.value(value, || settings_human(&config, paths));
    Ok(())
}

/// Ask for the master password and prove it against the store. Used for
/// every change that lowers protection. Returns the opened payload and the
/// key, for the one caller that mints the machine-wide session.
fn verify_master(
    paths: &Paths,
    store: &crypto::StoreFile,
    password_stdin: bool,
    why: &str,
) -> Result<(crypto::Payload, crypto::Key), Fault> {
    verify_master_with(paths, store, password_stdin, why)
}

/// Prove the master password. The sources, in order: the password an `every`
/// call was opened with (already proven, never asked twice), `AI_VAULT_PASSWORD`
/// from a host that asked in its own UI, `--password-stdin`, then a window.
fn verify_master_with(
    paths: &Paths,
    store: &crypto::StoreFile,
    password_stdin: bool,
    why: &str,
) -> Result<(crypto::Payload, crypto::Key), Fault> {
    let every = EVERY_PASSWORD.with(|cell| cell.borrow().clone());
    let password = match every {
        Some(password) => password,
        None => master_password_from(paths, why, password_stdin)?,
    };
    crypto::open_with_passphrase(store, &password).map_err(|e| match e {
        crypto::OpenError::WrongPassword => {
            audit::append(&paths.audit(), "cli", "settings", None, Some("denied=bad-password"));
            Fault::Auth("wrong master password".into())
        }
        crypto::OpenError::Broken(message) => Fault::Error(message),
    })
}

fn set_unlock_policy(
    paths: &Paths,
    session: &Session,
    store: &crypto::StoreFile,
    value: &str,
    hours: Option<i64>,
    password_stdin: bool,
) -> Result<config::Config, Fault> {
    let mode = UnlockMode::parse_store(value)
        .ok_or_else(|| Fault::Usage(format!("unknown mode \"{value}\" — every, time or never")))?;
    if mode != UnlockMode::Every && session.kind != session::SessionKind::Every {
        verify_master(paths, store, password_stdin, tr("switching the unlock policy", "切换解锁模式"))?;
    }
    let _guard = StoreLock::acquire(paths)?;
    let store = open_store(paths)?;
    let payload = revalidate_session(paths, session, &store)?;
    let key = session.key().ok_or_else(|| Fault::Auth("session has no usable key".into()))?;
    let mut config = payload.config;
    let old_mode = config.unlock.mode;
    config.unlock.mode = mode;
    if let Some(hours) = hours {
        config.unlock.hours = hours.clamp(1, 24 * 90);
    }
    if mode == UnlockMode::Every || (old_mode == UnlockMode::Every && config.session_epoch.is_none()) {
        // Invalidate credentials even if their files live in another runtime
        // directory, including tokens from before epochs were introduced.
        config.session_epoch = Some(u64::from_le_bytes(crypto::random_bytes()));
    }
    write_config(paths, &store, &key, &payload.items, &config)?;
    if mode == UnlockMode::Every {
        session::delete_all_of(paths, &store);
    }
    if mode == UnlockMode::Never {
        let auto = Session::new("mode", 0, None, &store, &key)
            .with_kind(session::SessionKind::Auto)
            .with_epoch(config.session_epoch);
        session::save_auto(paths, &auto)?;
    } else {
        session::delete_auto(paths);
    }
    audit::append(&paths.audit(), "cli", "mode", None, Some(mode.as_str()));
    Ok(config)
}

/// `/vault mode` is a shortcut for the `vault.unlock` setting.
fn mode(
    paths: &Paths,
    out: &Out,
    token: Option<&str>,
    action: &str,
    value: Option<&str>,
    hours: Option<i64>,
    password_stdin: bool,
) -> Outcome {
    let value = match action.trim() {
        "" | "get" | "status" => None,
        "set" => Some(
            value
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| Fault::Usage("mode set expects every, time or never".into()))?,
        ),
        other => return Err(Fault::Usage(format!("unknown mode action \"{other}\""))),
    };
    let session = load_session(paths, token)?;
    let store = open_store(paths)?;
    let policy = match value {
        Some(value) => set_unlock_policy(paths, &session, &store, value, hours, password_stdin)?.unlock,
        None => payload_with(&session, &store)?.config.unlock,
    };
    let auto = paths.auto_session().exists();
    out.value(json!({ "ok": true, "mode": policy.mode.as_str(), "hours": policy.hours, "auto": auto }), || {
        format!(
            "mode: {}\nhours: {}\nmachine-wide session: {}",
            policy.mode.as_str(),
            policy.hours,
            if auto { "yes (no password needed)" } else { "no" }
        )
    });
    Ok(())
}

fn provider_policy(config: &config::Config, kind: Kind) -> config::StorePolicy {
    match kind {
        Kind::Bitwarden => config.bitwarden.store,
        Kind::Ente => config.ente.store,
    }
}

// The SDK's unlockBitwardenCli (packages/sdk/src/bw-core.ts) mirrors this local-login
// policy for host callers; keep the two in sync.
fn bw_unlock(paths: &Paths, out: &Out, token: Option<&str>, entry: &str, from_stdin: bool) -> Outcome {
    use crate::bitwarden::{self, Status};
    use zeroize::Zeroizing;

    let entry = entry.trim();
    if entry.is_empty() {
        return Err(Fault::Usage(
            tr("expected a non-empty Bitwarden login name", "Bitwarden 登录条目名不能为空").into(),
        ));
    }
    let _guard = session::PromptLock::bitwarden(paths)?;
    let kind = Kind::Bitwarden;
    let cached = {
        let _store = StoreLock::acquire(paths)?;
        sealed::load(paths, kind)?
            .filter(|stored| !stored.needs_policy_check())
            .and_then(|stored| stored.key(paths, kind).ok())
            .map(Zeroizing::new)
    };
    if let Some(key) = cached {
        if bitwarden::status(Some(&key))? == Status::Unlocked {
            out.value(json!({"ok": true, "unlocked": true, "via": "session"}), || {
                tr("Bitwarden: unlocked (existing session)", "Bitwarden：已解锁（沿用现有会话）").into()
            });
            return Ok(());
        }
    }
    if bitwarden::status(None)? == Status::Unauthenticated {
        return Err(Fault::Auth(
            tr("Bitwarden CLI is not logged in; run `bw login` first", "Bitwarden CLI 尚未登录；请先运行 `bw login`")
                .into(),
        ));
    }

    // An unlock invalidates the previous bw key. Require authority to save its replacement first.
    let session = load_session(paths, token)?;
    let payload = payload_with(&session, &open_store(paths)?)?;
    let login = store::find(&payload.items, entry);
    let (password, via) = if from_stdin {
        (read_password()?, "manual")
    } else if let Some(item) = login {
        if item.r#type != ItemType::Login || item.password.is_empty() {
            return Err(Fault::Usage(
                tr(
                    "the Bitwarden entry must be a login with a password",
                    "指定的 Bitwarden 条目必须是带密码的登录条目",
                )
                .into(),
            ));
        }
        authorize_read(paths, &session, payload.config.unlock.confirm, item, Some("Unlock Bitwarden CLI"), None)?;
        (item.password.clone(), "entry")
    } else {
        let password = ask_password(
            paths,
            tr("Bitwarden · master password", "Bitwarden · 主密码"),
            tr("Unlock Bitwarden CLI (not saved)", "解锁 Bitwarden CLI（不会保存主密码）"),
        )?;
        (password, "manual")
    };
    let password = Zeroizing::new(password);
    let current = revalidate_session(paths, &session, &open_store(paths)?)?;
    if via == "entry" && store::find(&current.items, entry) != login {
        return Err(Fault::Denied(
            tr("Bitwarden login changed during unlock", "解锁期间本地登录条目发生了变化").into(),
        ));
    }
    let key = bitwarden::unlock(&password).map_err(|error| {
        audit::append(&paths.audit(), &session.requester, "bw_unlock_failed", None, Some(via));
        Fault::Error(error)
    })?;
    let _store = StoreLock::acquire(paths)?;
    let current = revalidate_session(paths, &session, &open_store(paths)?)?;
    let expires_at = sealed::save(paths, kind, &key, current.config.bitwarden.store)?;
    audit::append(&paths.audit(), &session.requester, "bw_unlock", None, Some(via));
    out.value(json!({"ok": true, "unlocked": true, "via": via, "expiresAt": expires_at}), || {
        tr("Bitwarden: unlocked for ai-vault", "Bitwarden：已为 ai-vault 解锁").into()
    });
    Ok(())
}

fn sealed_session(paths: &Paths, out: &Out, kind: Kind, action: &str, token: Option<&str>) -> Outcome {
    match action.trim() {
        "" | "get" => {
            let missing = || Fault::Auth(format!("no persisted {} secret — save one first", secret_kind_label(kind)));
            let checked = {
                let _guard = StoreLock::acquire(paths)?;
                let stored = sealed::load(paths, kind)?.ok_or_else(missing)?;
                if stored.needs_policy_check() {
                    None
                } else {
                    let key = stored.key(paths, kind)?;
                    Some((stored, key))
                }
            };
            let (stored, key) = if let Some(checked) = checked {
                checked
            } else {
                // Before this format, the sealed file did not prove that its
                // provider policy allowed persistence. Never prompt as a
                // side effect of a standalone provider probe.
                if open_store(paths)?.ask_every
                    && token.is_none()
                    && password_from_env().is_none()
                    && !MASTER_PASSWORD_STDIN.get().copied().unwrap_or(false)
                {
                    return Err(Fault::Auth("unlock the local vault once to check the saved provider key".into()));
                }
                let session = load_session(paths, token)?;
                let _guard = StoreLock::acquire(paths)?;
                let mut stored = sealed::load(paths, kind)?.ok_or_else(missing)?;
                if stored.needs_policy_check() {
                    let payload = revalidate_session(paths, &session, &open_store(paths)?)?;
                    sealed::reconcile(paths, kind, provider_policy(&payload.config, kind))?;
                    stored = sealed::load(paths, kind)?.filter(|s| !s.needs_policy_check()).ok_or_else(missing)?;
                }
                let key = stored.key(paths, kind)?;
                (stored, key)
            };
            out.value(
                json!({ "ok": true, "key": key, "savedAt": stored.saved_at, "expiresAt": stored.expires_at }),
                || key,
            );
            Ok(())
        }
        "put" | "save" => {
            let session = load_session(paths, token)?;
            let key = read_stdin_text()?.trim().to_string();
            if key.is_empty() {
                return Err(Fault::Usage("put expects the provider key on stdin".into()));
            }
            let _guard = StoreLock::acquire(paths)?;
            let store = open_store(paths)?;
            let payload = revalidate_session(paths, &session, &store)?;
            let policy = provider_policy(&payload.config, kind);
            let expires_at = sealed::save(paths, kind, &key, policy)?;
            audit::append(&paths.audit(), "cli", "sealed", None, Some(secret_kind_label(kind)));
            out.value(json!({ "ok": true, "expiresAt": expires_at }), || match expires_at {
                Some(at) => format!("saved (expires in {} min)", ((at - session::now_ms()) / 60_000).max(0)),
                None => "saved (no expiry)".to_string(),
            });
            Ok(())
        }
        "clear" | "delete" => {
            let _guard = StoreLock::acquire(paths)?;
            let removed = sealed::clear_checked(paths, kind)?;
            audit::append(&paths.audit(), "cli", "sealed", None, Some(secret_kind_label(kind)));
            out.value(json!({ "ok": true, "removed": removed }), || {
                if removed {
                    "cleared".to_string()
                } else {
                    "nothing stored".to_string()
                }
            });
            Ok(())
        }
        other => Err(Fault::Usage(format!("unknown session action \"{other}\" (get, put, clear)"))),
    }
}

fn status(paths: &Paths, out: &Out, token: Option<String>, requester: Option<&str>) -> Outcome {
    let session = load_session_for(paths, token.as_deref(), requester)?;
    let mut session = touch(paths, &session)?;
    let store = open_store(paths)?;
    let items = items_with(&session, &store)?;
    let now = session::now_ms();
    session.prune_grants(now);
    let grants: serde_json::Map<String, serde_json::Value> = session
        .grants
        .iter()
        .map(|(name, until)| (name.clone(), json!({ "expiresAt": until, "leftMs": until - now })))
        .collect();
    let policy = payload_with(&session, &store)?.config.unlock;
    let auto = session.kind == session::SessionKind::Auto;
    let value = json!({
        "ok": true,
        "unlocked": true,
        // The session this call ran under: when the caller came without a
        // token and adopted (or was given) one, this is how it learns the
        // token to sign its relayed approvals with.
        "token": if session.kind == session::SessionKind::Normal && session.mac.is_some() { Some(session.token.clone()) } else { None },
        "items": items.len(),
        "requester": session.requester,
        "idleMs": session.idle_ms,
        "expiresAt": session.expiry(),
        "mode": policy.mode.as_str(),
        "hours": policy.hours,
        "confirm": policy.confirm,
        "auto": auto,
        "store": paths.store(),
        "grants": grants,
    });
    out.value(value.clone(), || {
        let expiry = match session.expiry() {
            Some(at) => format!("in {}s", ((at - now) / 1000).max(0)),
            None => "never".to_string(),
        };
        let mut lines = vec![
            format!("store: {}", paths.store().display()),
            format!("requester: {}", session.requester),
            "state: unlocked".to_string(),
            format!("mode: {}{}", policy.mode.as_str(), if auto { " (machine-wide)" } else { "" }),
            format!("items: {}", items.len()),
            format!("expires: {expiry}"),
        ];
        for (name, until) in &session.grants {
            lines.push(format!("grant: {name} ({}s left)", ((until - now) / 1000).max(0)));
        }
        lines.join("\n")
    });
    Ok(())
}

fn lock(paths: &Paths, out: &Out, token: Option<String>, all: bool) -> Outcome {
    let _guard = StoreLock::acquire(paths)?;
    let mut count = 0;
    let mut auto = false;
    if all {
        count = session::delete_all(paths);
        auto = session::delete_auto(paths);
    } else if let Some(token) = token.filter(|t| !t.is_empty()) {
        if session::delete(paths, &token) {
            count = 1;
        }
    } else {
        // No token: the only thing to lock here is the machine-wide session.
        auto = session::delete_auto(paths);
        if !auto {
            return Err(Fault::Usage("pass --token or --all".into()));
        }
    }
    if auto {
        count += 1;
    }
    audit::append(&paths.audit(), "cli", "lock", None, Some(if all { "all" } else { "token" }));
    out.value(json!({ "ok": true, "removed": count, "auto": auto }), || format!("locked {count} session(s)"));
    Ok(())
}

fn list(paths: &Paths, out: &Out, token: Option<String>) -> Outcome {
    let session = load_session(paths, token.as_deref())?;
    let store = open_store(paths)?;
    let items = items_with(&session, &store)?;
    let summaries: Vec<ItemSummary> = items.iter().map(ItemSummary::from).collect();
    touch(paths, &session)?;
    audit::append(&paths.audit(), &session.requester, "list", None, None);
    out.value(json!({ "ok": true, "count": summaries.len(), "items": summaries }), || {
        if items.is_empty() {
            return "(empty)".to_string();
        }
        items
            .iter()
            .map(|i| {
                format!(
                    "{}\t{}\t{}\t{}",
                    i.name,
                    kind_label(i.r#type),
                    i.username.clone().unwrap_or_default(),
                    i.uris.as_ref().and_then(|u| u.first()).cloned().unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    Ok(())
}

fn get(
    paths: &Paths,
    out: &Out,
    token: Option<String>,
    name: &str,
    reason: Option<&str>,
    answer_stdin: bool,
    approval: Option<String>,
) -> Outcome {
    let session = load_session(paths, token.as_deref())?;
    let store = open_store(paths)?;
    let payload = payload_with(&session, &store)?;
    let items = payload.items;
    let item = store::find(&items, name).cloned().ok_or_else(|| {
        let names = items.iter().map(|i| i.name.clone()).collect::<Vec<_>>().join(", ");
        Fault::Error(format!(
            "no such entry: \"{name}\". available: {}",
            if names.is_empty() { "(empty)" } else { &names }
        ))
    })?;

    let via =
        authorize_read(paths, &session, payload.config.unlock.confirm, &item, reason, Some((answer_stdin, approval)))?;

    let mut value = serde_json::to_value(&item).map_err(|e| Fault::Error(e.to_string()))?;
    if let Some(record) = value.as_object_mut() {
        record.insert("via".into(), json!(via));
    }
    out.value(value.clone(), || serde_json::to_string_pretty(&value).unwrap_or_default());
    Ok(())
}

fn authorize_read(
    paths: &Paths,
    session: &Session,
    confirm: bool,
    item: &Item,
    reason: Option<&str>,
    relay: Option<(bool, Option<String>)>,
) -> Result<&'static str, Fault> {
    let now = session::now_ms();
    // `never` mode is the "the agent may use these freely" mode: the machine-wide
    // session is the authorization, so no window opens on each read.
    // Only the `never`-mode machine session *is* the approval. An `every`
    // session was opened by the password that came with this call, which is
    // the approval too — but it is a different thing, and is labelled so.
    let auto = session.kind == session::SessionKind::Auto;
    let every = session.kind == session::SessionKind::Every;
    // `vault.confirm = false`: the master password that opened this session is
    // the approval. Safe for exactly that reason — a session the extension
    // opened can only exist because the user typed the password (a token the
    // model finds on disk is useless without the host secret). Every read is
    // still written to the audit log, entry by entry.
    let no_confirm = !confirm;
    let via = if auto {
        "no-password"
    } else if every {
        "every"
    } else if no_confirm {
        "unlocked-no-confirm"
    } else if session.grant(&item.name, now).is_some() {
        "existing-grant"
    } else {
        // The window is what the user approves: no caller-supplied text may
        // break out of its own line here.
        let name_kind = format!("{} ({})", dialog::for_dialog(&item.name, 80), kind_label(item.r#type));
        let reason_text = reason.unwrap_or_else(|| tr("(none given)", "(未说明)"));
        let message = format!(
            "{} {}\n{} {}\n{} {}\n\n{}",
            tr("Entry:", "条目:"),
            name_kind,
            tr("Requester:", "请求方:"),
            dialog::for_dialog(&session.requester, 40),
            tr("Reason:", "原因:"),
            dialog::for_dialog(reason_text, 120),
            if relay.is_none() {
                tr("Use this password once to unlock the Bitwarden CLI?", "仅本次使用该密码解锁 Bitwarden CLI？")
            } else {
                tr(
                    "Allowing lets the same requester read it again for 5 minutes. The password enters the conversation.",
                    "允许后 5 分钟内同一请求方可再次读取。密码会进入对话。"
                )
            }
        );
        let approved = if let Some((true, approval)) = &relay {
            if session.mac.is_none() {
                return Err(Fault::Usage("--answer-stdin requires an explicit session token".into()));
            }
            // Relaying an answer is a host privilege: it must be signed with the
            // host secret, so the model's own bash cannot answer "y" for the user.
            let Some(secret) = host_secret().filter(|_| is_host()) else {
                audit::append(
                    &paths.audit(),
                    &session.requester,
                    "read_deny",
                    Some(&item.name),
                    Some("unsigned-relay"),
                );
                return Err(Fault::Usage(
                    "--answer-stdin is only for a host that holds AI_VAULT_HOST_SECRET and signs the answer with --approval".into(),
                ));
            };
            let answer = read_approval()?;
            let Some(approval) = approval else {
                return Err(Fault::Usage("--answer-stdin needs --approval <hmac of the answer>".into()));
            };
            if !approval_ok(&secret, &session.token, &item.name, answer, approval) {
                audit::append(&paths.audit(), &session.requester, "read_deny", Some(&item.name), Some("bad-approval"));
                return Err(Fault::Denied(format!("approval signature mismatch for \"{}\"", item.name)));
            }
            answer
        } else {
            audit::append(&paths.audit(), &session.requester, "approval", None, Some("read ask vault.confirm"));
            match dialog::confirm(tr("ai-vault · read local password", "ai-vault · 读取本地密码"), &message) {
                Answer::Value(ok) => ok,
                Answer::Cancelled => false,
                Answer::NoUi => {
                    audit::append(&paths.audit(), &session.requester, "read_deny", Some(&item.name), Some("no-ui"));
                    return Err(Fault::NeedsUi("confirm"));
                }
            }
        };
        if !approved {
            audit::append(&paths.audit(), &session.requester, "read_deny", Some(&item.name), reason);
            return Err(Fault::Denied(format!(
                "user denied access to \"{}\" — do not retry, ask the user instead",
                item.name
            )));
        }
        if relay.is_some() && session.mac.is_some() {
            "interactive-grant"
        } else {
            "interactive-once"
        }
    };

    update_session(paths, session, |current, payload| {
        if store::find(&payload.items, &item.name) != Some(item) {
            return Err(Fault::Error(format!("\"{}\" changed during this call — try again", item.name)));
        }
        let now = session::now_ms();
        match via {
            "existing-grant" if current.grant(&item.name, now).is_none() => {
                return Err(Fault::Error("the read grant ended during this call — try again".into()));
            }
            "unlocked-no-confirm" if payload.config.unlock.confirm => {
                return Err(Fault::Error("the read confirmation policy changed — try again".into()));
            }
            "interactive-grant" => {
                current.grants.insert(item.name.to_lowercase(), now + GRANT_MS_DEFAULT);
            }
            _ => {}
        }
        Ok(via == "interactive-grant")
    })?;
    if via == "interactive-grant" {
        audit::append(&paths.audit(), &session.requester, "grant", Some(&item.name), Some("interactive"));
    }
    let policy_reason = match via {
        "no-password" => Some("vault.unlock=never"),
        "existing-grant" => Some("existing-grant"),
        "every" => Some("every"),
        "unlocked-no-confirm" => Some("confirm-off"),
        _ => None,
    };
    audit::append(&paths.audit(), &session.requester, "read_allow", Some(&item.name), policy_reason.or(reason));
    Ok(via)
}

struct AddRequest {
    name: String,
    r#type: Option<String>,
    username: Option<String>,
    uri: Option<String>,
    notes: Option<String>,
    fields: Vec<String>,
    secrets: Vec<String>,
    secrets_stdin: bool,
    password_stdin: bool,
    yes: bool,
}

/// Parse a type name the way a human writes it: login, note, secure-note,
/// ssh key, "SSH key", drivers licence …
fn parse_item_type(raw: &str) -> Option<ItemType> {
    let key: String = raw.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase();
    Some(match key.as_str() {
        "login" | "password" | "" => ItemType::Login,
        "note" | "securenote" => ItemType::SecureNote,
        "card" | "creditcard" => ItemType::Card,
        "identity" | "person" => ItemType::Identity,
        "sshkey" | "ssh" | "key" => ItemType::SshKey,
        "bankaccount" | "bank" => ItemType::BankAccount,
        "driverslicense" | "driverlicense" | "license" | "drivinglicence" => ItemType::DriversLicense,
        "passport" => ItemType::Passport,
        _ => return None,
    })
}

fn add(paths: &Paths, out: &Out, token: Option<String>, req: AddRequest) -> Outcome {
    let session = load_session(paths, token.as_deref())?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(Fault::Usage("an entry needs a name".into()));
    }
    let kind = match req.r#type.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        None => ItemType::Login,
        Some(raw) => parse_item_type(raw).ok_or_else(|| {
            Fault::Usage(format!(
                "unknown type \"{raw}\" — login, note, card, identity, sshkey, bankaccount, driverslicense, passport"
            ))
        })?,
    };
    let store = open_store(paths)?;
    let payload = payload_with(&session, &store)?;
    let existing = store::find(&payload.items, &name).cloned();
    // Updating an entry of another type replaces its data block: say so in the window.
    let type_changes = existing.as_ref().is_some_and(|item| item.r#type != kind);

    // --field NAME=VALUE pairs, by the type's own field names.
    let mut data: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    let mut to_type: Vec<String> = Vec::new();
    for raw in &req.fields {
        let (field, value) = match raw.split_once('=') {
            Some((f, v)) => (f.trim().to_string(), Some(v.to_string())),
            None => (raw.trim().to_string(), None),
        };
        let field = resolve_field_name(kind, &field)
            .ok_or_else(|| Fault::Usage(format!("\"{field}\" is not a field of a {}", kind_label(kind))))?;
        match value {
            Some(v) => {
                data.insert(field, serde_json::Value::String(v));
            }
            None => to_type.push(field),
        }
    }
    // Host-supplied hidden fields (the host asked the user in its own UI).
    for raw in &req.secrets {
        let (field, value) = raw.split_once('=').ok_or_else(|| Fault::Usage("--secret expects NAME=VALUE".into()))?;
        let field = resolve_field_name(kind, field.trim())
            .ok_or_else(|| Fault::Usage(format!("\"{}\" is not a field of a {}", field.trim(), kind_label(kind))))?;
        if !is_secret_field(kind, &field) {
            return Err(Fault::Usage(format!("--secret is for hidden fields; \"{field}\" can go in --field")));
        }
        data.insert(field, serde_json::Value::String(value.to_string()));
    }
    if req.secrets_stdin {
        let supplied: std::collections::BTreeMap<String, String> = serde_json::from_str(&read_stdin_text()?)
            .map_err(|_| Fault::Usage("expected a JSON object of hidden fields on stdin".into()))?;
        for (raw, value) in supplied {
            let field = resolve_field_name(kind, &raw)
                .ok_or_else(|| Fault::Usage(format!("\"{raw}\" is not a field of a {}", kind_label(kind))))?;
            if !is_secret_field(kind, &field) {
                return Err(Fault::Usage(format!("\"{field}\" is not a hidden field; use --field for it")));
            }
            if value.is_empty() {
                return Err(Fault::Usage(format!("hidden field \"{field}\" on stdin is empty")));
            }
            if data.contains_key(&field) {
                return Err(Fault::Usage(format!("duplicate hidden field \"{field}\"")));
            }
            to_type.retain(|name| name != &field);
            data.insert(field, serde_json::Value::String(value));
        }
    }
    if req.password_stdin {
        let primary = kind.primary_field().ok_or_else(|| Fault::Usage("this type has no primary secret".into()))?;
        if data.contains_key(primary) {
            return Err(Fault::Usage("duplicate primary secret".into()));
        }
        if !to_type.iter().any(|name| name == primary) {
            to_type.push(primary.into());
        }
    }
    // The conventional flags feed the login fields and the shared notes.
    if kind == ItemType::Login {
        if let Some(user) = req.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            data.insert("username".into(), serde_json::Value::String(user.to_string()));
        }
    }
    let notes = req.notes.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());

    let (rule, ask) = if existing.is_some() {
        ("vault.confirmEdit", payload.config.approvals.vault_edit)
    } else {
        ("vault.confirmCreate", payload.config.approvals.vault_create)
    };
    let decision = if req.yes {
        "explicit"
    } else if ask || type_changes {
        "ask"
    } else {
        "allow"
    };
    let reason = if type_changes { "type-change" } else { rule };
    audit::append(&paths.audit(), &session.requester, "approval", None, Some(&format!("add {decision} {reason}")));
    if !req.yes && (ask || type_changes) {
        let mut meta = Vec::new();
        let shown = dialog::for_dialog(&name, 80);
        let action = match &existing {
            Some(_) if type_changes => tr_owned(
                format!("Replace \"{shown}\" with a {} entry.", kind_label(kind)),
                format!("把「{shown}」改成{}条目。", kind_label(kind)),
            ),
            Some(_) => {
                tr_owned(format!("Update the existing entry \"{shown}\"."), format!("更新已有条目「{shown}」。"))
            }
            None => tr_owned(
                format!("Create a {} entry \"{shown}\".", kind_label(kind)),
                format!("新建{}条目「{shown}」。", kind_label(kind)),
            ),
        };
        for (field, value) in &data {
            let secret = is_secret_field(kind, field);
            meta.push(format!(
                "{} {}",
                field,
                if secret { "••••".to_string() } else { dialog::for_dialog(value.as_str().unwrap_or(""), 120) }
            ));
        }
        for field in &to_type {
            meta.push(format!("{field} ••••"));
        }
        if let Some(user) = req.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            if kind != ItemType::Login {
                meta.push(format!("{} {}", tr("Username:", "用户名:"), dialog::for_dialog(user, 60)));
            }
        }
        if let Some(uri) = req.uri.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            meta.push(format!("URI: {}", dialog::for_dialog(uri, 120)));
        }
        if let Some(notes) = notes.as_deref() {
            meta.push(format!("{} {}", tr("Notes:", "备注:"), dialog::for_dialog(notes, 120)));
        }
        let message = format!(
            "{action}{}\n{}",
            if meta.is_empty() { String::new() } else { format!("\n{}", meta.join("\n")) },
            tr(
                "Supplied hidden fields are masked. Missing required secrets will be requested separately.",
                "已提供的隐藏字段以掩码显示。缺失的必填密钥将另行询问。"
            )
        );
        match dialog::confirm(tr("ai-vault · save to local store", "ai-vault · 保存到本地库"), &message) {
            Answer::Value(true) => {}
            Answer::Value(false) | Answer::Cancelled => {
                return Err(Fault::Denied(format!("user denied saving \"{name}\"")))
            }
            Answer::NoUi => return Err(Fault::NeedsUi("confirm")),
        }
    }

    // Hidden fields: typed in a dialog (or read from stdin for the primary one).
    // On an update, a secret the caller did not mention is left as stored; only
    // a new entry (or a type change) needs every secret typed.
    let primary = kind.primary_field();
    let fresh = existing.as_ref().is_none_or(|item| item.r#type != kind);
    let mut secret_fields: Vec<String> = to_type;
    if fresh {
        if let Some(field) = primary {
            if !data.contains_key(field) && !secret_fields.iter().any(|name| name == field) {
                secret_fields.push(field.to_string());
            }
        }
    } else if let Some(item) = &existing {
        // Carry over the stored data block so `apply` does not read the absent
        // fields as "clear"; the draft's own values still win.
        for (field, value) in item.data.clone().unwrap_or_default() {
            data.entry(field).or_insert(value);
        }
    }
    for field in secret_fields {
        let password = if req.password_stdin && Some(field.as_str()) == primary {
            read_password()?
        } else {
            ask_field_password(&field, tr("ai-vault · password", "ai-vault · 密码"), &format!("{name} · {field}"))?
        };
        if password.is_empty() {
            return Err(Fault::Denied("cancelled: no password entered".into()));
        }
        data.insert(field, serde_json::Value::String(password));
    }
    if kind == ItemType::SecureNote && notes.is_none() && data.is_empty() {
        // A secure note is its notes; a dialog for the body when none was given.
        let body =
            match dialog::prompt_text(tr("ai-vault · note", "ai-vault · 备注"), tr("the note's contents", "备注内容"))
            {
                Answer::Value(text) => text,
                Answer::Cancelled => return Err(Fault::Denied("cancelled".into())),
                Answer::NoUi => return Err(Fault::NeedsUi("text")),
            };
        if body.trim().is_empty() {
            return Err(Fault::Usage("a note needs contents (--notes)".into()));
        }
        let notes = Some(body);
        return finish_add(
            paths,
            out,
            &session,
            Draft { name: name.clone(), r#type: kind, notes, data: None, ..Default::default() },
            &name,
            existing.as_ref(),
            &payload.config.approvals,
        );
    }

    let uris = req.uri.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).map(|u| vec![u]);
    let draft = Draft {
        name: name.clone(),
        r#type: kind,
        username: if kind == ItemType::Login {
            req.username.map(|u| u.trim().to_string()).filter(|u| !u.is_empty())
        } else {
            None
        },
        password: String::new(),
        uris,
        data: if data.is_empty() { None } else { Some(data) },
        notes,
        ..Default::default()
    };
    finish_add(paths, out, &session, draft, &name, existing.as_ref(), &payload.config.approvals)
}

fn finish_add(
    paths: &Paths,
    out: &Out,
    session: &Session,
    draft: Draft,
    name: &str,
    existing: Option<&Item>,
    approvals: &config::Approvals,
) -> Outcome {
    let mut inserted = false;
    let kind = draft.r#type;
    mutate(paths, session, |items, now, config| {
        // A create approval must not turn into an overwrite while a password window is open.
        let identity = |item: &Item| (item.id.clone(), item.r#type);
        if store::find(items, name).map(identity) != existing.map(identity) || &config.approvals != approvals {
            return Err(Fault::Denied("entry or approval policy changed; retry the save".into()));
        }
        inserted = store::apply(items, draft, now);
        Ok(())
    })?;
    let _ = touch(paths, session);
    audit::append(&paths.audit(), &session.requester, "add", Some(name), Some(kind_label(kind)));
    let mut value = json!({ "ok": true, "item": name, "type": kind_label(kind), "created": inserted });
    if let Some(record) = value.as_object_mut() {
        record.insert("fields".into(), json!(kind.fields()));
    }
    out.value(value, || format!("saved \"{name}\" as a {} (hidden fields omitted)", kind_label(kind)));
    Ok(())
}

/// A type's field by the name a human typed (case- and separator-insensitive).
fn resolve_field_name(kind: ItemType, raw: &str) -> Option<String> {
    let key: String = raw.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase();
    kind.fields()
        .iter()
        .find(|f| f.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase() == key)
        .map(|f| f.to_string())
}

/// Fields whose value must never be printed in a window or in `list`.
pub(crate) fn is_secret_field(kind: ItemType, field: &str) -> bool {
    matches!(
        (kind, field),
        (_, "password")
            | (_, "privateKey")
            | (ItemType::Card, "code")
            | (ItemType::Card, "number")
            | (ItemType::BankAccount, "pin")
            | (ItemType::BankAccount, "accountNumber")
            | (ItemType::BankAccount, "routingNumber")
            | (_, "ssn")
            | (_, "licenseNumber")
            | (_, "passportNumber")
            | (ItemType::Passport, "nationalIdentificationNumber")
            | (_, "totp")
    )
}

fn kind_label(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "login",
        ItemType::SecureNote => "note",
        ItemType::Card => "card",
        ItemType::Identity => "identity",
        ItemType::SshKey => "SSH key",
        ItemType::BankAccount => "bank account",
        ItemType::DriversLicense => "driver's licence",
        ItemType::Passport => "passport",
    }
}

fn link_bitwarden(paths: &Paths, out: &Out, token: Option<&str>, yes: bool) -> Outcome {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Link {
        id: String,
        updated_at: String,
        bitwarden_id: String,
    }
    if !yes {
        return Err(Fault::Usage("link-bitwarden requires a confirmed export".into()));
    }
    let session = load_session(paths, token)?;
    let link: Link =
        serde_json::from_str(&read_stdin_text()?).map_err(|_| Fault::Usage("invalid export link".into()))?;
    if link.bitwarden_id.trim().is_empty() {
        return Err(Fault::Usage("missing Bitwarden item id".into()));
    }
    mutate(paths, &session, |items, now, _| {
        let item = items
            .iter_mut()
            .find(|item| item.id == link.id && item.updated_at == link.updated_at)
            .ok_or_else(|| Fault::Denied("local entry changed during export".into()))?;
        item.source = Some(store::Source { kind: "bitwarden".into(), id: link.bitwarden_id });
        item.updated_at = now.into();
        Ok(())
    })?;
    audit::append(&paths.audit(), &session.requester, "link_bitwarden", Some(&link.id), None);
    out.value(json!({"ok": true}), || "linked".into());
    Ok(())
}

fn save(paths: &Paths, out: &Out, token: Option<String>, file: Option<PathBuf>, yes: bool) -> Outcome {
    if !yes {
        return Err(Fault::Usage("save needs --yes: the caller must confirm the write with the user".into()));
    }
    let session = load_session(paths, token.as_deref())?;
    let text = match file {
        Some(path) => {
            std::fs::read_to_string(&path).map_err(|e| Fault::Error(format!("cannot read {}: {e}", path.display())))?
        }
        None => read_stdin_text()?,
    };
    let drafts = import::parse_drafts(&text)?;
    if drafts.is_empty() {
        out.value(json!({ "ok": true, "count": 0, "names": [] }), || "nothing to save".to_string());
        return Ok(());
    }
    let names: Vec<String> = drafts.iter().map(|d| d.name.clone()).collect();
    let mut count = 0;
    mutate(paths, &session, |items, now, _| {
        for draft in drafts {
            store::apply(items, draft, now);
            count += 1;
        }
        Ok(())
    })?;
    let _ = touch(paths, &session);
    audit::append(&paths.audit(), &session.requester, "import", Some(&format!("drafts:{count}")), None);
    out.value(json!({ "ok": true, "count": count, "names": names }), || format!("saved {count} entries"));
    Ok(())
}

fn remove(paths: &Paths, out: &Out, token: Option<String>, name: &str, yes: bool) -> Outcome {
    let session = load_session(paths, token.as_deref())?;
    let store = open_store(paths)?;
    let items = items_with(&session, &store)?;
    if store::find(&items, name).is_none() {
        return Err(Fault::Error(format!("no such entry: \"{name}\"")));
    }
    if !yes {
        audit::append(&paths.audit(), &session.requester, "approval", None, Some("delete ask mandatory"));
        match dialog::confirm(
            tr("ai-vault · delete entry", "ai-vault · 删除条目"),
            &tr_owned(
                format!("Delete \"{}\"? This cannot be undone.", dialog::for_dialog(name, 80)),
                format!("删除「{}」？删除后无法恢复。", dialog::for_dialog(name, 80)),
            ),
        ) {
            Answer::Value(true) => {}
            Answer::Value(false) | Answer::Cancelled => return Err(Fault::Denied("cancelled".into())),
            Answer::NoUi => return Err(Fault::NeedsUi("confirm")),
        }
    }
    let mut removed = false;
    mutate(paths, &session, |items, _now, _| {
        removed = store::remove(items, name);
        Ok(())
    })?;
    let _ = update_session(paths, &session, |current, _| Ok(current.grants.remove(&name.to_lowercase()).is_some()));
    audit::append(&paths.audit(), &session.requester, "remove", Some(name), None);
    out.value(json!({ "ok": true, "removed": removed }), || {
        if removed {
            "removed".to_string()
        } else {
            "not found".to_string()
        }
    });
    Ok(())
}

/// A grant is "no window for N minutes": it is a standing approval, so it
/// costs the master password — the same as changing the unlock mode. The
/// interactive `/vault grant` asks through the window; a non-host caller
/// without the password cannot mint one.
fn grant(
    paths: &Paths,
    out: &Out,
    token: Option<String>,
    name: &str,
    minutes: Option<i64>,
    password_stdin: bool,
) -> Outcome {
    let session = load_session(paths, token.as_deref())?;
    if !reusable(&session) {
        return Err(Fault::Usage("a standing grant requires a reusable session".into()));
    }
    let store = open_store(paths)?;
    {
        // The same chooser every other password check uses: this call's proof,
        // AI_VAULT_PASSWORD, --password-stdin, then the window. (It used to be
        // its own: --password-stdin was ignored unless a host was asking.)
        verify_master(
            paths,
            &store,
            password_stdin,
            tr("master password (lets one entry be read without confirmation)", "主密码（给一条条目免确认读取）"),
        )?;
    }
    let minutes = minutes.unwrap_or(GRANT_MS_DEFAULT / 60_000).clamp(1, GRANT_MS_MAX / 60_000);
    let until = session::now_ms() + minutes * 60_000;
    let mut item_name = String::new();
    update_session(paths, &session, |current, payload| {
        let item =
            store::find(&payload.items, name).ok_or_else(|| Fault::Error(format!("no such entry: \"{name}\"")))?;
        item_name.clone_from(&item.name);
        current.grants.insert(item.name.to_lowercase(), until);
        Ok(true)
    })?;
    audit::append(&paths.audit(), &session.requester, "grant", Some(&item_name), Some("manual"));
    out.value(json!({ "ok": true, "name": item_name, "minutes": minutes, "expiresAt": until }), || {
        format!("granted \"{item_name}\" for {minutes}m")
    });
    Ok(())
}

fn revoke(paths: &Paths, out: &Out, token: Option<String>, name: Option<&str>, all: bool) -> Outcome {
    let session = load_session(paths, token.as_deref())?;
    let name = name.filter(|n| !n.is_empty());
    if !all && name.is_none() {
        return Err(Fault::Usage("pass an entry name or --all".into()));
    }
    if !reusable(&session) && session.kind != session::SessionKind::Every {
        return Err(Fault::Usage("revoking a grant requires a reusable session".into()));
    }
    update_session(paths, &session, |current, _| {
        if all {
            current.grants.clear();
        } else if let Some(name) = name {
            current.grants.remove(&name.to_lowercase());
        }
        Ok(true)
    })?;
    audit::append(&paths.audit(), &session.requester, "revoke", name, Some(if all { "all" } else { "entry" }));
    out.value(json!({ "ok": true }), || "revoked".to_string());
    Ok(())
}

fn audit_entries(paths: &Paths, out: &Out, n: usize) -> Outcome {
    let limit = n.clamp(1, 1000);
    let entries = audit::read(&paths.audit(), limit);
    out.value(json!({ "ok": true, "entries": entries }), || {
        entries
            .iter()
            .map(|e| {
                format!(
                    "{} {} {}{}{}",
                    e.ts,
                    e.session,
                    e.event,
                    e.item.as_ref().map(|i| format!(" {i}")).unwrap_or_default(),
                    e.reason.as_ref().map(|r| format!(" ({r})")).unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    Ok(())
}

fn import_file(paths: &Paths, out: &Out, token: Option<String>, file: &PathBuf, yes: bool) -> Outcome {
    let session = load_session(paths, token.as_deref())?;
    let text =
        std::fs::read_to_string(file).map_err(|e| Fault::Error(format!("cannot read {}: {e}", file.display())))?;
    let drafts = import::parse_bitwarden_json(&text)?;
    if drafts.is_empty() {
        return Err(Fault::Error("no supported items in that export".into()));
    }
    if !yes {
        audit::append(&paths.audit(), &session.requester, "approval", None, Some("import ask mandatory"));
        let shown = drafts
            .iter()
            .take(15)
            .map(|d| {
                format!(
                    "• {}{}",
                    dialog::for_dialog(&d.name, 80),
                    d.username.as_ref().map(|u| format!("  user:{}", dialog::for_dialog(u, 40))).unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let more = if drafts.len() > 15 {
            tr_owned(format!("\n… {} more", drafts.len() - 15), format!("\n… 还有 {} 条", drafts.len() - 15))
        } else {
            String::new()
        };
        let message = format!(
            "{} {} {}\n\n{shown}{more}",
            tr("Import", "导入"),
            drafts.len(),
            tr(
                "items into the local encrypted store? Same-name entries will be updated.",
                "条到本地加密库？同名条目会被更新。"
            )
        );
        match dialog::confirm(tr("ai-vault · import from Bitwarden", "ai-vault · 从 Bitwarden 导入"), &message) {
            Answer::Value(true) => {}
            Answer::Value(false) | Answer::Cancelled => {
                return Err(Fault::Denied("user denied the Bitwarden import".into()))
            }
            Answer::NoUi => return Err(Fault::NeedsUi("confirm")),
        }
    }
    let names: Vec<String> = drafts.iter().map(|d| d.name.clone()).collect();
    let mut count = 0;
    mutate(paths, &session, |items, now, _| {
        for draft in drafts {
            store::apply(items, draft, now);
            count += 1;
        }
        Ok(())
    })?;
    let _ = touch(paths, &session);
    audit::append(&paths.audit(), &session.requester, "import", Some(&format!("json:{count}")), None);
    out.value(json!({ "ok": true, "count": count, "names": names }), || format!("imported {count} items"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entering_every_invalidates_sessions_even_after_returning_to_time() {
        let mut config = config::Config::default();
        let key = [1; 32];
        let salt = [2; 16];
        let original = crypto::seal(&salt, Kdf::default(), &key, &[], &config).unwrap();
        let session = Session::new("test", 0, None, &original, &key);
        assert!(payload_with(&session, &original).is_ok());

        config.unlock.mode = UnlockMode::Every;
        config.session_epoch = Some(17);
        let every = crypto::seal(&salt, Kdf::default(), &key, &[], &config).unwrap();
        assert!(matches!(payload_with(&session, &every), Err(Fault::Auth(_))));

        config.unlock.mode = UnlockMode::Time;
        let time = crypto::seal(&salt, Kdf::default(), &key, &[], &config).unwrap();
        assert!(matches!(payload_with(&session, &time), Err(Fault::Auth(_))));
        assert!(payload_with(&session.with_epoch(config.session_epoch), &time).is_ok());
    }

    fn test_paths() -> Paths {
        Paths { dir: std::env::temp_dir().join(format!("ai-vault-cli-{}", crate::store::random_id())) }
    }

    #[test]
    fn leaving_a_pre_epoch_every_store_invalidates_old_time_sessions() {
        let paths = test_paths();
        let key = [1; 32];
        let salt = [2; 16];
        let mut config = config::Config::default();
        let original = crypto::seal(&salt, Kdf::default(), &key, &[], &config).unwrap();
        let old = Session::new("old time", 0, None, &original, &key);
        config.unlock.mode = UnlockMode::Every;
        let legacy = crypto::seal(&salt, Kdf::default(), &key, &[], &config).unwrap();
        let every = Session::new("every call", 0, None, &legacy, &key).with_kind(session::SessionKind::Every);
        session::ensure_session_dir(&paths).unwrap();
        crypto::write_atomic(&paths.store(), &serde_json::to_vec(&legacy).unwrap()).unwrap();

        let updated = set_unlock_policy(&paths, &every, &legacy, "time", None, false).unwrap();
        let current = open_store(&paths).unwrap();
        assert!(updated.session_epoch.is_some());
        assert!(matches!(payload_with(&old, &current), Err(Fault::Auth(_))));
        let fresh = Session::new("new time", 0, None, &current, &key).with_epoch(updated.session_epoch);
        assert!(payload_with(&fresh, &current).is_ok());
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn committing_a_write_requires_the_session_to_still_be_live() {
        let paths = test_paths();
        let key = [1; 32];
        let store = crypto::seal(&[2; 16], Kdf::default(), &key, &[], &config::Config::default()).unwrap();
        session::ensure_session_dir(&paths).unwrap();
        crypto::write_atomic(&paths.store(), &serde_json::to_vec(&store).unwrap()).unwrap();
        let signer = session::Signer::Wrap(sealed::wrap_key_hex(&paths).unwrap());
        let token = Session::new("test", 0, None, &store, &key);
        token.save(&paths, &signer).unwrap();
        let loaded = load_session(&paths, Some(&token.token)).unwrap();
        let previous = config::Config::default();
        let updated =
            config::Config { unlock: config::UnlockPolicy { hours: 1, ..previous.unlock }, ..previous.clone() };
        config_write(&paths, &loaded, &previous, &updated, None).unwrap();
        {
            let _guard = StoreLock::acquire(&paths).unwrap();
            assert!(revalidate_session(&paths, &loaded, &store).is_ok());
        }
        lock(&paths, &Out { json: true }, Some(token.token), false).unwrap();
        {
            let _guard = StoreLock::acquire(&paths).unwrap();
            assert!(matches!(revalidate_session(&paths, &loaded, &store), Err(Fault::Auth(_))));
        }
        assert!(matches!(config_write(&paths, &loaded, &updated, &previous, None), Err(Fault::Auth(_))));
        assert!(matches!(set_unlock_policy(&paths, &loaded, &store, "every", None, false), Err(Fault::Auth(_))));
        assert!(matches!(
            mutate(&paths, &loaded, |_, _, _| panic!("locked session reached the mutation")),
            Err(Fault::Auth(_))
        ));
        assert_eq!(crypto::open_with_key(&open_store(&paths).unwrap(), &key).unwrap().config, updated);
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn refreshing_a_stale_session_preserves_the_latest_grants() {
        let paths = test_paths();
        let key = [1; 32];
        let store = crypto::seal(&[2; 16], Kdf::default(), &key, &[], &config::Config::default()).unwrap();
        crypto::write_atomic(&paths.store(), &serde_json::to_vec(&store).unwrap()).unwrap();
        let signer = session::Signer::Wrap(sealed::wrap_key_hex(&paths).unwrap());
        let mut token = Session::new("test", 0, None, &store, &key);
        let deadline = session::now_ms() + 60_000;
        token.grants.insert("old".into(), deadline);
        token.save(&paths, &signer).unwrap();
        let stale = load_session(&paths, Some(&token.token)).unwrap();
        revoke(&paths, &Out { json: true }, Some(token.token.clone()), Some("old"), false).unwrap();
        update_session(&paths, &stale, |latest, _| {
            latest.grants.insert("new".into(), deadline);
            Ok(true)
        })
        .unwrap();
        touch(&paths, &stale).unwrap();
        let current = load_session(&paths, Some(&token.token)).unwrap();
        assert_eq!(current.grants.into_iter().collect::<Vec<_>>(), vec![("new".into(), deadline)]);
        session::delete(&paths, &token.token);
        std::fs::remove_dir_all(paths.dir).unwrap();
    }

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(Fault::Error("x".into()).exit_code(), 1);
        assert_eq!(Fault::Usage("x".into()).exit_code(), 2);
        assert_eq!(Fault::NeedsUi("password").exit_code(), 3);
        assert_eq!(Fault::Denied("x".into()).exit_code(), 4);
        assert_eq!(Fault::Auth("x".into()).exit_code(), 5);
    }

    #[test]
    fn idle_is_clamped() {
        assert_eq!(idle_ms(None), IDLE_MS_DEFAULT);
        assert_eq!(idle_ms(Some(0)), 60_000);
        assert_eq!(idle_ms(Some(1000)), 600 * 60_000);
    }
}

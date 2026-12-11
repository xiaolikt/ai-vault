//! Desktop dialogs.
//!
//!   Linux    zenity (X11 or Wayland)
//!   macOS    osascript (a native dialog, hidden answer for secrets)
//!   Windows  a small WinForms program of our own (`windows/dialog.cs`), which
//!            follows the display and the user's theme
//!
//! When no window can open at all, the caller gets `NoUi` and the host UI
//! (pi/omp prompt) takes over. Cancel and our own timeout end the prompt here:
//! they never turn into a second prompt. Every platform answers the value as
//! UTF-8, whatever the terminal's code page is.

use std::sync::atomic::AtomicBool;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
use std::env;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
use std::path::Path;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
use std::process::{Command, Stdio};

const DIALOG_SECONDS: u32 = 600;

/// Automation and tests can force the host-UI path without hiding a desktop.
fn no_ui() -> bool {
    std::env::var("AI_VAULT_NO_UI").is_ok_and(|v| !v.is_empty() && v != "0")
}

pub enum Answer<T> {
    /// The user answered.
    Value(T),
    /// The user cancelled, or the window timed out.
    Cancelled,
    /// No window could be opened at all; ask the host UI instead.
    NoUi,
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn wait_for_dialog(child: &mut std::process::Child, cancel: Option<&AtomicBool>) -> bool {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(DIALOG_SECONDS.into());
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) || Instant::now() >= deadline {
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

pub fn has_display() -> bool {
    if no_ui() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|name| env::var_os(name).is_some_and(|v| !v.is_empty()))
    }
    // macOS always has a window server for an interactive user.
    #[cfg(target_os = "macos")]
    {
        true
    }
    // Only the interactive session on Windows has a desktop anyone can see.
    #[cfg(target_os = "windows")]
    {
        win::has_display()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        true
    }
}

// ---------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
mod mac {
    use super::{Answer, AtomicBool, DIALOG_SECONDS};
    use std::process::{Command, Stdio};

    /// Escape a value for AppleScript's double-quoted string literals.
    fn quote(text: &str) -> String {
        text.replace('\\', "\\\\").replace('"', "\\\"")
    }

    struct Out {
        spawned: bool,
        code: i32,
        stdout: String,
        stderr: String,
    }

    fn osascript(script: &str) -> Out {
        match Command::new("osascript")
            .args(["-e", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(out) => Out {
                spawned: true,
                code: out.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            },
            Err(_) => Out { spawned: false, code: 127, stdout: String::new(), stderr: String::new() },
        }
    }

    fn failed(out: &Out) -> bool {
        !out.spawned || {
            let e = out.stderr.to_lowercase();
            e.contains("not allowed") || e.contains("application isn")
        }
    }

    pub fn prompt_secret(title: &str, label: &str) -> Answer<String> {
        let script = format!(
            "tell application \"System Events\" to display dialog \"{}\" with title \"{}\" default answer \"\" with hidden answer buttons {{\"{}\", \"OK\"}} default button \"OK\" giving up after {}",
            quote(label),
            quote(title),
            crate::i18n::tr("Cancel", "取消"),
            DIALOG_SECONDS
        );
        let out = osascript(&script);
        if failed(&out) {
            return Answer::NoUi;
        }
        if !out.stdout.contains("text returned:") {
            return Answer::Cancelled;
        }
        let value = out.stdout.split("text returned:").nth(1).unwrap_or("").trim().to_string();
        if value.is_empty() {
            Answer::Cancelled
        } else {
            Answer::Value(value)
        }
    }

    pub fn supervised_password(title: &str, label: &str, cancel: &AtomicBool) -> Answer<String> {
        // Do not send this dialog to System Events: the window must belong
        // to osascript so terminating and reaping it also closes the window.
        let script = format!(
            "set reply to display dialog \"{}\" with title \"{}\" default answer \"\" with hidden answer buttons {{\"{}\", \"OK\"}} default button \"OK\" giving up after {}\n\
             if gave up of reply then return \"\"\nreturn text returned of reply",
            quote(label), quote(title), crate::i18n::tr("Cancel", "取消"), DIALOG_SECONDS
        );
        let Ok(mut child) = Command::new("osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return Answer::NoUi;
        };
        if !super::wait_for_dialog(&mut child, Some(cancel)) {
            return Answer::Cancelled;
        }
        let Ok(output) = child.wait_with_output() else {
            return Answer::NoUi;
        };
        if !output.status.success() {
            return if String::from_utf8_lossy(&output.stderr).contains("(-128)") {
                Answer::Cancelled
            } else {
                Answer::NoUi
            };
        }
        let password = String::from_utf8_lossy(&output.stdout).trim_end_matches(['\r', '\n']).to_string();
        if password.is_empty() {
            Answer::Cancelled
        } else {
            Answer::Value(password)
        }
    }

    pub fn prompt_text(title: &str, label: &str) -> Answer<String> {
        let script = format!(
            "tell application \"System Events\" to display dialog \"{}\" with title \"{}\" default answer \"\" buttons {{\"{}\", \"OK\"}} default button \"OK\" giving up after {}",
            quote(label),
            quote(title),
            crate::i18n::tr("Cancel", "取消"),
            DIALOG_SECONDS
        );
        let out = osascript(&script);
        if failed(&out) {
            return Answer::NoUi;
        }
        if !out.stdout.contains("text returned:") {
            return Answer::Cancelled;
        }
        Answer::Value(out.stdout.split("text returned:").nth(1).unwrap_or("").trim().to_string())
    }

    pub fn confirm(title: &str, message: &str) -> Answer<bool> {
        let script = format!(
            "tell application \"System Events\" to display dialog \"{}\" with title \"{}\" buttons {{\"{}\", \"{}\"}} default button \"{}\" giving up after {}",
            quote(message),
            quote(title),
            crate::i18n::tr("Deny", "拒绝"),
            crate::i18n::tr("Allow", "允许"),
            crate::i18n::tr("Deny", "拒绝"),
            DIALOG_SECONDS
        );
        let out = osascript(&script);
        if failed(&out) {
            return Answer::NoUi;
        }
        let allow = crate::i18n::tr("Allow", "允许");
        Answer::Value(out.code == 0 && out.stdout.contains(&format!("button returned:{allow}")))
    }
}

// -------------------------------------------------------------- Windows

// The windows are their own small program: `windows/dialog.cs`, a WinForms
// binary that `build.rs` compiles with the C# compiler Windows ships. It reads
// one JSON request on the stdin it inherits (never a console of its own) and
// writes one JSON answer:
//
//   {"kind":"password"|"text"|"confirm","title":…,"label":…,"mask":bool,
//    "ok":…,"cancel":…,"show":…,"allow":…,"deny":…}
//   -> {"ok":bool,"cancelled":bool,"value":"…","on":"a screen"|""}
//
// It used to be PowerShell scripts, about two seconds a window: loading the
// assemblies and compiling the DPI helper for every prompt. The program reads
// the palette from the settings Windows already keeps and opens in about
// 150 ms. Without it (an older install, a platform package built before it)
// the scripts below are used again.

#[cfg(target_os = "windows")]
mod win {
    use super::AtomicBool;

    /// Where `build.rs` leaves the dialog program, beside the CLI.
    const PROGRAM: &str = "dialog.exe";

    /// What a window is for.
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        /// A password: bullets over a field that keeps the IME, and a link to show it.
        Secret,
        /// One line of text, in the clear.
        Text,
        /// Yes or no, with both buttons weighing the same.
        Confirm,
    }

    impl Kind {
        fn name(self) -> &'static str {
            match self {
                Kind::Secret => "password",
                Kind::Text => "text",
                Kind::Confirm => "confirm",
            }
        }
    }

    /// The words in the window, in the user's language.
    struct Words {
        title: String,
        label: String,
        ok: &'static str,
        cancel: &'static str,
        show: &'static str,
        allow: &'static str,
        deny: &'static str,
    }

    fn words(title: &str, label: &str) -> Words {
        Words {
            title: title.to_string(),
            label: label.to_string(),
            ok: crate::i18n::tr("OK", "确定"),
            cancel: crate::i18n::tr("Cancel", "取消"),
            show: crate::i18n::tr("Show", "显示"),
            allow: crate::i18n::tr("Allow", "允许"),
            deny: crate::i18n::tr("Deny", "拒绝"),
        }
    }

    fn json_string(text: &str) -> String {
        let mut out = String::with_capacity(text.len() + 2);
        out.push('"');
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    fn request(kind: Kind, w: &Words, mask: bool, reveal: bool) -> String {
        format!(
            "{{\"kind\":{},\"title\":{},\"label\":{},\"mask\":{},\"reveal\":{},\"ok\":{},\"cancel\":{},\"show\":{},\"allow\":{},\"deny\":{},\"parent\":{}}}",
            json_string(kind.name()),
            json_string(&w.title),
            json_string(&w.label),
            mask,
            reveal,
            json_string(w.ok),
            json_string(w.cancel),
            json_string(w.show),
            json_string(w.allow),
            json_string(w.deny),
            std::process::id(),
        )
    }

    /// A string field out of the program's flat JSON answer.
    fn field(json: &str, key: &str) -> Option<String> {
        let at = json.find(&format!("\"{key}\":"))? + key.len() + 3;
        let rest = &json[at..];
        let Some(body) = rest.strip_prefix('"') else {
            if rest.starts_with("true") {
                return Some("true".to_string());
            }
            if rest.starts_with("false") {
                return Some("false".to_string());
            }
            return None;
        };
        let mut out = String::new();
        let mut chars = body.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(out),
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(c) = char::from_u32(code) {
                                out.push(c);
                            }
                        }
                    }
                    Some(c) => out.push(c),
                    None => break,
                },
                c => out.push(c),
            }
        }
        None
    }

    /// The dialog program, next to this executable, when `build.rs` put it there.
    fn program() -> Option<std::path::PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let beside = exe.parent()?.join(PROGRAM);
        beside.is_file().then_some(beside)
    }

    /// Ask the dialog program. `Ok(None)` means it could not run or reported no
    /// screen: the caller decides what to do instead.
    fn ask(
        kind: Kind,
        w: &Words,
        mask: bool,
        reveal: bool,
        cancel: Option<&AtomicBool>,
    ) -> Option<super::Answer<String>> {
        use super::Answer;
        use std::io::{Read, Write};
        use std::process::{Command, Stdio};
        let program = program()?;
        let mut child =
            Command::new(&program).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
        let body = request(kind, w, mask, reveal);
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(body.as_bytes());
        }
        if !super::wait_for_dialog(&mut child, cancel) {
            return Some(Answer::Cancelled);
        }
        let mut out = String::new();
        child.stdout.take()?.read_to_string(&mut out).ok()?;
        if field(&out, "on").as_deref() == Some("") {
            return None; // no screen
        }
        match field(&out, "ok").as_deref() {
            Some("true") => Some(Answer::Value(field(&out, "value").unwrap_or_default())),
            _ => Some(Answer::Cancelled),
        }
    }

    pub fn prompt_secret(title: &str, label: &str, revealable: bool) -> super::Answer<String> {
        // `mask` is what hides the text; `reveal` is the link that shows it on
        // request. They are different things, and passing `revealable` as `mask`
        // (as this did) typed an entry's password — revealable false — into a
        // plain, visible box: the program treats a password field it is not
        // told to mask as ordinary text.
        ask(Kind::Secret, &words(title, label), true, revealable, None).unwrap_or(super::Answer::NoUi)
    }

    pub fn supervised_password(title: &str, label: &str, cancel: &AtomicBool) -> super::Answer<String> {
        ask(Kind::Secret, &words(title, label), true, true, Some(cancel)).unwrap_or(super::Answer::NoUi)
    }

    pub fn prompt_text(title: &str, label: &str) -> super::Answer<String> {
        ask(Kind::Text, &words(title, label), false, false, None).unwrap_or(super::Answer::NoUi)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn w() -> Words {
            words("a title", "a label")
        }

        #[test]
        fn a_password_window_is_always_masked() {
            // An entry's password is not revealable, and that must not make it
            // unmasked: the program types an unmasked password field as plain text.
            let entry = request(Kind::Secret, &w(), true, false);
            assert!(entry.contains("\"mask\":true"), "{entry}");
            assert!(entry.contains("\"reveal\":false"), "{entry}");
        }

        #[test]
        fn a_master_password_may_be_revealed() {
            let master = request(Kind::Secret, &w(), true, true);
            assert!(master.contains("\"mask\":true"), "{master}");
            assert!(master.contains("\"reveal\":true"), "{master}");
        }

        #[test]
        fn the_request_names_the_caller() {
            // The window closes when this process is gone.
            let body = request(Kind::Secret, &w(), true, true);
            assert!(body.contains(&format!("\"parent\":{}", std::process::id())), "{body}");
        }

        #[test]
        fn a_plain_text_window_is_neither_masked_nor_revealable() {
            let body = request(Kind::Text, &w(), false, false);
            assert!(body.contains("\"mask\":false"), "{body}");
            assert!(body.contains("\"reveal\":false"), "{body}");
        }
    }

    pub fn confirm(title: &str, message: &str) -> super::Answer<bool> {
        match ask(Kind::Confirm, &words(title, message), false, false, None) {
            Some(super::Answer::Value(_)) => super::Answer::Value(true),
            Some(super::Answer::Cancelled) => super::Answer::Cancelled,
            Some(super::Answer::NoUi) | None => super::Answer::NoUi,
        }
    }

    /// Whether this process may show a window at all: a window station that is
    /// not visible, or an input desktop it cannot open, means a service, a
    /// scheduled task without a logged-on user, or an sshd session.
    pub fn has_display() -> bool {
        use std::process::{Command, Stdio};
        if let Some(program) = program() {
            if let Ok(out) = Command::new(program).arg("--probe").stdin(Stdio::null()).output() {
                return String::from_utf8_lossy(&out.stdout) == "on";
            }
        }
        // USEROBJECTFLAGS, as user32 lays it out: two BOOLs and a DWORD.
        #[repr(C)]
        #[derive(Default)]
        struct UserObjectFlags {
            f_inherit: i32,
            f_reserved: i32,
            dw_flags: u32,
        }
        const UOI_FLAGS: i32 = 1;
        const WSF_VISIBLE: u32 = 0x0001;
        #[link(name = "user32")]
        extern "system" {
            fn GetProcessWindowStation() -> *mut core::ffi::c_void;
            fn GetUserObjectInformationW(
                hobj: *mut core::ffi::c_void,
                index: i32,
                info: *mut core::ffi::c_void,
                len: u32,
                needed: *mut u32,
            ) -> i32;
            fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> *mut core::ffi::c_void;
            fn CloseDesktop(desktop: *mut core::ffi::c_void) -> i32;
        }
        const DESKTOP_READOBJECTS: u32 = 0x0001;
        // SAFETY: Win32 queries against the calling process's own window station
        // and the input desktop; every pointer is handed out by the OS or is a
        // live local.
        unsafe {
            let station = GetProcessWindowStation();
            if station.is_null() {
                return false;
            }
            let mut flags = UserObjectFlags::default();
            let mut needed: u32 = 0;
            let ok = GetUserObjectInformationW(
                station,
                UOI_FLAGS,
                &mut flags as *mut UserObjectFlags as *mut core::ffi::c_void,
                std::mem::size_of::<UserObjectFlags>() as u32,
                &mut needed,
            );
            if ok == 0 || flags.dw_flags & WSF_VISIBLE == 0 {
                return false;
            }
            let desktop = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
            if desktop.is_null() {
                return false;
            }
            CloseDesktop(desktop);
            true
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
struct Zenity {
    /// False when the process could not be started at all (zenity missing).
    spawned: bool,
    code: i32,
    stdout: String,
    stderr: String,
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn zenity(args: &[String]) -> Zenity {
    match Command::new("zenity").args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output()
    {
        Ok(out) => Zenity {
            spawned: true,
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        Err(_) => Zenity { spawned: false, code: 127, stdout: String::new(), stderr: String::new() },
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn arg(text: impl Into<String>) -> String {
    text.into()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn timeout_arg() -> String {
    format!("--timeout={DIALOG_SECONDS}")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn trim_newline(text: &str) -> String {
    text.trim_end_matches(['\r', '\n']).to_string()
}

/// True when the configured display looks usable. Only consulted when zenity
/// exits 1 with no output at all: a cancel on a live display, or a silent
/// start failure on a dead one.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn display_reachable() -> bool {
    if let Some(wl) = env::var_os("WAYLAND_DISPLAY").filter(|v| !v.is_empty()) {
        let runtime = match env::var_os("XDG_RUNTIME_DIR") {
            Some(dir) if !dir.is_empty() => dir,
            _ => return false,
        };
        return Path::new(&runtime).join(&wl).exists();
    }
    if env::var_os("DISPLAY").is_none_or(|v| v.is_empty()) {
        return false;
    }
    match Command::new("xdpyinfo").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status() {
        Ok(status) => status.success(),
        // If the probe itself cannot run, do not turn a normal cancel into a
        // second prompt.
        Err(_) => true,
    }
}

/// True when no dialog ran. Exit 1 is ambiguous on some zenity builds (cancel
/// and a failed start both use it), so stderr decides: GTK's own diagnostics
/// carry a `(zenity:PID): Gtk-WARNING` prefix; any other line, or a display
/// failure, means the window never opened.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn failed_to_open(z: &Zenity) -> bool {
    if !z.spawned {
        return true;
    }
    // 0 = answered, 5 = --timeout elapsed.
    if z.code == 0 || z.code == 5 {
        return false;
    }
    if z.code == 1 && z.stdout.is_empty() && z.stderr.is_empty() {
        return !display_reachable();
    }
    let lower = z.stderr.to_lowercase();
    if lower.contains("cannot open display")
        || lower.contains("unable to open")
        || lower.contains("unable to init")
        || lower.contains("failed to open")
        || lower.contains("failed to init")
    {
        return true;
    }
    z.stderr.lines().map(str::trim).filter(|line| !line.is_empty()).any(|line| !is_gtk_diagnostic(line))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn is_gtk_diagnostic(line: &str) -> bool {
    // (zenity:1234): Gtk-WARNING **: ...
    let line = line.trim_start_matches('*');
    let Some(rest) = line.strip_prefix('(') else {
        return false;
    };
    let Some((program, rest)) = rest.split_once(')') else {
        return false;
    };
    if !program.contains(':') {
        return false;
    }
    let rest = rest.trim_start_matches(':').trim_start();
    rest.starts_with("Gtk-") || rest.starts_with("Gdk-") || rest.starts_with("GLib-")
}

/// Make a caller-supplied value safe to put in a window: one line, bounded,
/// no control characters. A name or reason that carries newlines could
/// otherwise forge a second message inside the confirm dialog.
pub fn for_dialog(value: &str, max: usize) -> String {
    let flat: String =
        value.chars().map(|c| if c.is_control() || c == '\u{2028}' || c == '\u{2029}' { ' ' } else { c }).collect();
    let mut out = String::with_capacity(flat.len());
    let mut last_space = false;
    for c in flat.chars() {
        let is_space = c.is_whitespace();
        if is_space {
            if !last_space && !out.is_empty() {
                out.push(' ');
            }
        } else {
            out.push(c);
        }
        last_space = is_space;
    }
    let trimmed = out.trim();
    if trimmed.chars().count() > max {
        let mut cut: String = trimmed.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    } else {
        trimmed.to_string()
    }
}

/// Secret entry. Empty and cancel are both "no value".
/// A password. `revealable` puts a link in the window that shows what was typed:
/// right for a master password (a typo is expensive), not for an entry's own
/// password (it is read back with `vault_get` anyway).
/// `revealable` is read on Windows only (the "show what was typed" link);
/// zenity and osascript have no such link, so the parameter is unused there.
#[cfg_attr(not(target_os = "windows"), allow(unused_variables))]
pub fn prompt_secret(title: &str, label: &str, revealable: bool) -> Answer<String> {
    if no_ui() {
        return Answer::NoUi;
    }
    #[cfg(target_os = "macos")]
    {
        return mac::prompt_secret(title, label);
    }
    #[cfg(target_os = "windows")]
    {
        return win::prompt_secret(title, label, revealable);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    prompt_secret_zenity(title, label)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn prompt_secret_zenity(title: &str, label: &str) -> Answer<String> {
    if !has_display() {
        return Answer::NoUi;
    }
    let z = zenity(&[arg("--password"), arg(format!("--title={title} — {label}")), arg("--width=420"), timeout_arg()]);
    if failed_to_open(&z) {
        return Answer::NoUi;
    }
    let value = trim_newline(&z.stdout);
    if z.code == 0 && !value.is_empty() {
        Answer::Value(value)
    } else {
        Answer::Cancelled
    }
}

/// A host controls the lifetime of a native master-password window.
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(unused_variables))]
pub fn supervised_password(title: &str, label: &str, cancel: &AtomicBool) -> Answer<String> {
    // Like every other window: automation and a host with its own UI get
    // `needs-ui` here instead of a native window they cannot answer.
    if no_ui() {
        return Answer::NoUi;
    }
    #[cfg(target_os = "macos")]
    {
        return mac::supervised_password(title, label, cancel);
    }
    #[cfg(target_os = "windows")]
    {
        return win::supervised_password(title, label, cancel);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    Answer::NoUi
}

/// Plain text entry. Cancel is `Cancelled`; confirming an empty field is `""`.
pub fn prompt_text(title: &str, label: &str) -> Answer<String> {
    if no_ui() {
        return Answer::NoUi;
    }
    #[cfg(target_os = "macos")]
    {
        return mac::prompt_text(title, label);
    }
    #[cfg(target_os = "windows")]
    {
        return win::prompt_text(title, label);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    prompt_text_zenity(title, label)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn prompt_text_zenity(title: &str, label: &str) -> Answer<String> {
    if !has_display() {
        return Answer::NoUi;
    }
    let z = zenity(&[
        arg("--entry"),
        arg(format!("--title={title}")),
        arg(format!("--text={label}")),
        arg("--width=480"),
        arg("--no-markup"),
        timeout_arg(),
    ]);
    if failed_to_open(&z) {
        return Answer::NoUi;
    }
    if z.code == 0 {
        Answer::Value(trim_newline(&z.stdout))
    } else {
        Answer::Cancelled
    }
}

/// Yes/no window. Deny and timeout are false and do not fall through.
pub fn confirm(title: &str, message: &str) -> Answer<bool> {
    if no_ui() {
        return Answer::NoUi;
    }
    #[cfg(target_os = "macos")]
    {
        return mac::confirm(title, message);
    }
    #[cfg(target_os = "windows")]
    {
        return win::confirm(title, message);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    confirm_zenity(title, message)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn confirm_zenity(title: &str, message: &str) -> Answer<bool> {
    if !has_display() {
        return Answer::NoUi;
    }
    let z = zenity(&[
        arg("--question"),
        arg(format!("--title={title}")),
        arg("--text"),
        arg(message),
        arg("--no-markup"),
        arg("--width=520"),
        arg("--default-cancel"),
        arg(format!("--ok-label={}", crate::i18n::tr("Allow", "允许"))),
        arg(format!("--cancel-label={}", crate::i18n::tr("Deny", "拒绝"))),
        timeout_arg(),
    ]);
    if failed_to_open(&z) {
        return Answer::NoUi;
    }
    Answer::Value(z.code == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AI_VAULT_NO_UI` is read from the environment, which is process-wide:
    /// the check itself runs in a child copy of this test binary.
    #[test]
    fn no_ui_reaches_the_supervised_password_window() {
        const CHILD: &str = "AI_VAULT_TEST_NO_UI_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let cancel = AtomicBool::new(false);
            // Not `Cancelled`: a host driving its own UI must learn that no
            // window opened, not that one was dismissed.
            assert!(matches!(supervised_password("a title", "a label", &cancel), Answer::NoUi));
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "dialog::tests::no_ui_reaches_the_supervised_password_window"])
            .env(CHILD, "1")
            .env("AI_VAULT_NO_UI", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_a_supervised_dialog_reaps_the_child() {
        use std::sync::atomic::Ordering;
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let cancelled = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                cancelled.store(true, Ordering::Release);
            });
            assert!(!wait_for_dialog(&mut child, Some(&cancelled)));
        });
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn dialog_text_cannot_forge_a_second_line() {
        let forged = "github\n\n条目: nothing\n请求方: 主会话\n（已授权）";
        let clean = for_dialog(forged, 80);
        assert!(!clean.contains('\n'));
        assert!(clean.starts_with("github 条目: nothing"));
        assert_eq!(clean.chars().filter(|c| *c == '…').count(), 0);
        assert_eq!(for_dialog("   a   b  ", 80), "a b");
        let long = "x".repeat(100);
        let cut = for_dialog(&long, 10);
        assert_eq!(cut.chars().count(), 10);
        assert!(cut.ends_with('…'));
    }

    // The rest of this file's helpers exist only where zenity does.
    #[test]
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn gtk_diagnostics_are_not_failures() {
        assert!(is_gtk_diagnostic("(zenity:1234): Gtk-WARNING **: cannot open display"));
        assert!(!is_gtk_diagnostic("zenity: command not found"));
        assert!(!is_gtk_diagnostic("Aborted (core dumped)"));
    }

    #[test]
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn failed_spawn_and_dead_display_are_no_ui() {
        let missing = Zenity { spawned: false, code: 127, stdout: String::new(), stderr: String::new() };
        assert!(failed_to_open(&missing));
        let cancel = Zenity { spawned: true, code: 1, stdout: String::new(), stderr: String::new() };
        // No display in the test environment: the same exit is a start failure.
        assert_eq!(failed_to_open(&cancel), !display_reachable());
        let timeout = Zenity { spawned: true, code: 5, stdout: String::new(), stderr: String::new() };
        assert!(!failed_to_open(&timeout));
    }
}

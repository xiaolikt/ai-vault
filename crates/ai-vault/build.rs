//! Build steps for the one platform that needs a second binary.
//!
//! `crates/ai-vault/windows/dialog.cs` is the CLI's dialog program: a small
//! WinForms application that the Rust side starts and talks to over stdin and
//! stdout. Building it from the Rust build keeps it honest — the binary lands
//! beside `ai-vault.exe`, and `cargo build` is still all there is to do.
//!
//! Nothing here touches the Rust build when it cannot run: a host without the
//! C# compiler still builds `ai-vault.exe`, and the Windows dialogs fall back to
//! the PowerShell scripts in `dialog.rs` (slower, same windows).

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=windows/dialog.cs");

    // Only a Windows build has a dialog program; emit nothing anywhere else.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let source = PathBuf::from("windows").join("dialog.cs");
    let Some(out_dir) = std::env::var_os("OUT_DIR") else { return };
    // OUT_DIR is <target>/<profile>/build/<pkg>-<hash>/out: four levels up is
    // <target>/<profile>, the directory the binaries go in, which is where the
    // CLI looks for it. (Nth is counted from zero, "out" being the first.)
    let bin_dir = PathBuf::from(&out_dir)
        .ancestors()
        .nth(4)
        .map(PathBuf::from)
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(|| PathBuf::from(&out_dir));
    let output = bin_dir.join("dialog.exe");

    match compile(&source, &output) {
        Ok(()) => {}
        Err(why) => {
            // The Linux and macOS builds never get here; a Windows host without
            // csc does, and keeps working with the fallback.
            println!("cargo:warning=the Windows dialog program was not built ({why}); the PowerShell dialogs will be used");
        }
    }
}

fn compile(source: &PathBuf, output: &PathBuf) -> Result<(), String> {
    let csc = std::env::var_os("CSC")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("SystemRoot").map(|root| {
                let base = PathBuf::from(root);
                // The C# 5 compiler that ships with the framework: enough for
                // this file, and no SDK to install.
                let path = base.join("Microsoft.NET").join("Framework64").join("v4.0.30319").join("csc.exe");
                if path.is_file() {
                    path
                } else {
                    base.join("Microsoft.NET").join("Framework").join("v4.0.30319").join("csc.exe")
                }
            })
        })
        .filter(|path| path.is_file())
        .ok_or("no csc.exe (the .NET Framework C# compiler) on this machine")?;

    if let Some(parent) = output.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let status = Command::new(&csc)
        .arg("/nologo")
        .arg("/target:winexe")
        .arg("/optimize+")
        .arg(format!("/out:{}", output.display()))
        .arg("/r:System.Windows.Forms.dll")
        .arg("/r:System.Drawing.dll")
        .arg(source)
        .status()
        .map_err(|error| format!("cannot run {}: {error}", csc.display()))?;
    if !status.success() {
        return Err(format!("csc exited with {status}"));
    }
    Ok(())
}

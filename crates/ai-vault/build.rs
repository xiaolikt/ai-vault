//! Build steps for the one platform that needs a second binary.
//!
//! `crates/ai-vault/windows/dialog.cs` is the CLI's dialog program: a small
//! WinForms application that the Rust side starts and talks to over stdin and
//! stdout. Building it from the Rust build keeps it honest — the binary lands
//! beside `ai-vault.exe`, and `cargo build` is still all there is to do.
//!
//! On a Windows target the compiler is required: without the program the CLI
//! has no way to ask for a password, so the build stops and says why. Other
//! targets emit nothing at all.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=windows/dialog.cs");

    // Only a Windows build has a dialog program; emit nothing anywhere else.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let source = PathBuf::from("windows").join("dialog.cs");
    let Some(out_dir) = std::env::var_os("OUT_DIR") else {
        return;
    };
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

    // A CLI built *on* Windows without its dialog program cannot ask for a
    // password: fail here, where the reason is on screen, rather than at
    // runtime, where it would be a window that never opens. A cross build for
    // Windows cannot run the program here anyway — it is a developer's check —
    // so it warns and carries on; the npm platform package refuses to be
    // staged without dialog.exe (scripts/stage-npm.sh), which is where that
    // would otherwise ship.
    if let Err(why) = compile(&source, &output) {
        let host_is_windows = std::env::var("HOST").map(|h| h.contains("windows")).unwrap_or(false);
        if host_is_windows {
            panic!(
                "cannot build the Windows dialog program: {why}\n\
                 it is compiled with the C# compiler that ships with the .NET Framework\n\
                 (%SystemRoot%\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe);\n\
                 set CSC to another one to use that instead"
            );
        }
        println!("cargo:warning=the Windows dialog program was not built ({why}); this is a cross build, so it cannot be compiled here");
    }
}

fn compile(source: &Path, output: &Path) -> Result<(), String> {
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

use std::process::{Command, Stdio};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::i18n::tr;

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Unauthenticated,
    Locked,
    Unlocked,
}

fn bw() -> Command {
    let mut cmd = Command::new("bw");
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    for name in std::env::vars_os().map(|(name, _)| name) {
        let key = name.to_string_lossy().to_ascii_uppercase();
        if key.starts_with("BW_") || key.starts_with("AI_VAULT_") {
            cmd.env_remove(name);
        }
    }
    cmd
}

pub fn status(key: Option<&str>) -> Result<Status, String> {
    #[derive(Deserialize)]
    struct Reply {
        status: Status,
    }
    let mut cmd = bw();
    if let Some(key) = key {
        cmd.env("BW_SESSION", key);
    }
    let output = cmd
        .args(["status", "--nointeraction"])
        .output()
        .map_err(|_| tr("Cannot run bw; check PATH", "无法运行 bw；请检查 PATH"))?;
    if !output.status.success() {
        return Err(tr("Bitwarden CLI status failed", "Bitwarden CLI 状态查询失败").into());
    }
    serde_json::from_slice::<Reply>(&output.stdout)
        .map(|reply| reply.status)
        .map_err(|_| tr("Invalid Bitwarden CLI status", "Bitwarden CLI 返回的状态无效").into())
}

pub fn unlock(password: &str) -> Result<Zeroizing<String>, String> {
    if password.is_empty() {
        return Err(tr("Bitwarden password cannot be empty", "Bitwarden 密码不能为空").into());
    }
    let output = bw()
        .args(["unlock", "--passwordenv", "BW_MASTER_PASSWORD", "--raw"])
        .env("BW_MASTER_PASSWORD", password)
        .output()
        .map_err(|_| tr("Cannot start Bitwarden CLI", "无法启动 Bitwarden CLI"))?;
    // A CLI diagnostic may quote its input. Do not relay stdout or stderr on failure.
    if !output.status.success() {
        return Err(tr(
            "Bitwarden unlock failed; check the master password and CLI login",
            "Bitwarden 解锁失败；请检查主密码和 CLI 登录状态",
        )
        .into());
    }
    let mut key = Zeroizing::new(
        String::from_utf8(output.stdout).map_err(|_| tr("Invalid Bitwarden session", "无效的 Bitwarden 会话"))?,
    );
    let len = key.trim_end_matches(['\r', '\n']).len();
    key.truncate(len);
    if key.is_empty() || status(Some(&key))? != Status::Unlocked {
        return Err(tr("Bitwarden did not accept the new session", "Bitwarden 未接受新会话").into());
    }
    Ok(key)
}

//! Provider policy only. The host still owns the confirmation window and audit.
use crate::config::{Config, ImportPolicy};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Action {
    Fill,
    Run,
    Inject,
    Clipboard,
    Reveal,
    Delete,
    Create,
    Edit,
    Fallback,
    #[value(name = "ente.code")]
    EnteCode,
    Import,
    Export,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Ask,
    Metadata,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Decision {
    pub effect: Effect,
    pub rule: &'static str,
}

impl Action {
    /// Mandatory prompts also work without an initialized or unlocked local store.
    pub fn decide<E>(self, item_id: Option<&str>, load: impl FnOnce() -> Result<Config, E>) -> Result<Decision, E> {
        use Effect::*;
        let confirm = |required, rule| Decision { effect: if required { Ask } else { Allow }, rule };
        Ok(match self {
            Self::Reveal | Self::Delete | Self::Import | Self::Export => confirm(true, "mandatory"),
            Self::Fallback => match load()?.bitwarden.import {
                ImportPolicy::Always => confirm(false, "bitwarden.import=always"),
                ImportPolicy::Ask => confirm(true, "bitwarden.import=ask"),
                ImportPolicy::Never => Decision { effect: Metadata, rule: "bitwarden.import=never" },
            },
            Self::EnteCode => confirm(load()?.ente.confirm, "ente.confirm"),
            Self::Create => confirm(load()?.approvals.bw_create, "bitwarden.confirmCreate"),
            Self::Edit => confirm(load()?.approvals.bw_edit, "bitwarden.confirmEdit"),
            Self::Fill | Self::Run | Self::Inject | Self::Clipboard => {
                let config = load()?;
                let required = config.bitwarden.confirm;
                if required
                    && item_id
                        .is_some_and(|id| config.approvals.bw_allow_ids.iter().any(|v| v.eq_ignore_ascii_case(id)))
                {
                    confirm(false, "bitwarden.allowIds")
                } else {
                    confirm(required, "bitwarden.confirm")
                }
            }
        })
    }
}

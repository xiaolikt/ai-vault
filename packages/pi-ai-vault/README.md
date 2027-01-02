# pi-ai-vault

[中文版](README.zh.md)

The pi extension for [ai-vault](https://www.npmjs.com/package/@xiaolikt/ai-vault) — **omp installs the same package** (omp is a pi-compatible fork; the manifest and tool API are identical, and the only differences are feature-detected at runtime in `src/host.ts`).

It hands one machine-wide encrypted secret store to your agent: `~/.ai-vault`, shared by every agent on the machine. The extension does no cryptography itself; it only holds a session token.

## Install

```bash
pi install npm:pi-ai-vault          # pi; brings the ai-vault CLI along
omp plugin install npm:pi-ai-vault   # omp; the same package
```

Then, in that host's session:

```
/vault init
```

(A dialog asks for the master password, twice. With a desktop it is the CLI's own window; without one, the host's prompt.)

The prompts the extension opens itself (Bitwarden's master password, a new entry's name, a yes/no before an injection) are windows too where there is one: zenity on Linux, the CLI's dialog program on Windows; macOS and a machine without a desktop use the host's prompt. A cancel is never asked twice, and a call cancelled while its window is open takes the window down with it.

You can also install straight from the repository: `pi install git:github.com/xiaolikt/ai-vault`.

Do not install `pi-bitwarden` or `omp-vault` as well: they register the same `bw_*` / `vault_*` tools. Both are archived.

## Tools

| Tool | What it does | Secret in tool result? |
|---|---|---|
| `vault_list` | local store metadata | no |
| `vault_get` | read one entry's metadata: local store first, then Bitwarden; a Bitwarden hit follows `bitwarden.import` (ask / import) | no |
| `vault_run` | run one command with a local entry's secret in `$VAULT_SECRET`; output scrubbed | no |
| `vault_fill` | Fill a local or Bitwarden password in OpenCode Browse MCP without submitting | no |
| `vault_add` | create or update a local entry with an optional login password | no |
| `vault_import` | copy matching Bitwarden entries into the local store after confirmation | no |
| `bw_save` | copy one local entry back to Bitwarden (asks first) | no |
| `vault_export` | copy local entries back to Bitwarden in one confirmed batch | no |
| `bw_list` / `bw_run` / `bw_clipboard` / `bw_reveal` | live Bitwarden through the `bw` CLI | no (`bw_reveal` excepted) |
| `bw_create` | create a Bitwarden item with an optional login password | no |
| `bw_edit` | change one Bitwarden item in place: only what you name, after a window lists every change | no |
| `bw_delete` | delete one Bitwarden item; its trash by default, for good with `permanent: true` (asks every time) | no |
| `bw_inject` | inject into the bash env (**pi only**; omp does not register it) | no |
| `ente_list` | Ente Auth entry metadata | no |
| `ente_code` | one current TOTP/Steam code, confirmed per call | yes, user-approved on the spot |

### Saving an available login password

For a login password the agent has already obtained or generated, pass the
top-level `password` argument to `vault_add`, `bw_create` or `bw_edit`.
The password goes to the CLI on stdin. Confirmation settings still apply.
The write result omits the password, but the host may retain tool arguments
in its transcript or logs. Never ask the user to paste a password into chat.

Omit `password` to prompt privately on creation or keep the current password
on update. For a manual Bitwarden password change, use `secrets: ["password"]`
instead. Keep passwords out of `fields` and `notes`. This option never unlocks
a vault or changes its master password.


`bw_list` reads the Bitwarden CLI's local list on every call. Use `search: "sshKey"` to list SSH keys and their fingerprints, or search by name, username, any URI, or fingerprint. If a recent change is missing, retry with `sync: true` to sync with the server first. This reuses the current unlock while it remains valid.

For SSH, pass the item ID from `bw_list` and `field: "privateKey"` to `bw_run` (one command) or `bw_inject` (Pi session). The extension normalizes line endings, adds a final LF and keeps the existing approval checks. No separate `bw unlock` is needed in the command. Clipboard and reveal tools do not accept this field.

## Commands

```
/vault init | unlock | lock | status | list | add | remove
/vault mode [every|time|never]      unlock policy (switching needs the master password)
/vault settings [key value]           bitwarden.*, ente.*
/vault ente-key                       save Ente's ENTE_CLI_VAULT_KEY
/vault grant <name> [minutes] | revoke <name|all> | audit [n]
/vault import <bitwarden.json> | import-bw [search]
/bw status|unlock|lock|clear
```

After `bw login`, use `/bw unlock` to reuse a verified session or the exact
login `bw-cli` in the unlocked local vault (`AI_VAULT_BW_ENTRY` overrides its
name). Normal vault read permissions apply. Without a usable local session
or a matching login, enter your Bitwarden master password in the window.
Manual input is not saved as a login. Never enter a master password in chat.

## Unlock policies

When the local store asks for its master password is a per-machine setting (`/vault mode`, switching needs the password):

| Mode | Behaviour |
|---|---|
| `time` (default, 4 hours) | asks once, then every pi/omp process on the machine shares that unlock for N hours |
| `every` | asks on every call; nothing is kept that could open the store |
| `never` | never asks, and reads open no window — the "the agent may use these freely" passwords |

By default (`time`) a read opens no window either: the master password that unlocked the session is the approval, and every read is audited. `/vault confirm on` puts a window on every read.

`vault_get` returns metadata only (never the secret). On a local miss it searches Bitwarden and shows you the metadata; following `bitwarden.import`, the hit is imported into ai-vault (so it never touches Bitwarden again). Use `vault_run` to use a local secret without showing it, and `bw_run` / `bw_inject` / `bw_clipboard` for Bitwarden. So **only the passwords you approve for import ever enter ai-vault**.

**OpenCode Browse MCP**: take a snapshot and call `vault_fill`, e.g. `{"name":"Example","tab":123,"ref":"e12","origin":"https://login.example.com"}`. For live Bitwarden add `"source":"bitwarden"` and use the item ID as `name`. The extension pipes input to `~/.local/bin/browse` (or set `AI_VAULT_BROWSE_BIN` to a trusted absolute CLI path) on the same trusted relay as MCP. No skill, clipboard or `vault_run` required. Only visible top-level password inputs on HTTPS (or HTTP loopback) are supported. The origin must match a saved URI; entries without URIs require separate approval every time. The password passes through the relay to the site; avoid untrusted pages and recording.

In omp, `tab.fillSecret(selector, { name, field?, reason? })` in the browser eval prelude fills a page field straight from a local ai-vault entry: the extension registers the `ai-vault` secret source, the browser host resolves the entry (approval window names the tab, URL and selector) and types it into the page. The value never enters the eval cell, a tool result, or the transcript. A denial fails the fill. (Upstream pi has no browser prelude, so nothing is registered there.)

Bitwarden's own master-password prompts follow their own switch (`bitwarden.unlock`), and Ente's keychain is bypassed by `ente.unlock` — see `/vault settings`.

## Ente

The `ente` CLI logs in once (`ente account login --app auth`); the extension is only its client: `ente_list` is metadata, `ente_code` confirms every time.

To skip the keychain entirely: `ente vault key generate` → `/vault settings ente.unlock never` → `/vault ente-key`. The key is sealed by ai-vault.

## Security boundary, in one paragraph

The model's `bash` can find a session token and even `list` with one you opened by hand — but it **cannot sign a read confirmation** (the signing secret lives only in the extension process), **cannot edit a token file** (HMAC'd; an edit voids it), and **cannot get a free `grant`** (that costs the master password). Full details in the repository README, *Security*.

MIT

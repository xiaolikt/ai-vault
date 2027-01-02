# ai-vault

[中文版](README.zh.md)

One encrypted secret store per machine. `ai-vault` is a Rust CLI that owns the
store, the cryptography and the desktop dialogs; the pi/omp extension is only a
client of it, so agents no longer keep a copy each.

```
~/.ai-vault/store.json      ChaCha20-Poly1305 + scrypt, 0600
~/.ai-vault/audit.log       who read what and when; never a value
~/.ai-vault/store.lock      file lock for read-modify-write across processes
$XDG_RUNTIME_DIR/ai-vault/sessions/<token>.json   unlock tokens (0600, tmpfs)
%TEMP%\ai-vault\sessions\<token>.json             the same on Windows: a regular file under the user's profile
```

Because the location is fixed and owned by the CLI, pi, omp, scripts and any
other agent on the machine see the same imported passwords. No more "this agent
imported it, that one didn't".

## Why a CLI plus an extension

- **One implementation of the cryptography** (Rust). The extension holds no key,
  no crypto code and no second store.
- **Sessions do not live in the agent process.** `ai-vault unlock` derives the
  key and writes a short token file; the extension only holds the token id. If
  the agent crashes, reloads or switches session, the key expires with the token.
- **One dialog implementation.** A password window is owned by a CLI process:
  its own dialog for a terminal user, or a supervised one (`prompt-password`)
  that a host cancels by closing a pipe. Where no window can open the CLI exits
  with code `3` and only then does the extension use its host's prompt. Two
  windows never compete for input.
- **Easy to add a host.** Any new agent, in any language, uses the same store if
  it can run `ai-vault get <name> --json`.

## Language

Documentation is English by default; [README.zh.md](README.zh.md) is the Chinese
edition. The CLI and the extension show English in dialogs, prompts and
messages unless `AI_VAULT_LANG=zh` is set (or the locale is `zh_*`); the
extension passes the language down to the CLI so both halves agree. Texts a
host parses — exit codes, `needs-ui:`, error patterns — never change.

## Install

### npm

Three packages:

| Package | Contents | Who installs it |
|---|---|---|
| `@xiaolikt/ai-vault` | the `bin/ai-vault.cjs` dispatcher + Rust sources | anyone who wants just the CLI |
| `@xiaolikt/ai-vault-<os>-<arch>` | the prebuilt binary, `os`/`cpu` gated | pulled in by the above |
| **`pi-ai-vault`** | the pi/omp extension (`vault_*` + `bw_*` + `ente_*` tools) | pi or omp; depends on the above |

```bash
npm i -g @xiaolikt/ai-vault      # just the CLI
pi install npm:pi-ai-vault       # the extension (brings the CLI along)
omp plugin install npm:pi-ai-vault
```

The extension is a pi extension manifest; omp is a pi-compatible fork, so
**one package serves both hosts**: omp gets `bw_run`, pi additionally gets
`bw_inject`. The only differences are feature-detected at runtime in `src/host.ts`.

The bare name `ai-vault` is taken on npm (3.5.1), hence the scope. `bin/ai-vault.cjs`
is only a forwarder: it finds the real binary in `@xiaolikt/ai-vault-<os>-<arch>`
and hands over argv, stdio and **the exit code** (3/4/5 are the host contract and
must not be rewritten).

### Platforms

| Platform | Status |
|---|---|
| Linux x64 / arm64 | ✅ published (`@xiaolikt/ai-vault-linux-x64` / `-linux-arm64`) |
| Windows x64 | ✅ published (`@xiaolikt/ai-vault-win32-x64`); dialogs via Windows PowerShell + WinForms, both built in |
| macOS arm64 / x64 | ✅ published (`@xiaolikt/ai-vault-darwin-arm64` / `-darwin-x64`), built by `.github/workflows/build.yml` on a macOS runner — the Apple SDK cannot be had anywhere else |

What is portable:
- **Crypto/storage**: pure Rust (chacha20poly1305, scrypt, hmac, sha2, base64, zeroize)
- **File locks**: `fs4` (flock on Linux/macOS, LockFileEx on Windows)
- **Permissions**: 0600/0700 on Unix; Windows has no mode bits and relies on the
  `%USERPROFILE%\.ai-vault` ACL
- **Session directory**: `$XDG_RUNTIME_DIR` (Linux), `$TMPDIR` (macOS), `%TEMP%`
  (Windows) — per-user; tmpfs on Linux, and on Windows a regular folder that the
  next `ai-vault` run sweeps of expired tokens
- **Dialogs**: zenity / osascript / PowerShell+WinForms behind one `Answer`
  contract (`NoUi` is what falls back to the host prompt)

Cross-compile yourself (no Mac or Windows machine needed):

```bash
cargo install cargo-zigbuild
rustup target add aarch64-unknown-linux-gnu x86_64-pc-windows-gnu
cargo zigbuild --release --target aarch64-unknown-linux-gnu
cargo zigbuild --release --target x86_64-pc-windows-gnu
./scripts/stage-npm.sh linux-arm64 --from target/aarch64-unknown-linux-gnu/release/ai-vault
./scripts/stage-npm.sh win32-x64  --from target/x86_64-pc-windows-gnu/release/ai-vault.exe
```

`stage-npm.sh` accepts either an npm platform name (`darwin-arm64`) or a Rust
triple (`aarch64-apple-darwin`). macOS binaries can only be linked with the
Apple SDK, so CI does that (build + publish on a `v*` tag). The darwin packages
are already listed under `optionalDependencies`; npm skips an optional
dependency that is not published yet, so the list can precede them.
`--from` refuses a binary older than the last version bump, and one that can run
here must also report the version being published.

### Windows

- **The extension starts `ai-vault.exe` itself.** Node will not run npm's
  `.cmd`/`.ps1` wrappers without a shell, so the plugin resolves the binary of
  `@xiaolikt/ai-vault-win32-x64` directly and, where only a wrapper exists, reads
  it and starts what it names with its own Node.
- **A dialog needs an interactive session.** Services, scheduled tasks that run
  without a logged-on user and sshd sessions have no visible desktop; there the
  CLI answers exit code 3 (`needs-ui`) and the host prompt is used. A window
  nobody answers closes after the same 600 s as on Linux, and counts as a cancel.
- **What is typed in a dialog is UTF-8**, whatever the console's code page is
  (936 on a Chinese Windows). A dialog that fails to open is reported as
  `needs-ui`, never as a cancel.
- **A password can be typed in any script.** Windows turns the IME off in a
  password edit control (so that a candidate window cannot show what is typed),
  and a Chinese master password could not be entered at all. The field is an
  ordinary text box whose text is hidden by colour instead: one bullet per
  character and a caret are drawn over it, and a check box shows the text.
- **The windows follow the display and the theme**, the way a zenity window
  follows the GTK theme: laid out for the screen's scale (DPI-aware above
  100 %), dark when the user's apps are dark (the title bar too), the user's
  accent colour on the one affirmative button, which is the rightmost one as in
  a GNOME dialog; Cancel is text only. Microsoft YaHei UI or Segoe UI, with the
  shield as the icon. The confirm window has Deny and Allow of equal weight,
  and Enter is Deny.
- **A window opens in front, with the keyboard.** Windows gives the foreground
  only to the process that is in front, to one it started, or to the one the
  last keystroke went to — never to a dialog started by an agent's CLI under a
  terminal host (herdr, VS Code), which is several processes away from whatever
  the user is looking at. Left alone, the window opened on top and inactive,
  and the password waited for a click. Now the window asks for the foreground
  plainly, then takes the two ways round the rule that still work (sharing the
  foreground thread's input for an instant; a tap on Alt), tries again a moment
  later if a menu closing elsewhere refused them, and failing all that flashes
  its taskbar button until the user comes. Keystrokes typed elsewhere go to the
  window from the moment it opens; the confirm window answers Deny to a stray
  Enter.
- **A long confirm message grows the window.** The message of a save (an entry
  with its fields, a URI, notes) used to run into the buttons and cover them:
  the text is drawn in front of them. The buttons now sit below the text,
  however many lines it takes.
- **What the extension asks for itself goes through the same window.**
  Bitwarden's master password, a new entry's name, a yes/no before an
  injection: on Linux these were zenity windows already, on macOS and Windows
  the host's own dialogs (pi's input line in the terminal). On Windows they are
  now the CLI's dialog program too, under the same rule: no screen, and the
  host's dialog is used; a cancel is never a second prompt. A call cancelled
  while its window is open takes the window down with it, instead of leaving
  an input in the terminal that nobody is waiting for. `AI_VAULT_DIALOG` names
  another program that speaks the dialog's stdin/stdout JSON.
- **`bw` installed with npm works** (`bw.cmd` is unwrapped the same way).
  `bw_run` needs Git for Windows: `bash.exe` is looked up next to the `git.exe`
  on PATH. The clipboard goes through Windows PowerShell, as UTF-8 on stdin and
  stdout.
- The store is `%USERPROFILE%\.ai-vault`, protected by the profile's ACL.

### From source / git

```bash
# 1. Build the CLI and put it on PATH (~/.local/bin/ai-vault)
./install.sh

# 2. The extension (the repo root has a pi manifest pointing at
#    packages/pi-ai-vault, so git installs keep working)
pi install git:github.com/xiaolikt/ai-vault
omp plugin install git+ssh://git@github.com/xiaolikt/ai-vault.git

# 3. Create the store (a dialog asks for the master password, twice)
/vault init
```

Requires Rust (`cargo`) to build; at runtime `zenity` for dialogs (the host
prompt is the fallback).

**Do not install `omp-vault` or `pi-bitwarden` alongside ai-vault**: they
register the same `vault_*` / `bw_*` tools and you get duplicates. Both are
archived; see *Migrating*.

### Migrating

- **From `omp-vault`** (the TypeScript predecessor): the first time `ai-vault`
  runs and `~/.ai-vault/store.json` is absent while `~/.omp/vault/store.json`
  exists, the CLI **copies** (never deletes) the store and audit log across.
  The master password is unchanged — the file format is the same, only the
  location moved. The old files stay for as long as you want a way back.
- **From `pi-bitwarden`** (archived): every tool it had is here under the same
  name. `pi remove git:github.com/xiaolikt/pi-bitwarden` first, then install
  `pi-ai-vault`.

## CLI

```text
ai-vault [--dir DIR] [--json] <command>
```

| Command | What it does |
|---|---|
| `path` | print the store and session locations |
| `doctor` | paths, whether initialised, desktop/zenity availability, KDF, version |
| `init [--password-stdin]` | create the store (a dialog sets the password twice); prints a token |
| `unlock [--password-stdin] [--requester ID]` | unlock under the current policy; prints a token |
| `mode [get]` / `mode set every\|time\|never [--hours N]` | show / switch the unlock policy (moving towards `never` needs the master password; `--password-stdin`, or `AI_VAULT_PASSWORD` for a host, supplies it) |
| `settings [key] [value]` | every setting: `vault.*` `bitwarden.*` `ente.*` |
| `bw-session get\|put\|clear` | the persisted `bw` session key (sealed at rest) |
| `ente-session get\|put\|clear` | Ente's `ENTE_CLI_VAULT_KEY` (sealed the same way) |
| `rekey` | raise an old store's scrypt parameters to the current default (needs the master password) |
| `status [--token T] [--requester ID]` | item count, expiry, live read grants. Without a token, pass `--requester` to adopt a shared `time` unlock in a separate session; otherwise status creates no session |
| `lock --token T \| --all` | drop a token (`--all` ends every session on the machine) |
| `list --token T` | entry metadata (name/username/URI); no passwords |
| `get <name> [--reason R] [--answer-stdin]` | read one entry; a confirm window opens unless a grant is live |
| `add --name N [--type TYPE] [--field NAME[=VALUE]]… [--username U] [--uri U] [--notes N] [--password-stdin or --secrets-stdin] [--yes]` | create or update an entry using a dialog or stdin |
| `save --yes [--file F]` | read an array of entries as JSON and write them (the import path) |
| `remove <name> [--yes]` | delete (quote names with spaces) |
| `grant <name> [--minutes N]` / `revoke <name\|--all>` | a standing read grant (default 5 min, max 60); `grant` costs the master password |
| `audit [n]` | the last n audit lines (default 30) |
| `import <bitwarden.json> [--yes]` | import an unencrypted Bitwarden export, every item type |

The token can also come from `AI_VAULT_TOKEN`. The store directory is `--dir`,
then `AI_VAULT_DIR`, then `~/.ai-vault`. `AI_VAULT_NO_UI=1` makes every dialog
answer `needs-ui` without opening a window (for automation and host-driven UIs).

### Exit codes (the host contract)

| Code | Meaning | What a host does |
|---|---|---|
| 0 | success | stdout is the result (JSON with `--json`) |
| 1 | error | show the first stderr line to the user |
| 2 | usage error | same |
| 3 | needs UI | stderr says `needs-ui: password\|text\|confirm`; the host prompts itself and sends the value back on stdin with the matching flag |
| 4 | user denied / cancelled | **do not retry**; ask the user |
| 5 | locked / wrong password | `unlock` again, or report the wrong password |

So a headless machine works too: `unlock --password-stdin`, `add --password-stdin --yes`
and `save --yes` need no window at all.

**Relaying a confirmation is a host privilege** and needs all three of:

```bash
AI_VAULT_HOST=1 \
AI_VAULT_HOST_SECRET=<the secret the host minted> \
ai-vault get <entry> --token <T> --answer-stdin --approval <hex> <<< 'y'
# approval = HMAC-SHA256(hostSecret, "allow:<T>:<entry lowercased>:y")
```

`unlock`/`init` only echo a `hostSecret` back to a caller that already presented
one. It exists only in the host process's memory; the CLI signs session files
with it and checks relays against it. Missing any one of the three, `--answer-stdin`
is exit code 2. That is why the model's `bash`, even with a token in hand,
cannot sign an "allow".

## Extension tools

| Tool | What it does | Tier | Secret in tool result? |
|---|---|---|---|
| `vault_list` | local store metadata | read | no |
| `vault_get` | read one entry's metadata: **local store first, Bitwarden second**; a Bitwarden hit follows `bitwarden.import` (ask / import) | read | no |
| `vault_run` | run one command with a local entry's secret in `$VAULT_SECRET`; output scrubbed | exec | no |
| `vault_fill` | Fill a local or Bitwarden password in OpenCode Browse MCP without submitting | exec | no |
| `vault_add` | create or update a local entry with an optional login password | write | no |
| `vault_import` | copy Bitwarden items of every type into the local store, field for field (asks first) | write | no |
| `vault_export` | copy local entries into Bitwarden, a batch behind one window; updates the originals, creates and links the rest | write | no |
| `bw_save` | copy one local entry into Bitwarden; updates the original when it has a Bitwarden source id (asks first) | write | no |
| `bw_list` | live Bitwarden metadata | read | no |
| `bw_create` | create a Bitwarden item with an optional login password | write | no |
| `bw_edit` | change one Bitwarden item in place; by default a window lists the changes first | write | no |
| `bw_delete` | delete one Bitwarden item: to its trash by default (restorable for 30 days), for good with `permanent: true`; asks every time | write | no |
| `bw_run` | run one command with `$VAULT_SECRET` in its env; output scrubbed | exec | no |
| `bw_inject` | inject into the bash env (**pi only**) | exec | no |
| `bw_clipboard` | copy to the clipboard, cleared after a delay | write | no |
| `bw_reveal` | plain text (off by default, confirmed per call) | exec | yes, user-approved on the spot |
| `ente_list` | Ente Auth entry metadata (name/issuer/account/type) | read | no |
| `ente_code` | one current TOTP/Steam code, confirmed per call | write | yes, unless `ente.confirm` is off |

Ente's login is managed by `ente` itself (once); `ente.unlock` only decides
whether ai-vault keeps `ENTE_CLI_VAULT_KEY` sealed for it.

Field selector: `password` (default) · `totp` (seed) · `code` (rotating code) ·
`notes` · `field:<custom field name>`.

### Item types

ai-vault stores the same item types Bitwarden does, with the same field names,
so an import is a copy and a manual entry is the same shape:

| Type | `--type` | Its own fields (`data`) | Secret field |
|---|---|---|---|
| Login | `login` (default) | `username`, `password`, `totp` + `uris` | `password` |
| Secure note | `note` | none — the content is `notes` | — |
| Card | `card` | `cardholderName`, `brand`, `number`, `expMonth`, `expYear`, `code` | `number`, `code` |
| Identity | `identity` | `title`, `firstName`, `middleName`, `lastName`, `address1–3`, `city`, `state`, `postalCode`, `country`, `company`, `email`, `phone`, `ssn`, `username`, `passportNumber`, `licenseNumber` | `ssn`, document numbers |
| SSH key | `sshkey` | `privateKey`, `publicKey`, `keyFingerprint` | `privateKey` |
| Bank account | `bankaccount` | `bankName`, `nameOnAccount`, `accountType`, `accountNumber`, `routingNumber`, `branchNumber`, `pin`, `swiftCode`, `iban`, `bankContactPhone` | `accountNumber`, `routingNumber`, `pin` |
| Driver's licence | `driverslicense` | `firstName`, `middleName`, `lastName`, `dateOfBirth`, `licenseNumber`, `issuingCountry`, `issuingState`, `issueDate`, `expirationDate`, `issuingAuthority`, `licenseClass` | `licenseNumber` |
| Passport | `passport` | `surname`, `givenName`, `dateOfBirth`, `sex`, `birthPlace`, `nationality`, `issuingCountry`, `passportNumber`, `passportType`, `nationalIdentificationNumber`, `issuingAuthority`, `issueDate`, `expirationDate` | `passportNumber`, `nationalIdentificationNumber` |

The last three are behind Bitwarden's "new item types" flag; the CLI stores
them the same way. Every type also carries `notes` and custom `fields[]`
(`type`: 0 text · 1 hidden · 2 boolean · 3 linked, as in Bitwarden). A hidden
custom field is treated as a secret everywhere.

```bash
# by hand: non-secret fields on the line, the secret typed in a window
ai-vault add --name Visa --type card --field cardholderName="Li Jun" --field brand=Visa --field expYear=2029
ai-vault add --name "Wifi" --type note --notes "guest network: …"
ai-vault add --name server --type sshkey --field publicKey="ssh-ed25519 AAAA"   # private key typed
```

`list` shows the type and the non-secret fields (cardholder, brand, expiry,
a person's name, the key's fingerprint…); it never shows a password, card
number or code, private key, PIN, account or document number, a hidden custom
field, a TOTP seed, or a secure note's body. `get` returns the whole entry.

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

For CLI callers, `ai-vault add --name Example --password-stdin` reads one
line for the primary secret on both create and update. Use `--secrets-stdin`
with a JSON object for multiline values or multiple hidden fields. Avoid
passing secrets in command-line arguments.

`bw_create` accepts plain custom fields in `customFields`. List hidden custom
field names in `customSecrets` to collect their values privately. List other
hidden fields such as a TOTP seed in `secrets`.

`bw_edit` changes one Bitwarden item in place, with nothing in the local store. You name what
changes — fields, the name, notes, URIs, custom fields — and everything you leave out stays as
it is, including what only Bitwarden keeps: collections, favourites, attachments, password
history, and a URI's match rule. A field named with `""` is cleared. For manual entry, name the secret in `secrets` and enter it privately. The confirmation lists each change
as `field: before → after`, each secret as dots on both sides. A custom field the item lacks is
added; `removeCustomFields` takes one away; `folder` moves the item to a folder that exists.
A request that changes nothing is refused without a window, and so is one that names a secret
the item's type does not have. The item's type cannot change: that is a different item.

`bw_delete` removes one Bitwarden item (`bw delete item`). Its window names
the item that was really matched, by name and username, and it opens on every
call whatever `bitwarden.confirm` says: a deletion is never waved through.
Without `permanent: true` the item goes to Bitwarden's trash, where it can be
restored for 30 days; with it the window says so and the item is gone for good.
A reference that matches nothing, or more than one item, deletes nothing. An
entry in the local store that was imported from the item is a separate copy
and is left alone.

`bw_save` copies one local entry into Bitwarden; `vault_export` (or
`/vault export [search]`) copies a batch, behind one window for the whole
batch. Each entry goes to `bw create item` or `bw edit item` as JSON on stdin
— never in argv or the conversation — and only the Bitwarden id comes back.
An entry that records where it was imported from updates that item, and is
skipped when nothing differs. Every other entry is created and then linked to
the new item, so the next copy updates it instead of adding a duplicate; if
the linked item was deleted in Bitwarden, a new one is made and the link
moved. An updated item keeps what only Bitwarden holds (folder, collections,
favourite, password history, attachments, URI match rules); the local copy
overwrites its name, typed fields, URIs, notes and custom fields. The
optional `folder` is the exact name of an existing Bitwarden folder for the
items; folders are not created. Organisations, attachments and password
history are not stored locally, so a brand-new item carries none of them.

### Lookup order: local first, Bitwarden as fallback

`vault_get` asks `ai-vault` (the store this machine shares) first and only
searches Bitwarden on a miss. It returns metadata only — never the secret:

```
vault_get "github"
  ├─ in ai-vault     → metadata (name, type, username, URIs, non-secret fields)
  └─ not in ai-vault → search Bitwarden
       ├─ no hit  → "not local, not in Bitwarden"
       └─ hit      → metadata only by default; only bitwarden.import=ask offers an import
```

To use a secret, call `vault_run` (local entries) or `bw_run` / `bw_inject` /
`bw_clipboard` (Bitwarden): the value goes into the command's environment or
the clipboard. Output scrubbing does not restrict what the command itself can do.
Only exempt items needed by trusted commands from confirmation.

### Unlock policies

When `ai-vault` asks for its master password is a per-machine setting
(`ai-vault settings vault.unlock …`, `/vault mode …`). Three honest modes —
the old `session` ("once per process") was never what anyone wanted in a
multi-tab host: every tab, every subagent and every `/new` was a new process,
so it asked each time. It is read as `time` where an old setting names it.

| Mode | Behaviour | For |
|---|---|---|
| `time` (**default**, 4 h) | asks once, then any pi/omp process on the machine — another herdr tab, a subagent, a `/fork`, a `--restore` — uses that unlock until N hours have passed (`--hours`, 1–2160) | everyday: a work sitting without asking again |
| `every` | requires the master password on **every call** and writes no session token. Supply the password via a prompt, stdin, or `AI_VAULT_PASSWORD`, not a command-line argument | the strict end: a shared machine, or a secret you want to be asked about each time |
| `never` | never asks. The key lives in `~/.ai-vault/agent.session.json` (0600) and **reads open no window either** | handing the agent a set of "use freely" passwords |

```bash
ai-vault mode                      # show
ai-vault mode set every            # stricter: no password needed to switch
ai-vault mode set time --hours 8
ai-vault mode set never            # lowering: asks the master password
```
In the extension: `/vault mode`, `/vault mode time 8`. Moving **away** from `every`
or `time` towards `never` costs the master password; moving towards `every`
is free. Switching to `every` invalidates existing tokens and deletes the
session files it can reach. Tokens from before the switch stay invalid even
after leaving `every`.

**One store opens one password window at a time.** A window may stay up for ten
minutes while a human types, so a second agent asking in the same minute is told
that a window is already open rather than opening a second one (`prompt.lock`
beside the store; a filesystem without advisory locks just allows the second
window, as before).

**Why one unlock serves every tab.** Every pi/omp process on the machine
shares one store-wide host secret (`~/.ai-vault/.host`, 0600). A call that
comes without a token looks for a live session of this store that it can
verify under that secret, and — in `time` mode — **adopts the unlock**: it
gets a session of its own under the same key (its own token, no grants), so
the password is not asked again while any tab still holds an unlock, yet a
subagent still approves its own reads and `/vault lock` still locks only the
tab that ran it. A process without the secret — a stolen token, another
user — is refused; a human at a terminal (the wrap key) cannot adopt a
host's session either. The secret is protected by exactly what protects the
store and its wrap key, the user's home directory.

In `every` mode there is nothing to adopt: every call brings its password.

**`every` and the plaintext hint.** The settings live inside the ciphertext,
but the CLI must know to *ask* before it can read them. So the file header
carries one plaintext bit, `askEvery`. It only says "ask": whether a call is
allowed is still decided by the settings under the key. Cleared, the CLI finds
no token and refuses; set on a store whose real policy is not `every`, the CLI
asks for a password it would not otherwise have asked for and then refuses
anyway. Either edit lowers nothing.

### The per-read window

| Setting | Meaning |
|---|---|
| `vault.confirm` | whether each read opens a confirm window **while the session is unlocked** (default **off**). The master password that opened the session is the approval — a window the model cannot answer for you — and every read is still audited entry by entry. `on` puts a second window on every read; turning it off costs the master password, turning it back on is free |

In `every` mode there is no second window: the password just typed for the
call is the approval.

### Bitwarden and Ente keys have their own switch

| Setting | Value | Behaviour |
|---|---|---|
| `bitwarden.unlock` / `ente.unlock` | `time` (default) | kept on disk, sealed under the store's wrap key, and expired after `bitwarden.hours` / `ente.hours` |
| | `never` | kept on disk, sealed under the store's wrap key (`~/.ai-vault/bitwarden.session.json` / `ente.session.json`, 0600), with no expiry |
| `bitwarden.import` | `never` (default) / `ask` / `always` | a Bitwarden hit on a local miss: metadata only, ask to import, or import silently |
| `bitwarden.allowIds` | comma-separated item UUIDs, `none` to clear | exempt resolved IDs from direct-use confirmation when `bitwarden.confirm=true` |
| `vault.confirmCreate` / `vault.confirmEdit` | both `true` by default | separate local create/update approvals; type replacement still asks |
| `bitwarden.confirmCreate` / `bitwarden.confirmEdit` | both `true` by default | separate `bw_create` / `bw_edit` approvals, not secret input windows |
| `bitwarden.confirm` | `true` (default) / `false` | the `Allow` window before each direct `bw_run`, `bw_inject`, or `bw_clipboard` use. Turning it off costs the master password; `bw_reveal` always asks because it puts the plaintext in the model context |
| `ente.confirm` | `true` (default) / `false` | the `Allow` window before each `ente_code`. Turning it off costs the master password |

`bitwarden.import = always` only controls the local-miss import offer; it
does **not** disable the direct Bitwarden tools' per-use `Allow` window. Use
`bitwarden.confirm = false` for that. If the local vault is locked and its
policy cannot be read, Bitwarden fails closed and still asks.

### Operation approvals

Existing stores keep their saved import choice. Set `ai-vault settings bitwarden.import never`
to stop import offers without copying secrets. This does not skip Bitwarden lookup or unlock.

With `bitwarden.confirm=true`, `ai-vault settings bitwarden.allowIds 'UUID1,UUID2'`
replaces the entire exemption list. Only resolved full item IDs match, not names.
Use `none` to clear it. With `bitwarden.confirm=false` **all** direct uses are exempt.
Adding exemptions, disabling write confirmations or extending an unlock duration
requires the master password. Plugin deletion, explicit imports/exports and enabled
plaintext reveal still ask. Ente codes follow `ente.confirm` independently.

Update both the CLI and plugin. Check `ai-vault audit` for local decisions and
`approval` lines in `~/.bw/pi-extension/audit.log` for plugin decisions. `decision=ask`
means a prompt was requested, not granted. `rule=settings-unavailable` means
metadata only for fallback lookup and confirmation for direct use or writes.

### The extension's own knobs

| Setting | Meaning |
|---|---|
| `extension.autoLockMinutes` | idle minutes before the Bitwarden session and the injected variables drop (default **0**: the unlock lasts for the session). A longer window, or 0, costs the master password |
| `extension.keepOnResume` | keep the unlock across `/resume` (default **on**); `/new` and `/fork` always lock. Turning it on costs the master password |
| `extension.clipboardClearSeconds` | seconds before `bw_clipboard`'s copy is cleared (default **30**, `0` = never). A longer window, or 0, costs the master password |
| `extension.allowReveal` | allow `bw_reveal` (plain text to the model, approved per call; default **off**). Turning it on costs the master password |
| `extension.maxInjectedEnv` | most variables `bw_inject` may keep at once (default **12**); raising it costs the master password |

These used to be the extension's own `~/.bw/pi-extension/config.json`. They
live in the store now, so pi and omp agree and there is no plaintext file to
edit. A file left by an older version is brought in at the next unlock — with
`allowReveal` kept off and the clipboard kept at its default, because an agent
could have edited it.

Provider credentials are machine-wide, so these keys have only `time` and
`never`: there is no per-process `session` mode and no password-on-every-call
`every` mode. Lowering them to `never` costs the master password.

### Where the settings live

Not in a file. They are inside `store.json`, sealed under the same key as the
passwords, so reading or changing them needs the store's key — a password, or
a session opened with one. There is nothing to edit on disk: flipping a byte
of the store is a tamper and the whole store is refused. A plaintext
`config.json` from an older version is brought inside at the next unlock, but
only its harmless keys travel; `confirm = false` and `unlock = never` are not
taken from a file, so an edit made while the file was still plain text grants
nothing.

## Extension commands

```
/vault init                        create the local store (dialog sets the master password)
/vault add card:Visa brand=Visa code   type:name, fields on the line, a bare field typed in a dialog
/vault unlock | lock               unlock / lock this session
/vault mode [every|time|never]   show / switch the unlock policy (switching needs the password)
/vault settings [key value]        show / change settings (bitwarden.*, ente.*)
/vault ente-key                    save Ente's ENTE_CLI_VAULT_KEY (no keychain, no login)
/vault status                      state, expiry, grants left
/vault list                        entry metadata
/vault add [type:]name [field=value|field]…   add any type; a bare field is typed in a dialog
/vault remove <name>               delete (quote names like "GitHub (2)")
/vault grant <name> [minutes]      a standing read grant (needs the master password)
/vault revoke <name|all>           revoke grants
/vault audit [n]                   the last n audit lines
/vault import <bitwarden.json>     import an unencrypted export
/vault import-bw [search]          import logins straight from bw
/vault export [--folder f] [search] copy local entries into Bitwarden (asks first)
/bw status|unlock|lock|clear       the live Bitwarden session
```

## Sessions and isolation

- Every binding (a session, or a subagent) runs its own `ai-vault unlock` on
  first use and gets **its own token**. A subagent cannot inherit the parent's
  unlock or grants; the confirm window says "requester: subagent 0-Explore".
- Token lifetime follows the unlock policy (above): `time` until N hours,
  `never` never; `every` has no tokens at all. `/new`, `/fork` and quitting make the
  extension drop its own token; `/resume` keeps it. Expired, tampered or
  old-store token files are swept on **every** CLI call.
- Read grants live in the token, so they are isolated per requester by
  construction; `/vault grant` and `/vault revoke` change exactly that.
- The store file itself is shared: read-modify-write holds a file lock, so two
  agents writing at once do not lose updates.

## Bitwarden

Run `bw login` first. To unlock Bitwarden explicitly, use `/bw unlock` in Pi,
omp or OpenCode, or `ai-vault bw-unlock` in a terminal with `bw` on PATH.
The terminal command requires an unlocked local vault to seal a new session.
It prints status only, not a key, and does not set `BW_SESSION` in your shell.

An explicit unlock first reuses a verified session. Otherwise it looks for the
exact local login `bw-cli` (override with `AI_VAULT_BW_ENTRY`, or `--entry NAME`
on the CLI). The login follows normal vault read approvals. If absent, enter
the Bitwarden master password in the window. The plugins also offer manual
entry if no local session is available. Cancel to stop, without a retry.
For one-time terminal input from a trusted pipe, `--bw-password-stdin` reads
one line instead of using the login. Manual input is never saved as a login.
Only the session is sealed under `bitwarden.unlock` and `bitwarden.hours`.

A saved master password is an ordinary local login with the same access
rules as other logins. Prefer manual entry if you don't want to store it.
After `/bw lock`, background tools still ask for a password rather than
automatically reading that login.

- To run a command without the secret entering the conversation: `bw_run`. The
  value is in the child's environment and gone when the command ends; the raw
  value and its base64/base64url/URL/hex forms (including `base64`'s 76-column
  wrapping and `xxd`'s spaced hex) are replaced in stdout/stderr with
  `[BW_SCRUBBED:VAR]`. Output is capped at 8 MiB; the excess is dropped and marked.
- On pi, `bw_inject` puts it in the bash environment for several commands.
- Values copied by `bw_clipboard` join the scrub list too: reading the
  clipboard back with `pbpaste` / `xclip -o` / `wl-paste` is scrubbed as well.
- The confirm window shows the **entry actually matched** (name + username), not
  the reference the model gave.
- `/bw lock` drops the current binding's session key and the sealed copy, so
  the next ordinary tool call asks for the master password again; a global `bw lock` runs
  only if this command releases the last key in this process. That global
  lock can invalidate keys in other processes using the same CLI profile.
- Hosts sharing a store serialize Bitwarden unlocks. Each waiter checks the
  saved key before prompting. An explicit lock waits for outstanding saves
  before clearing the key. A failed save leaves the current session usable
  and shows a warning. Retry an incomplete lock with `/bw lock`. The audit
  records `save-failed`, `clear-failed` or `bw-lock-failed`.
- A session that ends (`/new`, `/fork`, a subagent finishing, quitting) or sits
  idle past `extension.autoLockMinutes` locks its own binding only. The sealed
  key belongs to the machine, so it stays for the next session: `time` expires
  it on its own, and only `/bw lock` takes it early.
- The Bitwarden session key lives in the agent process's memory only, unless
  `bitwarden.unlock` is `never`/`time`, in which case it is sealed at rest
  (see *Security*).
- Before a master-password window opens, the audit (`~/.bw/pi-extension/audit.log`)
  says why the sealed key was not reused: `unlock … sealed-key-miss` followed by
  `get-failed exit=5` (none is saved: after `/bw lock`, or a `time` expiry),
  `get-failed exit=1` (saved, but it does not open), `saved-key-locked`
  (Bitwarden rejected it) or `verify-failed` (`bw status` itself failed).

## Ente (Auth codes)

`ente` is Ente's official terminal client (0.4+). It **logs in once**:

```bash
ente account login --app auth        # email + password (+ a 2FA code)
ente auth code list                  # never asks for the password again
```

The session lives in `$XDG_DATA_HOME/ente-cli` (`~/.local/share/ente-cli` on
Linux) and the database key in the OS keychain by default. For a machine
without a desktop or keychain:

```bash
ente vault key generate              # prints a key; generate it once
/vault settings ente.unlock never    # allow the key to be stored
/vault ente-key                      # paste it into the dialog; ai-vault seals it
```

So in the everyday `time` form, **looking up a code never asks for your
password** — the sealed key is reused until its deadline.

`ente.unlock` has the same two machine-wide modes as `bitwarden.unlock`
(`never`/`time`); `ente-session get|put|clear` is its CLI handle. The
key is sealed under the store directory's wrap key (0600); copying
`ente.session.json` away yields nothing. The extension never passes an
`ENTE_CLI_VAULT_KEY` exported in your shell to a child — only its own sealed copy.

After an upgrade, run `ai-vault unlock` once to check older saved Ente and
Bitwarden keys against their configured policies. Migration or a stricter
policy can shorten an existing key's expiry, but never extend it.

Binaries older than v0.16 cannot read the migrated provider files (v0.16.0
can). If you roll back past v0.16, unlock Bitwarden or generate and save an
Ente key again with that version. An encrypted vault with a session revocation
epoch also upgrades to store format 2 on the first password unlock or write,
and no v0.16 binary opens format 2. A provider policy change interrupted by a
crash is finished or rolled back from its journal the next time the store is
opened — only this version recovers the journal, so let it run once before
rolling back. Back up the encrypted store before upgrading if you need a
rollback; restoring a backup also restores that snapshot's settings and
entries.

pi-ai-vault is only a client of that CLI and keeps no Ente key of its own:

| Tool | What it does |
|---|---|
| `ente_list` | list entries (name / issuer / accountName / type); **no codes** |
| `ente_code <name>` | show the entry actually matched in a window; on allow, return the current code and its expiry |

`ente.confirm = false` removes the per-code window. If the local vault is
locked and the policy cannot be read, Ente fails closed and still asks.

Same rules as `bw_*`: listing is metadata only; reading a code follows
`ente.confirm` (default on); a deny is final; both outcomes are audited (`~/.bw/pi-extension/audit.log`,
`ente.code` events, never the code itself); names and issuers are flattened to one
line before they reach a window.

The bash the extension starts strips `ENTE_CLI_VAULT_KEY` / `ENTE_CLI_PASSWORD`,
so an unattended key you exported does not leak into the model's own commands.
**Note**: the `ente` binary is on PATH, so the model running `ente auth code view`
directly still bypasses this extension's confirm window. Tightening that means
`ENTE_CLI_VAULT_KEY` plus pointing the model's `ENTE_CLI_HOME` elsewhere — or not
giving the agent a shell.

## Security

### Threat model: who can do what

Everything runs as **your user**, so the boundary is not "you vs other users" but
**you (the human) vs the agents running under your account**. The goal: the agent
may *use* passwords but cannot *get around you* to take them.

| Role | Can | Cannot |
|---|---|---|
| **You** (typing `ai-vault` in a terminal) | everything | — |
| **The host** (the pi/omp extension process; `AI_VAULT_HOST=1` + a secret in memory) | relay your confirmations (signed), change settings | learn the master password unless you type it |
| **The agent** (the model's `bash`, same user, can read `~/.ai-vault`) | read a token file (but a session the extension opened is useless without the secret — first use is refused) | **forge a read confirmation, mint a grant on a token, change the requester shown in a window, `list` an extension session, get the Bitwarden master password, change any setting by editing a file** |
| **Another user / someone with the files offline** | read ciphertext | decrypt (scrypt + ChaCha20-Poly1305) |

### How

- **The confirm window cannot be bypassed.** A secret read (`vault_run`,
  `vault_export`, ...) is confirmed either in the CLI's own window or by an
  answer relayed by the host. A relayed
  answer must carry `--approval`: an HMAC under the **host process's in-memory
  secret** over `allow:<token>:<entry>:<y|n>`. The model's bash can find the
  token file but not the secret, so it cannot sign; a signature for another
  entry, or with `n` flipped to `y`, does not match.
- **Token files cannot be edited.** Every session file carries an HMAC (host
  sessions under the host secret, hand-typed CLI sessions under the store's wrap
  key). Change `grants`, change `requester`, change one byte: the CLI reports
  `session file was modified outside ai-vault` and deletes the file.
- **`grant` is no longer free.** "No window for N minutes" on an entry is a
  standing approval and now costs the master password, like a policy change.
- **`never` mode is giving up the above on purpose.** The key is written to
  `~/.ai-vault/agent.session.json` and reads open no window. Its point is to
  separate "the AI may use these" from "ask me every time". Turning it on means
  trusting the agent's output channel, not just the agent.
- **Sealed Bitwarden session.** With `bitwarden.unlock = never|time` the `bw`
  session key is sealed with ChaCha20-Poly1305 under `~/.ai-vault/.wrap` (0600)
  into `~/.ai-vault/bitwarden.session.json`. Copying that file alone opens
  nothing. A `bw unlock --raw` session key is read access to your **entire**
  Bitwarden vault, so that file is at least as sensitive as the store itself.
  Ente's vault key gets the same treatment.
- **The text in a confirm window is not written by the model.** Entry names,
  reasons, usernames and URIs are flattened to one line, control characters
  removed, truncated to 80–120 characters before they reach a window, so a
  newline in a name cannot forge a second "approved" block.
- **KDF.** New stores use scrypt `N=2^17` (128 MiB); the parameters travel in the
  file header, so an old store (`N=2^15`) opens unchanged and `ai-vault rekey`
  upgrades it. Anything below `2^15` is refused as a downgrade.
- **While a session is unlocked, its key is in the session file** under
  `$XDG_RUNTIME_DIR` (Linux), `$TMPDIR` (macOS) or `%TEMP%` (Windows). On Linux
  that is a tmpfs, which is gone at logout; on Windows it is an ordinary folder,
  so an unexpired key can outlive a reboot. Expired tokens are swept on every
  call — whatever store they name — and every token goes when its store is gone.
- **The master password** only passes through a dialog or the host prompt; the
  key `unlock` derives only goes into the token file (0600, tmpfs when there is
  one; on Windows a regular file under `%TEMP%`, protected by the profile's ACL,
  which a reboot leaves in place until the next `ai-vault` run removes it once
  expired). `BW_*` is stripped from every child environment.
- **Audit**: `~/.ai-vault/audit.log` records sessions, entries, allow/deny with
  the reason, and attempts such as `unsigned-relay`, `bad-approval`,
  `modified-outside`; never a value. Rotated at 1 MiB.
- **Atomic writes + file lock**: temp file (0600) → fsync → rename → directory
  fsync; a file lock around read-modify-write. Expired, tampered and old-store
  token files are swept on every call.
- `bw_reveal` is off by default; the scrubber only engages for values ≥ 6
  characters and cannot stop exfiltration over the network or one-way hashes —
  `bw_run` / `bw_inject` are about keeping values out of the conversation, not
  about stopping an agent that has been injected.
- `notes` appear only in `get` (after approval); `list` never prints them.

- **A token is bound to who signed it, and re-signed by its own signer.** A
  session file records whether the host's secret or the store key signed it
  and is checked with that key only, so a token created one way is refused —
  not deleted — when presented the other way. And a later call never re-signs
  it under the caller's key: a human's terminal session that the pi process
  used once stays the human's.

### Known limits

- In `session` mode the model's bash **can** read a token file, but it does it
  no good: a session the extension opened is signed under the host's in-memory
  secret, and without that secret the first use is judged "modified" and voided
  (no `list` either; the file is deleted). Only a session **you** opened by
  typing `ai-vault unlock` in a terminal (signed under the wrap key) can be
  `list`ed by a same-user process — that session had no window to bypass in
  the first place. This is the inherent exposure of "same user"; really
  tightening it needs a different user or a container.
- A caller with `AI_VAULT_HOST=1` but no secret is treated as a human: it gets
  no secret and cannot relay.
- `bitwarden.import = always` + `bitwarden.unlock = never` means "anything in
  Bitwarden that gets asked for is imported automatically". Not recommended; it
  can be turned on.
- The title bar of a zenity window belongs to the window manager; a full-screen
  fake window is out of scope.

## Developing

Run `npm install` in the repository root to link and build the SDK workspace.
After changing `packages/sdk/src`, run `npm run build:sdk`. Both adapters
consume the compiled `@xiaolikt/ai-vault-sdk` package. Release the SDK first,
then update the dependencies and versions of both adapters. The CLI and
platform packages have their own release cycle.

With Bun installed and a sibling `opencode-ai-vault` checkout with dependencies
installed, run `npm run test:hosts`. It installs the three packed npm packages in
a temporary directory and checks that switching between OpenCode and pi
requires only one mock Bitwarden prompt.

```bash
cargo test                  # Rust unit tests (store, crypto format, import mapping)
npm test                    # builds the CLI, then runs the extension tests (real CLI + mock zenity/ente)
npm run test:json           # the --json contract: every subcommand answers one JSON object
npm run test:npm            # pack tarballs, install into a throwaway prefix, run the shim and exit codes
npm run test:cli            # the binary alone: headless exit-code contract, encryption at rest, audit
npm run typecheck
bash test/smoke.sh pi       # smoke on a real host (needs model credentials)
```

On an interactive macOS or Windows desktop, run `cargo build --release --locked`
and `node --test tests/native-password.test.mjs` to check native password
cancellation. The test opens real dialogs briefly, closes their host pipe,
and verifies the window process exits and the lock can be used again. It
does not need model credentials. The same check runs in CI on both platforms.

Layout:

```
crates/ai-vault/src/   main.rs cli.rs crypto.rs store.rs session.rs sealed.rs dialog.rs import.rs audit.rs paths.rs perms.rs config.rs
bin/ai-vault.cjs       npm entry: find the platform package, forward argv/stdio/exit code
scripts/stage-npm.sh   turn a release binary into an npm platform package
packages/sdk/          shared sessions, approvals, Bitwarden, Ente, clipboard, Browse and output scrubbing
packages/pi-ai-vault/  pi and omp tools, commands, UI and lifecycle hooks
test/cli.sh            binary-level integration tests
test/npm.sh            npm pack/install/forwarding tests
test/json-contract.sh 每型
```

## License

MIT

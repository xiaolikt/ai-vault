#!/usr/bin/env bash
# Verify the npm packaging the way a user would consume it: pack both
# tarballs, install them into a throwaway prefix (no registry access), then
# run the installed `ai-vault` shim.
#
#   bash test/npm.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "/tmp/ai-vault-npm.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
# AI_VAULT_DIR below keeps the real ~/.ai-vault (and its migration) out of reach.

PASS=0
FAIL=0
ok() { printf '  PASS %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf '  FAIL %s\n' "$*"; FAIL=$((FAIL + 1)); }

echo "== stage the platform package =="
bash "$ROOT/scripts/stage-npm.sh" >"$TMP/stage" 2>&1 || { cat "$TMP/stage"; exit 1; }
# The one that matches this machine: the others are for other OSes and npm
# refuses to install a tarball whose os/cpu does not match.
case "$(uname -s)" in
	Linux) OS=linux ;;
	Darwin) OS=darwin ;;
	*) OS=win32 ;;
esac
case "$(uname -m)" in
	x86_64|amd64) ARCH=x64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) ARCH="$(uname -m)" ;;
esac
PLATFORM="$OS-$ARCH"
[[ -d "$ROOT/npm/$PLATFORM" ]] || PLATFORM="$(cd "$ROOT/npm" && ls -d */ | head -1 | tr -d /)"
# Windows ships ai-vault.exe (with dialog.exe beside it); the others, ai-vault.
BINARY=ai-vault
[[ "${PLATFORM#win32-}" != "$PLATFORM" ]] && BINARY=ai-vault.exe
[[ -f "$ROOT/npm/$PLATFORM/bin/$BINARY" ]] && ok "staged $PLATFORM" || bad "nothing staged"

echo "== version pins =="
# The extension and the dispatcher ask for a platform package by exact version:
# a release that bumps the version but not these pins installs the old binary.
VERSION="$(cd "$ROOT" && node -p "require('./package.json').version")"
PINS="$(cd "$ROOT" && node -e '
const root = require("./package.json");
const ext = require("./packages/pi-ai-vault/package.json");
const wrong = [];
const sdk = require("./packages/sdk/package.json");
if (ext.dependencies?.[sdk.name] !== "^" + sdk.version) wrong.push("SDK dependency");
for (const [name, version] of Object.entries(root.optionalDependencies ?? {})) if (version !== root.version) wrong.push(name + " " + version);
if (ext.dependencies?.[root.name] !== root.version) wrong.push("plugin CLI dependency");
if (wrong.length) { console.log(wrong.join(", ")); process.exit(1); }
' 2>&1)"
[[ -z "$PINS" ]] && ok "the version and its pins agree ($VERSION)" || bad "pins disagree with $VERSION: $PINS"

# "npm i -g @xiaolikt/ai-vault      # just the CLI". The dispatcher is a shim and
# the binary and needs nothing else: npm installs a host's missing peers, so a
# peer here lands beside every hostless install (the CLI alone, OpenCode's plugin
# cache). The ones it carried were the extension's, left behind when pi-ai-vault
# became its own package: the whole of pi, 42 MB, that the shim never loads.
PEERS="$(cd "$ROOT" && node -e 'const p = Object.keys(require("./package.json").peerDependencies ?? {}); if (p.length) console.log(p.join(", "));')"
[[ -z "$PEERS" ]] && ok "the dispatcher declares no peers (it is just the CLI)" || bad "the dispatcher declares peers: $PEERS"

echo "== pack =="
# npm normalizes a leading ./ at publish time and warns that the bin was removed.
(cd "$ROOT" && node -e 'process.exit(require("./package.json").bin?.["ai-vault"] === "bin/ai-vault.cjs" ? 0 : 1)') \
	&& ok "canonical ai-vault bin path" || bad "expected bin/ai-vault.cjs in package.json"
mkdir -p "$TMP/tarballs"
(cd "$ROOT/npm/$PLATFORM" && npm pack --pack-destination "$TMP/tarballs" --silent >/dev/null) || bad "packing the platform package failed"
(cd "$ROOT" && npm pack --pack-destination "$TMP/tarballs" --silent >/dev/null) || bad "packing the root package failed"
ls "$TMP"/tarballs/*.tgz >/dev/null 2>&1 || { echo "no tarballs"; exit 1; }
PLATFORM_TGZ="$(ls "$TMP"/tarballs/*ai-vault-"$PLATFORM"*.tgz)"
ROOT_TGZ="$(ls "$TMP"/tarballs/*ai-vault-0*.tgz | grep -v -- "-$PLATFORM-" | head -1)"
[[ -n "$PLATFORM_TGZ" && -n "$ROOT_TGZ" ]] && ok "both tarballs exist" || bad "tarball names are wrong: $(ls "$TMP"/tarballs)"

# The platform package must not drag the JS extension along, and the root
# package must not drag a binary for every platform.
tar -tzf "$PLATFORM_TGZ" >"$TMP/platform.list"
tar -tzf "$ROOT_TGZ" >"$TMP/root.list"
grep -qx "package/bin/$BINARY" "$TMP/platform.list" && ok "the platform tarball carries the binary" || bad "no $BINARY in the platform tarball"
[[ "$BINARY" == ai-vault.exe ]] && { grep -qx 'package/bin/dialog.exe' "$TMP/platform.list" && ok "the platform tarball carries dialog.exe" || bad "no dialog.exe in the platform tarball"; }
grep -q '^package/src/' "$TMP/platform.list" && bad "the platform tarball carries the extension" || ok "the platform tarball is binary-only"
grep -qx 'package/bin/ai-vault.cjs' "$TMP/root.list" && ok "the root tarball carries the shim" || bad "no shim in the root tarball"

echo "== install into a throwaway prefix =="
PREFIX="$TMP/prefix"
mkdir -p "$PREFIX"
if npm install -g --prefix "$PREFIX" --legacy-peer-deps --no-audit --no-fund "$ROOT_TGZ" "$PLATFORM_TGZ" >"$TMP/install" 2>&1; then
	ok "npm install -g succeeded with both tarballs"
else
	bad "npm install -g failed"
	sed 's/^/       /' "$TMP/install" | tail -20
fi

BIN="$PREFIX/bin/ai-vault"
# npm links a global command into <prefix>/bin, except on Windows, where the
# shims sit in the prefix itself.
[[ "$BINARY" == ai-vault.exe ]] && BIN="$PREFIX/ai-vault"
[[ -x "$BIN" ]] && ok "the shim is linked as ai-vault" || bad "no $BIN"

echo "== run through the shim =="
[[ "$("$BIN" --version 2>/dev/null)" == ai-vault* ]] && ok "the shim runs the real binary (--version)" || bad "the shim did not run the binary"

export AI_VAULT_DIR="$TMP/store"
export XDG_RUNTIME_DIR="$TMP/runtime"
# Windows' paths.rs keeps the sessions under %TEMP%, not $XDG_RUNTIME_DIR.
export TEMP="$TMP/runtime" TMP="$TMP/runtime"
mkdir -p "$XDG_RUNTIME_DIR"
# No window on any platform: Linux without a display answers needs-ui, but a
# desktop session (Windows, macOS) would open one, and the shim has to pass
# that exit code through.
export AI_VAULT_NO_UI=1
unset DISPLAY WAYLAND_DISPLAY
"$BIN" init >"$TMP/out" 2>"$TMP/err"
[[ $? -eq 3 ]] && ok "exit code 3 (needs-ui) survives the shim" || bad "the shim rewrote the exit code"
grep -q 'needs-ui: password' "$TMP/err" && ok "stderr is passed through untouched" || bad "stderr was not passed through"
printf 'correct horse' | "$BIN" init --password-stdin --json >"$TMP/init" 2>&1
[[ $? -eq 0 ]] && ok "init works through the shim" || { bad "init failed through the shim"; cat "$TMP/init"; }
printf 'wrong password' | "$BIN" unlock --password-stdin >/dev/null 2>&1
[[ $? -eq 5 ]] && ok "exit code 5 (auth) survives the shim" || bad "auth exit code was lost"
[[ -f "$AI_VAULT_DIR/store.json" ]] && ok "the store landed in AI_VAULT_DIR" || bad "no store file"

printf '\nRESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]

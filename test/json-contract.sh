#!/usr/bin/env bash
# The --json contract, one command at a time.
#
# Every subcommand of ai-vault is called by something that parses its output:
# the pi/omp extension, a script, the tests. Three bugs in a row came from that
# seam — a token left out, `--json` left out (so the answer was human text),
# and a command answering in two shapes. Each was found by a person in a real
# session, not by the tests.
#
# So: for every subcommand, with --json, stdout must be exactly one JSON
# object and nothing else. Not two objects (a command printing twice), not
# human text, not empty. Failures may write to stderr; stdout stays clean.
#
#   bash test/json-contract.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${AI_VAULT_BIN:-$ROOT/target/release/ai-vault}"
[[ -x "$BIN" ]] || { echo "no binary at $BIN — run: cargo build --release" >&2; exit 2; }
# A stale binary answers for code that is not in it — this suite once reported
# 47 failures that were one unbuilt `ai-vault`. Rust changes must be built first.
stale=""
for src in "$ROOT"/crates/ai-vault/src/*.rs "$ROOT"/crates/ai-vault/build.rs; do
	[[ -f "$src" && "$src" -nt "$BIN" ]] && stale="$src"
done
if [[ -n "$stale" ]]; then
	echo "the binary is older than $stale — run: cargo build --release" >&2
	exit 2
fi


TMP="$(mktemp -d "/tmp/ai-vault-json.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
export AI_VAULT_DIR="$TMP/store"
export XDG_RUNTIME_DIR="$TMP/runtime"
mkdir -p "$XDG_RUNTIME_DIR"
unset DISPLAY WAYLAND_DISPLAY AI_VAULT_HOST AI_VAULT_HOST_SECRET AI_VAULT_PASSWORD AI_VAULT_TOKEN
PW='correct horse'
TOKEN=""

# The validator: exactly one JSON object, nothing after it.
cat >"$TMP/validate.py" <<'PY'
import json, sys
text = open(sys.argv[1], "rb").read().decode("utf-8")
obj, end = json.JSONDecoder().raw_decode(text)
assert isinstance(obj, dict), f"not an object: {type(obj).__name__}"
rest = text[end:].strip()
assert rest == "", f"a second value after the object: {rest[:60]!r}"
PY

PASS=0
FAIL=0
ok() { printf '  PASS %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf '  FAIL %s\n' "$*"; FAIL=$((FAIL + 1)); }

# The whole point: one object, nothing after it.
check_json() {
	local what="$1" want="$2"
	shift 2
	"$@" >"$TMP/out" 2>"$TMP/err"
	local code=$?
	if [[ $code -ne $want ]]; then
		bad "$what: exit $code, expected $want: $(head -c 160 "$TMP/err")"
		return
	fi
	if [[ $code -ne 0 ]]; then
		if [[ -s "$TMP/out" ]]; then
			bad "$what: exited $code but wrote to stdout: $(head -c 120 "$TMP/out")"
			return
		fi
		ok "$what (exit $code, stdout clean)"
		return
	fi
	if python3 "$TMP/validate.py" "$TMP/out" 2>"$TMP/verr"; then
		ok "$what"
	else
		bad "$what: $(head -c 120 "$TMP/verr") — stdout: $(head -c 120 "$TMP/out")"
	fi
}

with_pw() { printf '%s\n' "$PW"; }

echo "== a fresh store =="
check_json "init --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' init --password-stdin --json"
TOKEN=$(with_pw | "$BIN" unlock --password-stdin --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
check_json "unlock --json" 0 bash -c "with_pw() { printf '%s\n' '$PW'; }; with_pw | '$BIN' unlock --password-stdin --json"
check_json "path --json" 0 "$BIN" path --json
check_json "doctor --json" 0 "$BIN" doctor --json
check_json "status --json" 0 "$BIN" status --token "$TOKEN" --json
check_json "list --json (empty)" 0 "$BIN" list --token "$TOKEN" --json

echo "== entries =="
# `get` needs no window with the per-read confirmation off (which costs a password).
check_json "settings vault.confirm false --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' settings vault.confirm false --password-stdin --token '$TOKEN' --json"
check_json "add --json" 0 bash -c "printf 'S3CRET\n' | '$BIN' add --name GitHub --username u --password-stdin --yes --token '$TOKEN' --json"
check_json "list --json" 0 "$BIN" list --token "$TOKEN" --json
check_json "get --json" 0 "$BIN" get GitHub --token "$TOKEN" --json
check_json "save --json" 0 bash -c "printf '[{\"name\":\"Saved\",\"password\":\"p\"}]' | '$BIN' save --yes --token '$TOKEN' --json"
check_json "grant --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' grant Saved --token '$TOKEN' --password-stdin --json"
check_json "revoke --json" 0 "$BIN" revoke Saved --token "$TOKEN" --json
check_json "remove --json" 0 "$BIN" remove Saved --yes --token "$TOKEN" --json
check_json "audit --json" 0 "$BIN" audit --json

echo "== settings and mode (the shapes that broke) =="
check_json "settings --json (all)" 0 "$BIN" settings --token "$TOKEN" --json
check_json "settings KEY --json" 0 "$BIN" settings vault.unlock --token "$TOKEN" --json
check_json "settings KEY VAL --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' settings bitwarden.import never --password-stdin --token '$TOKEN' --json"
check_json "settings bitwarden.confirm false --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' settings bitwarden.confirm false --password-stdin --token '$TOKEN' --json"
check_json "settings ente.confirm false --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' settings ente.confirm false --password-stdin --token '$TOKEN' --json"
check_json "settings extension.keepOnResume true --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' settings extension.keepOnResume true --password-stdin --token '$TOKEN' --json"
check_json "mode --json (get)" 0 "$BIN" mode --token "$TOKEN" --json
check_json "mode set --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' mode set time --hours 6 --password-stdin --token '$TOKEN' --json"
# Both must carry the same keys: the extension reads one shape for either.
python3 - "$BIN" "$TOKEN" "$TMP" <<'PY' && ok "mode get and mode set answer with the same keys" || bad "mode answers differ between get and set"
import json, subprocess, sys
bin_, token, tmp = sys.argv[1:4]
get = json.loads(subprocess.run([bin_, "mode", "--token", token, "--json"], capture_output=True, text=True).stdout)
set_ = json.loads(subprocess.run([bin_, "mode", "set", "time", "--password-stdin", "--token", token, "--json"],
                                 input="correct horse\n", capture_output=True, text=True).stdout)
assert set(get) == set(set_), f"get {sorted(get)} vs set {sorted(set_)}"
for k in ("mode", "hours", "auto"):
    assert k in get and k in set_, k
PY

echo "== the sealed session keys =="
check_json "settings bitwarden.unlock never --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' settings bitwarden.unlock never --password-stdin --token '$TOKEN' --json"
check_json "bw-session put --json" 0 bash -c "printf 'GOOD' | '$BIN' bw-session put --token '$TOKEN' --json"
check_json "bw-session get --json" 0 "$BIN" bw-session get --json
check_json "bw-session clear --json" 0 "$BIN" bw-session clear --json
check_json "settings ente.unlock never --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' settings ente.unlock never --password-stdin --token '$TOKEN' --json"
check_json "ente-session put --json" 0 bash -c "printf 'EK' | '$BIN' ente-session put --token '$TOKEN' --json"
check_json "ente-session get --json" 0 "$BIN" ente-session get --json
check_json "ente-session clear --json" 0 "$BIN" ente-session clear --json
printf '%s\n' "$PW" | "$BIN" settings bitwarden.unlock time --password-stdin --token "$TOKEN" --json >/dev/null
printf '%s\n' "$PW" | "$BIN" settings ente.unlock time --password-stdin --token "$TOKEN" --json >/dev/null

echo "== import, rekey, lock =="
cat >"$TMP/export.json" <<'JSON'
{ "items": [ { "id": "x", "name": "Imported", "login": { "password": "p" } } ] }
JSON
check_json "import --json" 0 "$BIN" import "$TMP/export.json" --yes --token "$TOKEN" --json
check_json "rekey --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' rekey --password-stdin --json"
TOKEN=$(with_pw | "$BIN" unlock --password-stdin --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
check_json "lock --json" 0 "$BIN" lock --token "$TOKEN" --json

echo "== the failures stay JSON-clean =="
# A wrong password, a missing entry, a locked vault: stderr may say it, stdout
# must not carry half an object.
check_json "unlock with a wrong password" 5 bash -c "printf 'nope-nope-nope\n' | '$BIN' unlock --password-stdin --json"
TOKEN=$(with_pw | "$BIN" unlock --password-stdin --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
check_json "get a missing entry" 1 "$BIN" get NoSuchEntry --token "$TOKEN" --json
check_json "list while locked" 5 "$BIN" list --token "0000000000000000000000000000000" --json

echo "== every mode: no token, a password per call =="
TOKEN=$(with_pw | "$BIN" unlock --password-stdin --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
check_json "mode set every --json" 0 bash -c "printf '%s\n' '$PW' | '$BIN' mode set every --password-stdin --token '$TOKEN' --json"
check_json "status --json (password on the call)" 0 bash -c "AI_VAULT_PASSWORD='$PW' '$BIN' status --json"
python3 - "$TMP/out" <<'PY' && ok "every status returns no token" || bad "every status must report token: null"
import json, sys
status = json.load(open(sys.argv[1]))
assert status["mode"] == "every" and status["token"] is None
PY
check_json "list --json (password on the call)" 0 bash -c "AI_VAULT_PASSWORD='$PW' '$BIN' list --json"
check_json "status --json (no password -> needs-ui)" 3 env AI_VAULT_HOST=1 AI_VAULT_HOST_SECRET=json-contract "$BIN" status --json
grep -qx 'needs-ui: password' "$TMP/err" && ok "every mode asks the host for a password" || bad "status did not identify the missing password"
check_json "prompt-lock --json" 0 "$BIN" prompt-lock --json </dev/null
check_json "status rejects the old password argv option" 2 "$BIN" status --password placeholder --json
check_json "mode get in every with one stdin line" 0 bash -c "printf '%s\\n' '$PW' | '$BIN' mode --password-stdin --json"
check_json "settings ente.unlock never in every mode" 0 bash -c "printf '%s\\n' '$PW' | '$BIN' settings ente.unlock never --password-stdin --json"
check_json "ente-session put with password and key on stdin" 0 bash -c "printf '%s\\n%s\\n' '$PW' 'test-key' | '$BIN' ente-session put --password-stdin --json"
python3 - "$BIN" <<'PY' && ok "ente-session put saved only the key" || bad "ente-session put did not save the key"
import json, subprocess, sys
run = subprocess.run([sys.argv[1], "ente-session", "get", "--json"], check=True, capture_output=True)
assert json.loads(run.stdout)["key"] == "test-key"
PY
check_json "mode leaves every with one stdin line" 0 bash -c "printf '%s\\n' '$PW' | '$BIN' mode set time --password-stdin --json"

printf '\nRESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]

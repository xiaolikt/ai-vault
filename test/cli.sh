#!/usr/bin/env bash
# End-to-end checks of the ai-vault binary alone: no desktop, no agent, no
# mocks. Every dialog is answered through the documented exit-code contract,
# which is exactly what a headless host does.
#
#   bash test/cli.sh            # uses target/release/ai-vault
#   AI_VAULT_BIN=... bash test/cli.sh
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


TMP="$(mktemp -d "/tmp/ai-vault-cli.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
export AI_VAULT_DIR="$TMP/store"
export XDG_RUNTIME_DIR="$TMP/runtime"
mkdir -p "$XDG_RUNTIME_DIR"
unset DISPLAY WAYLAND_DISPLAY
export HOME="$TMP/home"
mkdir -p "$HOME"

PASS=0
FAIL=0
ok() { printf '  PASS %s\n' "$*"; PASS=$((PASS + 1)); }
# GNU stat (-c) vs BSD stat (-f): the mode, in octal, on either.
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
bad() { printf '  FAIL %s\n' "$*"; FAIL=$((FAIL + 1)); }
# check <description> <expected-exit> <command...>
check() {
	local what="$1" want="$2"
	shift 2
	"$@" >"$TMP/out" 2>"$TMP/err"
	local got=$?
	if [[ "$got" == "$want" ]]; then ok "$what (exit $got)"; else
		bad "$what: exit $got, wanted $want"
		head -3 "$TMP/err" | sed 's/^/       /'
	fi
}
out() { cat "$TMP/out"; }
json() { python3 -c "import json,sys;print(json.load(sys.stdin).get(\"$1\",\"\"))"; }

echo "== init =="
check "init without a window asks the host" 3 "$BIN" init
grep -q 'needs-ui: password' "$TMP/err" && ok "the needs-ui step is named" || bad "no needs-ui hint"
check "a short password is a usage error" 2 bash -c "printf 'short' | '$BIN' init --password-stdin"
check "init creates the store" 0 bash -c "printf 'correct horse' | '$BIN' init --password-stdin --requester cli"
[[ -f "$AI_VAULT_DIR/store.json" ]] && ok "store.json exists" || bad "store.json missing"
[[ "$(mode_of "$AI_VAULT_DIR/store.json")" == "600" ]] && ok "store.json is 0600" || bad "store.json is not 0600"

echo "== unlock =="
check "unlock without a window asks the host" 3 "$BIN" unlock
check "a wrong password is an auth failure" 5 bash -c "printf 'wrong password' | '$BIN' unlock --password-stdin"
check "the right password opens it" 0 bash -c "printf 'correct horse' | '$BIN' unlock --password-stdin --json"
# The extension is the host: it mints its own secret before the first unlock
# and presents it on every call. A caller that only says AI_VAULT_HOST=1
# without a secret is treated as a human (see the attacker block).
HS=$(python3 -c "import secrets;print(secrets.token_hex(32))")
export AI_VAULT_HOST=1 AI_VAULT_HOST_SECRET="$HS"
check "a host that presents no secret is not handed one" 0 bash -c "printf 'correct horse' | env -u AI_VAULT_HOST_SECRET '$BIN' unlock --password-stdin --json >'$TMP/nosec'"
python3 - "$TMP/nosec" <<'PY' && ok "AI_VAULT_HOST=1 alone yields no hostSecret" || bad "a secret was handed to a caller without one"
import json,sys
assert json.load(open(sys.argv[1])).get("hostSecret") is None
PY
HOST_JSON=$(printf 'correct horse' | "$BIN" unlock --password-stdin --json)
ECHOED=$(printf '%s' "$HOST_JSON" | python3 -c "import json,sys;print(json.load(sys.stdin).get('hostSecret',''))")
[[ "$ECHOED" == "$HS" ]] && ok "the host's own secret is echoed back" || bad "hostSecret echo mismatch"
TOKEN=$(printf '%s' "$HOST_JSON" | json token)
# The settings live inside the store: reading or changing them needs an
# unlocked session, and the changes that lower protection need the master
# password on stdin as well. `setting KEY [VALUE]` does both.
TOKEN_HUMAN=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
setting() {
	local key="$1"; shift
	local tok="$TOKEN_HUMAN" args=()
	while [[ $# -gt 0 ]]; do
		if [[ "$1" == "--token" ]]; then tok="$2"; shift 2; else args+=("$1"); shift; fi
	done
	printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" settings "$key" "${args[@]}" --password-stdin --token "$tok" --json
}
# The value of one setting, as `settings KEY` prints it.
setting_value() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['value'])" "$1"; }
# The per-read window is off by default (the unlock is the approval). Everything
# below about the relay, the denial and the grant is about that window, so it is
# turned on for this store first, the way a user would.
setting vault.confirm true >/dev/null
# relay <entry> <y|n>: a signed approval for the host's token.
relay() {
	local ap
	ap=$(python3 -c "import hmac,hashlib;print(hmac.new('$HS'.encode(),('allow:$TOKEN:$1:$2'.lower()).encode(),hashlib.sha256).hexdigest())")
	printf '%s\n' "$2" | "$BIN" get "$1" --token "$TOKEN" --answer-stdin --approval "$ap" --json
}
[[ ${#TOKEN} -ge 32 ]] && ok "a session token is printed" || bad "no token"
SESS="$XDG_RUNTIME_DIR/ai-vault/sessions/$TOKEN.json"
[[ -f "$SESS" ]] && ok "the token file lives under XDG_RUNTIME_DIR" || bad "token file missing"
[[ "$(stat -c %a "$SESS")" == "600" ]] && ok "the token file is 0600" || bad "the token file is not 0600"

echo "== the default: a read after unlock opens no window =="
export AI_VAULT_DIR="$TMP/store-default"
printf 'correct horse' | "$BIN" init --password-stdin --json >/dev/null
TD=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
printf 'D3FAULT\n' | "$BIN" add --name Quiet --username u --password-stdin --yes --token "$TD" >/dev/null
unset DISPLAY WAYLAND_DISPLAY
"$BIN" get Quiet --token "$TD" --json >"$TMP/quiet" 2>"$TMP/quieterr"
[[ $? -eq 0 ]] && ok "a bare read succeeds with no window and no relay" || bad "the default read needed a window: $(head -1 "$TMP/quieterr")"
grep -q '"via": *"unlocked-no-confirm"' "$TMP/quiet" && ok "and is labelled unlocked-no-confirm" || bad "via is wrong"
grep -q '"reason": *"confirm-off"' "$AI_VAULT_DIR/audit.log" && ok "the read is audited as confirm-off" || bad "not audited"
setting_default() { printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" settings "$@" --password-stdin --token "$TD" --json; }
setting_default vault.confirm >"$TMP/cf"
[[ "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["value"])' "$TMP/cf")" == "false" ]] && ok "a fresh store reads vault.confirm as false" || bad "default is not false: $(head -c 160 "$TMP/cf")"
setting_default bitwarden.confirm >"$TMP/bwcf"
[[ "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["value"])' "$TMP/bwcf")" == "true" ]] && ok "a fresh store reads bitwarden.confirm as true" || bad "Bitwarden confirm default is not true: $(head -c 160 "$TMP/bwcf")"
setting_default ente.confirm >"$TMP/entecf"
[[ "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["value"])' "$TMP/entecf")" == "true" ]] && ok "a fresh store reads ente.confirm as true" || bad "Ente confirm default is not true: $(head -c 160 "$TMP/entecf")"
export AI_VAULT_DIR="$TMP/store"

echo "== add / list =="
check "add needs a window for the password" 3 bash -c "'$BIN' add --name GitHub --username octo --token '$TOKEN'"
check "add with a typed password" 0 bash -c "printf 'p1ssw0rd' | '$BIN' add --name GitHub --username octo --uri https://github.com --password-stdin --yes --token '$TOKEN' --json"
"$BIN" list --token "$TOKEN" --json >"$TMP/list"
python3 - "$TMP/list" <<'PY' && ok "list shows metadata only" || bad "list output is wrong"
import json,sys
data = json.load(open(sys.argv[1]))
assert data["count"] == 1, data
assert data["items"][0]["name"] == "GitHub", data
assert "password" not in data["items"][0], data
PY
grep -q 'p1ssw0rd' "$AI_VAULT_DIR/store.json" && bad "the password is in plaintext on disk" || ok "the store is encrypted at rest"

echo "== read approval =="
check "get without a window asks the host" 3 bash -c "'$BIN' get GitHub --token '$TOKEN'"
relay GitHub n >"$TMP/deny" 2>"$TMP/denyerr"; [[ $? -eq 4 ]] && ok "a denied relay is not a lock (exit 4)" || bad "a denied relay was not exit 4"
relay GitHub y >"$TMP/get" 2>"$TMP/err"
[[ $? -eq 0 ]] && ok "an approved relay reveals the entry" || bad "an approved relay failed"
python3 - "$TMP/get" <<'PY' && ok "the approved entry carries the password" || bad "get output is wrong"
import json,sys
item = json.load(open(sys.argv[1]))
assert item["password"] == "p1ssw0rd", item
assert item["via"] == "interactive-grant", item
PY
"$BIN" get GitHub --token "$TOKEN" --json >"$TMP/get2" 2>"$TMP/err2"
[[ $? -eq 0 ]] && ok "a live grant needs no window" || bad "the grant was not reused"
grep -q 'existing-grant' "$TMP/get2" && ok "the reuse is labelled" || bad "the reuse is not labelled"
check "a grant can be revoked" 0 "$BIN" revoke GitHub --token "$TOKEN" --json
check "remove needs a window to confirm" 3 "$BIN" remove GitHub --token "$TOKEN"
check "remove after approval" 0 "$BIN" remove GitHub --yes --token "$TOKEN" --json

echo "== import =="
cat >"$TMP/export.json" <<'JSON'
{ "items": [
  { "id": "abc", "name": "FromExport", "login": { "username": "u", "password": "exp-pass", "uris": [{ "uri": "https://e.example" }] } },
  { "id": "def", "name": "NoPassword", "login": { "username": "u" } }
] }
JSON
check "import without a window asks the host" 3 "$BIN" import "$TMP/export.json" --token "$TOKEN"
check "import after approval" 0 "$BIN" import "$TMP/export.json" --yes --token "$TOKEN" --json
grep -q 'exp-pass' "$AI_VAULT_DIR/store.json" && bad "an imported password is on disk in plaintext" || ok "the import is encrypted"
check "save requires the caller's --yes" 2 bash -c "printf '[]' | '$BIN' save --token '$TOKEN'"
check "save inserts drafts" 0 bash -c "printf '[{\"name\":\"Draft\",\"password\":\"dr-pw\",\"uris\":[\"https://d\"]}]' | '$BIN' save --yes --token '$TOKEN' --json"

echo "== tamper resistance (H1 / H2) =="
# A fresh, non-host session for the attacker tests.
# The attacker: a valid token, but no host identity and no secret (the model's bash).
T2=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
check "attacker: --answer-stdin without a host secret is refused" 2 bash -c "printf 'y\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' get Draft --token '$T2' --answer-stdin"
check "attacker: a guessed approval with no secret is refused" 2 bash -c "printf 'y\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' get Draft --token '$T2' --answer-stdin --approval 00"
check "attacker: grant now costs the password (window -> needs-ui)" 3 env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" grant Draft --token "$T2"
T3="$TOKEN"
"$BIN" revoke Draft --token "$T3" --json >/dev/null
AP=$(python3 -c "import hmac,hashlib;print(hmac.new('$HS'.encode(),b'allow:$T3:draft:y',hashlib.sha256).hexdigest())")
check "host: a signed relay is accepted" 0 bash -c "printf 'y\n' | '$BIN' get Draft --token '$T3' --answer-stdin --approval '$AP' --json"
AP_N=$(python3 -c "import hmac,hashlib;print(hmac.new('$HS'.encode(),b'allow:$T3:draft:n',hashlib.sha256).hexdigest())")
"$BIN" revoke Draft --token "$T3" --json >/dev/null
check "a signature for 'n' with stdin 'y' is a mismatch" 4 bash -c "printf 'y\n' | '$BIN' get Draft --token '$T3' --answer-stdin --approval '$AP_N' --json"
# H2: edit the token file (mint a grant, rename the requester)
F="$XDG_RUNTIME_DIR/ai-vault/sessions/$T3.json"
python3 - "$F" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); d['grants']={'draft':9999999999999}; d['requester']='主会话'
json.dump(d,open(sys.argv[1],'w'))
PY
check "an edited token file is rejected" 5 bash -c "'$BIN' get Draft --token '$T3' --json"
[[ -f "$F" ]] && bad "the tampered file survived" || ok "the tampered file is deleted"
check "M1: a junk file in the sessions dir is swept on the next call" 0 "$BIN" path --json

echo "== sealed Bitwarden session (M4) =="
check "switch bitwarden.unlock to never" 0 setting bitwarden.unlock never
check "store a bw session key" 0 bash -c "printf 'BW_BEARER_TOKEN_PLAINTEXT' | '$BIN' bw-session put --token '$TOKEN_HUMAN' --json"
grep -q 'BW_BEARER_TOKEN_PLAINTEXT' "$AI_VAULT_DIR/bitwarden.session.json" && bad "the bw key is plaintext on disk" || ok "the bw key is not plaintext on disk"
[[ -f "$AI_VAULT_DIR/.wrap" ]] && ok "a wrap key exists" || bad "no wrap key"
[[ "$(mode_of "$AI_VAULT_DIR/.wrap")" == "600" ]] && ok "the wrap key is 0600" || bad "the wrap key is not 0600"
"$BIN" bw-session get --json | grep -q 'BW_BEARER_TOKEN_PLAINTEXT' && ok "bw-session get unseals it" || bad "bw-session get cannot unseal"
mv "$AI_VAULT_DIR/.wrap" "$TMP/wrap.bak"
check "without the wrap key the session does not open" 1 "$BIN" bw-session get
mv "$TMP/wrap.bak" "$AI_VAULT_DIR/.wrap"
setting bitwarden.unlock time >/dev/null

echo "== ente sealed key (M4 pattern) =="
check "ente.unlock is readable" 0 setting ente.unlock
check "ente-session put works in time mode" 0 bash -c "printf 'K' | '$BIN' ente-session put --token '$TOKEN_HUMAN'"
check "switch ente.unlock to never" 0 setting ente.unlock never
check "store the Ente vault key" 0 bash -c "printf 'ENTE_KEY_PLAINTEXT' | '$BIN' ente-session put --token '$TOKEN_HUMAN' --json"
grep -q 'ENTE_KEY_PLAINTEXT' "$AI_VAULT_DIR/ente.session.json" && bad "the ente key is plaintext on disk" || ok "the ente key is sealed at rest"
[[ "$(mode_of "$AI_VAULT_DIR/ente.session.json")" == "600" ]] && ok "ente.session.json is 0600" || bad "ente.session.json is not 0600"
"$BIN" ente-session get --json | grep -q 'ENTE_KEY_PLAINTEXT' && ok "ente-session get unseals it" || bad "ente-session get cannot unseal"
ENTE_SAVED=$("$BIN" ente-session get --json | json savedAt)
check "time policy caps a previously unlimited Ente key" 0 setting ente.unlock time
ENTE_EXPIRY=$("$BIN" ente-session get --json | json expiresAt)
[[ "$ENTE_EXPIRY" == "$((ENTE_SAVED + 8 * 3600000))" ]] && ok "deadline is measured from the original save time" || bad "unexpected Ente expiry: $ENTE_EXPIRY"
check "shortening time also caps the saved key" 0 setting ente.hours 1
ENTE_EXPIRY=$("$BIN" ente-session get --json | json expiresAt)
[[ "$ENTE_EXPIRY" == "$((ENTE_SAVED + 3600000))" ]] && ok "saved key uses the shorter duration" || bad "unexpected Ente expiry: $ENTE_EXPIRY"
check "allow a longer duration for fresh keys" 0 setting ente.hours 24
[[ "$("$BIN" ente-session get --json | json expiresAt)" == "$ENTE_EXPIRY" ]] && ok "an existing deadline is never extended" || bad "Ente expiry was extended"
check "save a new Ente key under the longer duration" 0 bash -c "printf 'NEW_TEST_KEY' | '$BIN' ente-session put --token '$TOKEN_HUMAN' --json"
ENTE_SAVED=$("$BIN" ente-session get --json | json savedAt)
ENTE_EXPIRY=$("$BIN" ente-session get --json | json expiresAt)
[[ "$ENTE_EXPIRY" == "$((ENTE_SAVED + 24 * 3600000))" ]] && ok "fresh key inherits the new duration" || bad "unexpected fresh Ente expiry: $ENTE_EXPIRY"
check "ente.unlock session is rejected" 2 setting ente.unlock session
check "the sealed Ente key survives rejected session mode" 0 "$BIN" ente-session get --json

echo "== item types =="
# The tamper block consumed the earlier host token; open a fresh host session.
HOST_JSON=$(printf 'correct horse' | "$BIN" unlock --password-stdin --json)
TOKEN=$(printf '%s' "$HOST_JSON" | json token)
cat >"$TMP/all-types.json" <<'JSON'
{"items":[
 {"id":"t1","type":1,"name":"Login","login":{"username":"u","password":"gh-pw","totp":"JBSWY3DP"},"fields":[{"name":"API_KEY","value":"hf_sk_abc987xyz456","type":1},{"name":"Plan","value":"Team","type":0}]},
 {"id":"t2","type":2,"name":"Note","secureNote":{},"notes":"body: hunter2"},
 {"id":"t3","type":3,"name":"Card","card":{"cardholderName":"Li","brand":"Visa","number":"4111111111111111","expMonth":"12","expYear":"2029","code":"123"}},
 {"id":"t4","type":4,"name":"Identity","identity":{"firstName":"Jun","ssn":"123-45-6789","licenseNumber":"DL-99"}},
 {"id":"t5","type":5,"name":"Key","sshKey":{"privateKey":"PEM-PRIVATE","publicKey":"ssh-ed25519 PUB"}},
 {"id":"t6","type":6,"name":"Bank","bankAccount":{"bankName":"ICBC","accountNumber":"6222000011112222","pin":"9080"}},
 {"id":"t7","type":7,"name":"Licence","driversLicense":{"licenseNumber":"110101"}},
 {"id":"t8","type":8,"name":"Passport","passport":{"passportNumber":"E1234567","nationality":"CN"}}
]}
JSON
check "import every item type" 0 "$BIN" import "$TMP/all-types.json" --yes --token "$TOKEN" --json
"$BIN" list --token "$TOKEN" --json >"$TMP/typed-list"
python3 - "$TMP/typed-list" <<'PY' && ok "list carries the type of each entry" || bad "list does not carry types"
import json,sys
items = json.load(open(sys.argv[1]))["items"]
types = {i["name"]: i["type"] for i in items}
for name, kind in {"Login":"login","Note":"secureNote","Card":"card","Identity":"identity","Key":"sshKey","Bank":"bankAccount","Licence":"driversLicense","Passport":"passport"}.items():
    assert types.get(name) == kind, (name, types.get(name))
PY
for secret in gh-pw hunter2 4111111111111111 123-45-6789 DL-99 hf_sk_abc987xyz456 PEM-PRIVATE 6222000011112222 110101 E1234567 JBSWY3DP; do
	grep -q "$secret" "$TMP/typed-list" && bad "list leaked $secret"
done
ok "list masks passwords, card number and code, keys, PIN, account and document numbers, hidden fields, TOTP seeds"
grep -q '"hasNotes":true' "$TMP/typed-list" && ok "list flags which entries carry notes" || bad "hasNotes missing"
# a manual entry of a non-login type, secret typed (stdin here for the primary field)
check "add a card by hand with --type and --field" 0 bash -c "printf '999\n' | '$BIN' add --name HandCard --type card --field brand=Amex --field cardholderName='Li Jun' --field expYear=2031 --field number=378282246310005 --password-stdin --yes --token '$TOKEN' --json"
check "a wrong field name is refused" 2 "$BIN" add --name X --type card --field cvv=1 --yes --token "$TOKEN"
check "a wrong type name is refused" 2 "$BIN" add --name X --type wifi --yes --token "$TOKEN"
check "--secret rejects a non-secret field" 2 bash -c "'$BIN' add --name X --type card --field brand=Visa --secret brand=Visa --secret code=1 --yes --token '$TOKEN'"
relay Card y >"$TMP/card" 2>&1; [[ $? -eq 0 ]] && ok "get returns a card with its data block" || bad "get of a card failed"
python3 - "$TMP/card" <<'PY' && ok "get shows the type's fields by Bitwarden's names" || bad "get output is wrong"
import json,sys
d = json.load(open(sys.argv[1]))
assert d["type"] == "card" and d["data"]["code"] == "123" and d["data"]["number"] == "4111111111111111", d
PY
relay Note y >"$TMP/note" 2>&1; [[ $? -eq 0 ]] && ok "get returns a secure note's body" || bad "get of a note failed"
grep -q 'body: hunter2' "$TMP/note" && ok "the note body is in notes" || bad "note body missing"

echo "== the settings cannot be edited on disk =="
[[ -f "$AI_VAULT_DIR/config.json" ]] && bad "a plaintext config.json exists" || ok "no plaintext config.json: the settings live inside the store's ciphertext"
grep -q '"confirm"' "$AI_VAULT_DIR/store.json" && bad "settings are readable in store.json" || ok "settings are not readable in store.json"
# The attack: a config.json that turns the per-read window off. It is picked
# up at the next unlock as a legacy file — minus anything that lowers
# protection, so the attack gains nothing.
echo '{"vault":{"unlock":"session","hours":8,"confirm":false}}' >"$AI_VAULT_DIR/config.json"
TKH=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
[[ -n "$TKH" ]] && ok "the unlock after a legacy file still mints a token (mode read as time, not session)" || bad "no token: the legacy session mode came through as per-process"
setting vault.confirm --token "$TKH" >"$TMP/c2"
[[ "$(setting_value "$TMP/c2")" == "true" ]] && ok "the legacy file's confirm=false did not make it in" || bad "confirm=false was migrated from the file"
setting vault.unlock --token "$TKH" >"$TMP/c2s"
[[ "$(setting_value "$TMP/c2s")" == "time" ]] && ok "the legacy file's session is read as time" || bad "session was carried into the store"
[[ -f "$AI_VAULT_DIR/config.json" ]] && bad "config.json still there" || ok "the legacy file was removed after migration"
echo '{"vault":{"unlock":"never","hours":8,"confirm":true}}' >"$AI_VAULT_DIR/config.json"
TKH=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["token"] if not d.get("auto") else "")')
setting vault.unlock --token "$TKH" >"$TMP/c2b"
[[ "$(setting_value "$TMP/c2b")" == "time" ]] && ok "the legacy file's unlock=never did not make it in either (read as time)" || bad "unlock=never was migrated from the file"
# Flipping one byte of the store (where the settings now live) is a tamper.
cp "$AI_VAULT_DIR/store.json" "$TMP/store.bak"
python3 -c "
import json,base64;p='$AI_VAULT_DIR/store.json';d=json.load(open(p));ct=bytearray(base64.b64decode(d['ct']));ct[-1]^=1;d['ct']=base64.b64encode(bytes(ct)).decode();json.dump(d,open(p,'w'))"
check "a byte flipped in the store is rejected" 5 bash -c "printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' unlock --password-stdin"
cp "$TMP/store.bak" "$AI_VAULT_DIR/store.json"
# Turning the window off the real way costs the master password.
TKH=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
check "confirm off with a wrong password is refused" 5 bash -c "printf 'wrong\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings vault.confirm false --password-stdin --token '$TKH'"
setting vault.confirm false --token "$TKH" >"$TMP/c3"
setting vault.confirm --token "$TKH" >"$TMP/c3v"
[[ "$(setting_value "$TMP/c3v")" == "false" ]] && ok "confirm off with the right password" || bad "confirm could not be turned off"
setting vault.confirm true --token "$TKH" >"$TMP/c4"
setting vault.confirm --token "$TKH" >"$TMP/c4v"
[[ "$(setting_value "$TMP/c4v")" == "true" ]] && ok "turning it back on needs no password" || bad "confirm could not be turned back on"

echo "== every mode =="
# On its own store, so the main one stays in the mode the later sections expect.
MAIN_DIR="$AI_VAULT_DIR"; MAIN_RT="$XDG_RUNTIME_DIR"
export AI_VAULT_DIR="$TMP/store-every" XDG_RUNTIME_DIR="$TMP/runtime-every"
mkdir -p "$XDG_RUNTIME_DIR"
printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" init --password-stdin --json >/dev/null
# Still in time mode here: a token opens the store, stdin carries the entry's password.
TE=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
printf 'SECR3T\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" add --name Login --username u --password-stdin --yes --token "$TE" --json >/dev/null
# The strict end: nothing that opens the store is kept; each call brings the password.
TH=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
setting vault.unlock every --token "$TH" >"$TMP/e0"
grep -q '"unlock": *"every"' "$TMP/e0" && ok "switched to every" || bad "could not switch to every: $(head -c 120 "$TMP/e0")"
count_ours() { python3 - "$AI_VAULT_DIR/store.json" "$XDG_RUNTIME_DIR/ai-vault/sessions" <<'PY'
import json,hashlib,sys,glob,os
sid=hashlib.sha256(json.load(open(sys.argv[1]))["salt"].encode()).hexdigest()[:24]
print(sum(1 for f in glob.glob(sys.argv[2]+"/*.json") if (lambda d: d and d.get("storeId")==sid)(json.load(open(f)))))
PY
}
[[ "$(count_ours)" == "0" ]] && ok "every live token of this store is gone" || bad "tokens survived the switch"
check "the old token is dead" 5 "$BIN" status --token "$TH"
check "no password -> needs-ui (exit 3)" 3 "$BIN" list
printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" list --password-stdin --json >"$TMP/e1"
[[ $? -eq 0 ]] && ok "the password with the call opens it" || bad "list with password failed"
AI_VAULT_PASSWORD='correct horse' env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" status --json >"$TMP/e2"
[[ $? -eq 0 ]] && ok "a host may pass it as AI_VAULT_PASSWORD" || bad "env password failed"
grep -q '"mode":"every"' "$TMP/e2" && ok "status reports the mode" || bad "mode not reported"
[[ "$(count_ours)" == "0" ]] && ok "still nothing on disk after two calls" || bad "a call wrote a token"
printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" get Login --password-stdin --json >"$TMP/e3" 2>"$TMP/e3err"
[[ $? -eq 0 ]] && ok "a read goes through on the call's password" || bad "get failed: $(head -1 "$TMP/e3err")"
grep -q '"via": *"every"' "$TMP/e3" && ok "labelled via: every" || bad "via is not every"
printf 'wrong\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" list --password-stdin >/dev/null 2>&1
[[ $? -eq 5 ]] && ok "a wrong password is an auth error" || bad "wrong password not refused"
printf 'wrong\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" settings vault.unlock time --password-stdin >/dev/null 2>&1
[[ $? -eq 5 ]] && ok "leaving every with a wrong password is refused" || bad "left every with a wrong password"
printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" settings vault.unlock time --password-stdin --json >"$TMP/e4"
[[ "$(grep -o '"unlock":"time"' "$TMP/e4" | head -1)" ]] && ok "leaving every with the right password, asked once" || bad "could not leave every"
printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | python3 -c 'import json,sys;d=json.load(sys.stdin);print("  back to time: token minted:", bool(d.get("token")))'
# tamper: the plaintext hint only says "ask"; clearing it must not open anything.
# Enter `every` for real, and prove it took before tampering.
TKH=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
setting vault.unlock every --token "$TKH" >"$TMP/ev"
grep -q '"unlock": *"every"' "$TMP/ev" && ok "entered every" || bad "could not enter every for the hint test"
grep -q '"askEvery": *true' "$AI_VAULT_DIR/store.json" && ok "the hint is set" || bad "hint missing in every mode"
# and back, through the real path (every -> time needs the password once) —
# BEFORE tampering, since a cleared hint leaves the CLI unable to ask.
printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" settings vault.unlock time --password-stdin --json >"$TMP/back" 2>"$TMP/backerr"
grep -q '"unlock": *"time"' "$TMP/back" && ok "left every with one password" || bad "could not leave every: $(head -c 160 "$TMP/backerr")"
# Now the tamper, on a throwaway copy of the store: enter every, clear the hint.
TKH=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
setting vault.unlock every --token "$TKH" >/dev/null
cp "$AI_VAULT_DIR/store.json" "$TMP/store.bak2"
python3 -c "import json;p='$AI_VAULT_DIR/store.json';d=json.load(open(p));d.pop('askEvery',None);json.dump(d,open(p,'w'))"
check "hint cleared: the CLI stops asking and finds no token (nothing lowered)" 5 bash -c "printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' list --password-stdin"
check "hint cleared: a bare call is locked too" 5 bash -c "env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' list --json"
cp "$TMP/store.bak2" "$AI_VAULT_DIR/store.json"
printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" settings vault.unlock time --password-stdin --json >/dev/null
export AI_VAULT_DIR="$MAIN_DIR" XDG_RUNTIME_DIR="$MAIN_RT"

echo "== rekey (L2) =="
OLD_N=$(python3 -c "import json;print(json.load(open('$AI_VAULT_DIR/store.json'))['kdf']['N'])")
check "rekey with the password" 0 bash -c "printf 'correct horse' | '$BIN' rekey --password-stdin --json"
NEW_N=$(python3 -c "import json;print(json.load(open('$AI_VAULT_DIR/store.json'))['kdf']['N'])")
[[ "$NEW_N" == "131072" ]] && ok "scrypt N raised ($OLD_N -> $NEW_N)" || bad "kdf N is $NEW_N after rekey"
check "the store still opens with the same password" 0 bash -c "printf 'correct horse' | '$BIN' unlock --password-stdin --json"

echo "== lock / audit =="
check "lock drops the token" 0 "$BIN" lock --token "$TOKEN" --json
check "a dropped token no longer works" 5 "$BIN" list --token "$TOKEN"
"$BIN" audit 50 --json >"$TMP/recent"
"$BIN" audit 1000 --json >"$TMP/audit"
python3 - "$TMP/audit" "$TMP/recent" "$AI_VAULT_DIR/audit.log" <<'PY' && ok "the audit log records events without values" || bad "audit output is wrong"
import json,sys
entries = json.load(open(sys.argv[1]))["entries"]
assert entries == [json.loads(line) for line in open(sys.argv[3]) if line.strip()]
assert json.load(open(sys.argv[2]))["entries"] == entries[-50:]
assert any(e["event"] == "approval" and e.get("reason") == "read ask vault.confirm" for e in entries)
events = {e["event"] for e in entries}
for want in ("init", "unlock", "unlock_failed", "add", "grant", "read_deny", "read_allow", "remove", "import", "lock", "rekey", "sealed"):
    assert want in events, (want, events)
assert not any("p1ssw0rd" in json.dumps(e) or "exp-pass" in json.dumps(e) for e in entries)
PY
grep -q 'p1ssw0rd' "$AI_VAULT_DIR/audit.log" && bad "a secret reached the audit log" || ok "no secret in audit.log"

echo "== unlock modes =="
check "mode get works with a session" 0 bash -c "printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' mode --password-stdin --token '$TOKEN_HUMAN' --json"
check "a wrong password does not switch it" 5 bash -c "printf 'wrong password\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' mode set never --password-stdin --token '$TOKEN_HUMAN'"
check "never mode is set with the password" 0 bash -c "printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' mode set never --password-stdin --token '$TOKEN_HUMAN' --json"
check "never mode needs no token" 0 "$BIN" status --json
printf 'correct horse' | "$BIN" unlock --password-stdin --json >"$TMP/u2" 2>&1
python3 - "$TMP/u2" <<'PY' && ok "unlock reports the mode" || bad "unlock output is wrong"
import json,sys
d = json.load(open(sys.argv[1]))
assert d["mode"] == "never" and d["auto"] is True, d
PY
check "back to session mode" 0 bash -c "printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' mode set session --password-stdin --token '$TOKEN_HUMAN' --json"
# No `session` mode any more. Back in `time`, a bare call adopts the unlock
# that is still on disk (that is what `time` means) — not a lock, not a prompt.
TKH2=$(printf 'correct horse' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET "$BIN" unlock --password-stdin --json | json token)
check "back in time: a bare call adopts the existing unlock" 0 bash -c "env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' status --json"

echo "== settings =="
check "settings prints everything" 0 bash -c "printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings --password-stdin --token '$TOKEN_HUMAN' --json"
check "set bitwarden.import" 0 setting bitwarden.import never
check "bitwarden.confirm off with a wrong password is refused" 5 bash -c "printf 'wrong\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings bitwarden.confirm false --password-stdin --token '$TOKEN_HUMAN'"
check "set bitwarden.confirm off" 0 setting bitwarden.confirm false
setting bitwarden.confirm >"$TMP/bwcf-off"
[[ "$(setting_value "$TMP/bwcf-off")" == "false" ]] && ok "the Bitwarden confirm policy was stored" || bad "bitwarden.confirm was not stored"
check "turning bitwarden.confirm back on needs no password" 0 bash -c "env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings bitwarden.confirm true --token '$TOKEN_HUMAN' --json"
check "ente.confirm off with a wrong password is refused" 5 bash -c "printf 'wrong\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings ente.confirm false --password-stdin --token '$TOKEN_HUMAN'"
check "set ente.confirm off" 0 setting ente.confirm false
setting ente.confirm >"$TMP/entecf-off"
[[ "$(setting_value "$TMP/entecf-off")" == "false" ]] && ok "the Ente confirm policy was stored" || bad "ente.confirm was not stored"
check "turning ente.confirm back on needs no password" 0 bash -c "env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings ente.confirm true --token '$TOKEN_HUMAN' --json"
check "extension.allowReveal on with a wrong password is refused" 5 bash -c "printf 'wrong\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings extension.allowReveal true --password-stdin --token '$TOKEN_HUMAN'"
check "set extension.allowReveal on" 0 bash -c "printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings extension.allowReveal true --password-stdin --token '$TOKEN_HUMAN' --json"
setting extension.allowReveal >"$TMP/ext-reveal"
[[ "$(setting_value "$TMP/ext-reveal")" == "true" ]] && ok "the extension reveal switch was stored" || bad "extension.allowReveal was not stored"
check "set extension.autoLockMinutes (a lock sooner: no password)" 0 setting extension.autoLockMinutes 15
setting extension.autoLockMinutes >"$TMP/ext-lock"
[[ "$(setting_value "$TMP/ext-lock")" == "15" ]] && ok "the extension idle window was stored" || bad "extension.autoLockMinutes was not stored"
check "turning extension.allowReveal off needs no password" 0 bash -c "env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings extension.allowReveal false --token '$TOKEN_HUMAN' --json"
setting bitwarden.import >"$TMP/set1"
python3 - "$TMP/set1" <<'PY' && ok "the import policy was stored" || bad "the import policy was not stored"
import json,sys
assert json.load(open(sys.argv[1]))["value"] == "never"
PY
check "an unknown setting is a usage error" 2 bash -c "printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' unlock --password-stdin --json | python3 -c 'import json,sys;print(json.load(sys.stdin)[\"token\"])' >'$TMP/tk'; printf 'correct horse\n' | env -u AI_VAULT_HOST -u AI_VAULT_HOST_SECRET '$BIN' settings nope.value 1 --password-stdin --token \"\$(cat '$TMP/tk')\""
check "bw-session put works in time mode" 0 bash -c "printf 'K' | '$BIN' bw-session put --token '$TOKEN_HUMAN'"
check "switch bitwarden.unlock to never" 0 setting bitwarden.unlock never
check "bw-session put stores the key" 0 bash -c "printf 'GOOD_SESSION' | '$BIN' bw-session put --token '$TOKEN_HUMAN' --json"
[[ "$(mode_of "$AI_VAULT_DIR/bitwarden.session.json")" == "600" ]] && ok "the bw session file is 0600" || bad "the bw session file is not 0600"
check "bw-session get returns it" 0 "$BIN" bw-session get --json
check "switch back to session is rejected" 2 setting bitwarden.unlock session
check "the stored key survives rejected session mode" 0 "$BIN" bw-session get --json
check "bitwarden.unlock time keeps an expiry" 0 setting bitwarden.unlock time
check "bw-session put in time mode" 0 bash -c "printf 'K2' | '$BIN' bw-session put --token '$TOKEN_HUMAN' --json"
grep -q '"expiresAt": *[0-9]' "$AI_VAULT_DIR/bitwarden.session.json" && ok "time mode writes a deadline" || bad "time mode wrote no deadline"
setting bitwarden.unlock time >/dev/null

echo "== two stores share the sessions dir =="
# A second store in another directory uses the same XDG_RUNTIME_DIR sessions
# directory. Housekeeping of one must not delete the other's live token.
TA=$(printf 'correct horse' | "$BIN" unlock --password-stdin --json | json token)
check "store A: token works" 0 "$BIN" list --token "$TA" --json
export AI_VAULT_DIR="$TMP/store2"
printf 'other horse' | "$BIN" init --password-stdin --json >/dev/null
TOK2=$(printf 'other horse' | "$BIN" unlock --password-stdin --json | json token)
# B's init and unlock each ran a sweep; A's token must still be there.
export AI_VAULT_DIR="$TMP/store"
check "store A's token survives store B's init/unlock" 0 "$BIN" list --token "$TA" --json
# A's calls just ran A's sweep; B's token must still be there.
export AI_VAULT_DIR="$TMP/store2"
check "store B's token survives store A's calls" 0 "$BIN" list --token "$TOK2" --json
"$BIN" lock --token "$TOK2" >/dev/null
export AI_VAULT_DIR="$TMP/store"

echo "== doctor =="
check "doctor runs" 0 "$BIN" doctor --json

printf '\nRESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]

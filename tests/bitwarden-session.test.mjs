import { test, before } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, makeCtx, passwordPrompts, setSetting, textOf, useMocks } from "./helpers.mjs";

// The sealed Bitwarden session key belongs to the machine, not to the session
// that unlocked: these drive the real ai-vault binary (built by `npm test`) with
// a throwaway store, plus the mock `bw` and zenity.
const dir = useMocks();
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
const { lock, newBwState } = await import("../packages/pi-ai-vault/src/bw-core.ts");
const { settingsCli } = await import("../packages/pi-ai-vault/src/settings.ts");
cleanUpOnExit(dir);

const PW = "correct horse battery";
const SEALED = join(process.env.AI_VAULT_DIR, "bitwarden.session.json");

const bwAudit = () => {
	const file = join(process.env.HOME, ".bw", "pi-extension", "audit.log");
	return existsSync(file) ? readFileSync(file, "utf8") : "";
};

/** The audit lines of one session, newest last, without the session's own label. */
const auditOf = (ctx) =>
	bwAudit()
		.split("\n")
		.filter((line) => line.includes(` session=${ctx.sid.replace(/-/g, "").slice(0, 8)} `))
		.map((line) => line.replace(/^.*? (\S+) session=\S+ /, "$1 "));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/** The CLI runs of a lock are not waited for: give them a deadline, not a guess. */
async function waitFor(predicate, what) {
	for (let i = 0; i < 500 && !predicate(); i++) await sleep(10);
	assert.ok(predicate(), what);
}

/** One `bw_list` through a binding, which asks for the password only when it must. */
async function list(b, ctx = makeCtx()) {
	const result = await b.tool("bw_list", {}, ctx.ctx);
	assert.equal(result.isError, undefined, textOf(result));
	return ctx;
}

before(async () => {
	// A store in `never` mode, as a machine that is never asked for the local
	// password has it: the machine-wide session is what sealing a key needs.
	const boot = bind(aiVault, true);
	answers.master(dir, PW, PW);
	await boot.cmd("init", makeCtx().ctx);
	assert.ok(existsSync(join(process.env.AI_VAULT_DIR, "store.json")), "init created the store");
	const never = setSetting("vault.unlock", "never");
	assert.equal(never.status, 0, never.stderr);
});

test("a session that ends keeps the sealed Bitwarden key; /bw lock takes it", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx();
	const prompts = passwordPrompts(dir);
	await list(b, ctx);
	assert.equal(passwordPrompts(dir), prompts + 1, "the first call on the machine asks for the Bitwarden master password");
	assert.ok(existsSync(SEALED), "that unlock was sealed for the next session");

	// /new locks the binding: it drops its own key ...
	await b.fire("session_switch", { reason: "new" }, ctx.ctx);
	assert.match(bwAudit(), /lock session=\S+ reason=session-new/, "/new did not lock the binding");
	// ... and only its own key. The sealed one serves every other session too.
	assert.ok(existsSync(SEALED), "/new deleted the sealed key");
	await list(b, ctx);
	assert.equal(passwordPrompts(dir), prompts + 1, "/new cost a password although the key was sealed");

	// Another session on the machine starts with nothing in memory.
	await list(bind(aiVault, true));
	assert.equal(passwordPrompts(dir), prompts + 1, "a new session could not use the sealed key");

	// pi says the same on session_shutdown.
	const pi = bind(aiVault, false);
	const piCtx = makeCtx();
	await list(pi, piCtx);
	await pi.fire("session_shutdown", { reason: "quit" }, piCtx.ctx);
	assert.match(bwAudit(), /lock session=\S+ reason=session-quit/, "session_shutdown did not lock the binding");
	assert.ok(existsSync(SEALED), "a pi session ending deleted the sealed key");

	// /bw lock is the lock the user asked for: the sealed copy goes with it.
	await b.commands.get("bw").handler("lock", makeCtx().ctx);
	await waitFor(() => !existsSync(SEALED), "/bw lock left the sealed key behind");
	await list(b, ctx);
	assert.equal(passwordPrompts(dir), prompts + 2, "after /bw lock the password is asked again");
});

test("an idle lock drops the binding's key and leaves the sealed one", async () => {
	assert.ok(existsSync(SEALED), "the sealed key of the earlier unlock");
	const st = newBwState();
	st.key = "GOOD_SESSION";
	const host = { setInterval: () => ({ clear() {} }) };

	await lock(st, "auto-idle", host);
	assert.equal(st.key, undefined, "the idle lock kept the binding's key");
	assert.ok(existsSync(SEALED), "an idle lock deleted the machine-wide sealed key");

	// What `/bw lock` passes: only that takes the sealed copy.
	st.key = "GOOD_SESSION";
	await lock(st, "user", host, { explicit: true });
	await waitFor(() => !existsSync(SEALED), "an explicit lock left the sealed key behind");
});

test("the audit says why the sealed key was not used, before the password is asked", async () => {
	// No sealed key at all: the usual line, after /bw lock or a `time` expiry.
	// The CLI answers that with its auth exit code, 5.
	const absent = await list(bind(aiVault, true));
	assert.deepEqual(auditOf(absent).slice(-2), ["unlock sealed-key-miss get-failed exit=5", "unlock ok"]);

	// A sealed key Bitwarden rejects: one saved by hand and since revoked.
	const put = spawnSync(process.env.AI_VAULT_BIN, ["bw-session", "put"], {
		input: "STALE_SESSION",
		env: { ...process.env, ...settingsCli().host.env() },
		encoding: "utf8",
	});
	assert.equal(put.status, 0, put.stderr);
	// A binding that already holds a key in memory never consults the file: a new one.
	const rejected = await list(bind(aiVault, true));
	assert.deepEqual(auditOf(rejected).slice(-2), ["unlock sealed-key-miss saved-key-locked", "unlock ok"]);

	// A sealed file that is there but does not open under the wrap key.
	writeFileSync(SEALED, JSON.stringify({ savedAt: Date.now(), policy_checked: true, sealed: "AAAA" }), { mode: 0o600 });
	chmodSync(SEALED, 0o600);
	const unopened = await list(bind(aiVault, true));
	assert.deepEqual(auditOf(unopened).slice(-2), ["unlock sealed-key-miss get-failed exit=1", "unlock ok"]);
	// The file that did not open is replaced by the key this unlock seals.
	assert.ok(existsSync(SEALED), "the file that did not open stayed, and would ask on every call");
	// Nothing secret reaches the audit: not the session key, not the password.
	assert.equal(bwAudit().includes("GOOD_SESSION"), false, "the audit holds a session key");
	assert.equal(bwAudit().includes("testmaster"), false, "the audit holds the master password");
	assert.equal(bwAudit().includes("STALE_SESSION"), false, "the audit holds the stale key");
});

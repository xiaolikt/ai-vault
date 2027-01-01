import { test, before } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, makeCtx, passwordPrompts, setSetting, textOf, useMocks } from "./helpers.mjs";

// The sealed Bitwarden session key belongs to the machine, not to the session
// that unlocked: these drive the real ai-vault binary (built by `npm test`) with
// a throwaway store, plus the mock `bw` and zenity.
const dir = useMocks();
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
const { ensureUnlocked, lock, newBwState, pullBitwardenItems, queryBitwarden, lookupBitwardenItem } = await import("@xiaolikt/ai-vault-sdk/bw-core");
const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
cleanUpOnExit(dir);

const PW = "correct horse battery";
const SEALED = join(process.env.AI_VAULT_DIR, "bitwarden.session.json");

const globalLocks = () =>
	readFileSync(join(dir, "bw.log"), "utf8").match(/^lock --nointeraction\r?$/gm)?.length ?? 0;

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

	// A separate host has its own binding count but shares this machine's CLI.
	// The mock accepts old keys after lock, so check the actual command log.
	const child = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", `
		import { bind, makeCtx } from "${new URL("./helpers.mjs", import.meta.url)}";
		import aiVault from "${new URL("../packages/pi-ai-vault/src/index.ts", import.meta.url)}";
		const host = bind(aiVault, false);
		const { ctx } = makeCtx();
		const result = await host.tool("bw_list", {}, ctx);
		if (result.isError) throw new Error("child could not list");
		await host.fire("session_shutdown", { reason: "quit" }, ctx);
	`], { encoding: "utf8", timeout: 30000 });
	assert.equal(child.status, 0, child.stderr);
	assert.equal(globalLocks(), 0, "another process exiting revoked the shared key");
	assert.equal(passwordPrompts(dir), prompts + 1, "another process could not reuse the key");

	// /new locks the binding: it drops its own key ...
	await b.fire("session_switch", { reason: "new" }, ctx.ctx);
	assert.match(bwAudit(), /lock session=\S+ reason=session-new/, "/new did not lock the binding");
	// ... and only its own key. The sealed one serves every other session too.
	assert.ok(existsSync(SEALED), "/new deleted the sealed key");
	assert.equal(globalLocks(), 0, "/new revoked the shared key");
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
	assert.ok(!existsSync(SEALED), "/bw lock left the sealed key behind");
	await list(b, ctx);
	assert.equal(passwordPrompts(dir), prompts + 2, "after /bw lock the password is asked again");
});

test("an idle lock drops the binding's key and leaves the sealed one", async () => {
	assert.ok(existsSync(SEALED), "the sealed key of the earlier unlock");
	const st = newBwState();
	st.key = "GOOD_SESSION";
	const host = { setInterval: () => ({ clear() {} }) };

	const locks = globalLocks();
	await lock(st, "auto-idle", host);
	assert.equal(globalLocks(), locks, "idle timeout revoked the shared key");
	assert.equal(st.key, undefined, "the idle lock kept the binding's key");
	assert.ok(existsSync(SEALED), "an idle lock deleted the machine-wide sealed key");

	// What `/bw lock` passes: only that takes the sealed copy.
	st.key = "GOOD_SESSION";
	await lock(st, "user", host, { explicit: true });
	assert.ok(!existsSync(SEALED), "an explicit lock left the sealed key behind");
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

test("concurrent bindings share one prompt and verify the saved key independently", async () => {
	await settingsCli().run(["bw-session", "clear"]);
	const prompts = passwordPrompts(dir);
	await Promise.all([list(bind(aiVault, true)), list(bind(aiVault, false))]);
	assert.equal(passwordPrompts(dir) - prompts, 1);
});

test("a rejected key drops injected values and cached metadata before prompting", async () => {
	await settingsCli().run(["bw-session", "clear"]);
	const st = newBwState();
	const host = { askMasterPassword: async () => "testmaster" };
	await ensureUnlocked(st, host);
	await settingsCli().run(["bw-session", "clear"]);
	st.key = "STALE_SESSION";
	st.verifiedAt = 0;
	st.injected.set("EXAMPLE", { value: "dummy" });
	st.cache = { at: Date.now(), items: [] };
	let cleared = false;
	await assert.rejects(ensureUnlocked(st, {
		onLock: async () => { cleared = true; },
		askMasterPassword: async () => {
			assert.ok(cleared);
			assert.equal(st.injected.size, 0);
			assert.equal(st.cache, undefined);
			throw new Error("prompt cancelled");
		},
	}), /prompt cancelled/);
	assert.equal(st.key, undefined);
});

test("persistence failures are visible without disclosing CLI diagnostics", async (t) => {
	const cli = settingsCli();
	await cli.run(["bw-session", "clear"]);
	const run = cli.run.bind(cli);
	let fail = "put";
	t.mock.method(cli, "run", async (args, opts) => {
		if (args[0] === "bw-session" && args[1] === fail) throw new Error("PRIVATE_DIAGNOSTIC");
		return run(args, opts);
	});
	const b = bind(aiVault, true);
	const ctx = await list(b);
	assert.equal(existsSync(SEALED), false);
	assert.ok(ctx.notes.some(n => n.type === "warning"));
	assert.match(bwAudit(), /save-failed/);
	fail = "clear";
	await run(["bw-session", "put"], { stdin: "GOOD_SESSION" });
	await b.commands.get("bw").handler("lock", ctx.ctx);
	assert.equal(ctx.last().type, "error");
	assert.equal(existsSync(SEALED), true);
	assert.match(bwAudit(), /clear-failed/);
	assert.doesNotMatch(JSON.stringify(ctx.notes) + bwAudit(), /PRIVATE_DIAGNOSTIC/);
});

test("an explicit lock finishes after a pending save and leaves no reusable key", { timeout: 15000 }, async (t) => {
	const cli = settingsCli();
	await cli.run(["bw-session", "clear"]);
	const run = cli.run.bind(cli);
	const started = Promise.withResolvers();
	const resume = Promise.withResolvers();
	t.mock.method(cli, "run", async (args, opts) => {
		if (args[0] === "bw-session" && args[1] === "put") {
			started.resolve();
			await resume.promise;
			// Model an already dispatched write which cannot be cancelled.
			return run(args, { stdin: opts.stdin });
		}
		return run(args, opts);
	});
	const st = newBwState();
	const host = { askMasterPassword: async () => "testmaster" };
	const unlocking = assert.rejects(ensureUnlocked(st, host), /cancel/i);
	await started.promise;
	const locking = lock(st, "user", host, { explicit: true });
	resume.resolve();
	await Promise.all([locking, unlocking]);
	assert.equal(st.key, undefined);
	assert.equal(existsSync(SEALED), false);
});

test("a second process waits for the first password prompt, then reuses its key", { timeout: 30000 }, async () => {
	await settingsCli().run(["bw-session", "clear"]);
	const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", `
		import { ensureUnlocked, newBwState } from "@xiaolikt/ai-vault-sdk/bw-core";
		await ensureUnlocked(newBwState(), {
			async askMasterPassword() {
				process.stdout.write("prompting\\n");
				for await (const _ of process.stdin) {}
				return "testmaster";
			},
		});
	`], { timeout: 20000 });
	const finished = new Promise(resolve => child.once("close", resolve));
	let stderr = "";
	child.stderr.on("data", chunk => { stderr += chunk; });
	try {
		const ready = await child.stdout[Symbol.asyncIterator]().next();
		assert.equal(ready.value?.toString().trim(), "prompting", stderr);
		// While the other process owns the lock, a cancelled waiter must not
		// reach its own password window or interfere with the first prompt.
		let prompts = 0;
		const host = { askMasterPassword: async () => { prompts++; return "testmaster"; } };
		await assert.rejects(ensureUnlocked(newBwState(), host, AbortSignal.timeout(350)), /abort|cancel|timeout/i);
		assert.equal(prompts, 0);
		const st = newBwState();
		const waiting = ensureUnlocked(st, host);
		child.stdin.end();
		await waiting;
		assert.equal(await finished, 0, stderr);
		assert.equal(prompts, 0);
		await lock(st, "session-quit", host);
	} finally {
		child.stdin.end();
		await finished;
	}
});

test("expired local authorization cannot use a cached or rechecked key", async () => {
	const st = newBwState();
	const host = { askMasterPassword: async () => "testmaster" };
	await ensureUnlocked(st, host);
	const before = readFileSync(join(dir, "bw.log"), "utf8");
	const revoked = { current: () => false };
	for (const age of [Date.now(), 0]) {
		st.verifiedAt = age;
		for (const read of [pullBitwardenItems, queryBitwarden, lookupBitwardenItem]) {
			await assert.rejects(read(st, host, "example", undefined, revoked), /cancel/i);
		}
	}
	assert.equal(readFileSync(join(dir, "bw.log"), "utf8"), before, "a revoked caller reached bw");
	await lock(st, "session-quit", host);
});

test("cancelling a queued binding or a follower returns before the open dialog closes", async () => {
	await settingsCli().run(["bw-session", "clear"]);
	const st = newBwState();
	const ready = Promise.withResolvers();
	const answer = Promise.withResolvers();
	const host = { askMasterPassword: async () => { ready.resolve(); return answer.promise; } };
	const first = ensureUnlocked(st, host);
	await ready.promise;
	const cancel = new AbortController();
	const waits = [st, newBwState()].map(state =>
		assert.rejects(ensureUnlocked(state, host, cancel.signal), /cancel|abort/i));
	cancel.abort();
	let timer;
	try {
		await Promise.race([Promise.all(waits), new Promise((_, reject) => {
			timer = setTimeout(() => reject(new Error("cancel blocked behind dialog")), 1000);
		})]);
	} finally {
		clearTimeout(timer);
		answer.resolve("testmaster");
		await first;
		await lock(st, "session-quit", host);
	}
});

test("the first caller can leave without cancelling another caller's prompt", async () => {
	await settingsCli().run(["bw-session", "clear"]);
	const st = newBwState();
	const ready = Promise.withResolvers();
	const answer = Promise.withResolvers();
	let prompts = 0;
	const host = { askMasterPassword: async signal => {
		prompts++;
		ready.resolve();
		signal.addEventListener("abort", () => answer.reject(new Error("dialog cancelled")), { once: true });
		return answer.promise;
	} };
	const cancel = new AbortController();
	const first = assert.rejects(ensureUnlocked(st, host, cancel.signal,
		{ signal: cancel.signal, current: () => !cancel.signal.aborted }), /cancel|abort/i);
	await ready.promise;
	const next = ensureUnlocked(st, host);
	cancel.abort();
	answer.resolve("testmaster");
	await Promise.all([first, next]);
	assert.equal(prompts, 1);
	assert.ok(existsSync(SEALED));
	await lock(st, "session-quit", host);
});

test("simultaneous stale key checks share one cleanup and one refresh", async () => {
	const st = newBwState();
	let drops = 0;
	let prompts = 0;
	const host = { askMasterPassword: async () => { prompts++; return "testmaster"; }, onLock: async () => { drops++; } };
	await ensureUnlocked(st, host);
	await settingsCli().run(["bw-session", "clear"]);
	prompts = 0;
	st.key = "STALE_SESSION";
	st.verifiedAt = 0;
	const keys = await Promise.all([ensureUnlocked(st, host), ensureUnlocked(st, host)]);
	assert.ok(keys.every(key => key === st.key));
	assert.equal(drops, 1);
	assert.equal(prompts, 1);
	await lock(st, "session-quit", host);
});

test("a revoked import waiting on a valid caller cannot read any items", async () => {
	await settingsCli().run(["bw-session", "clear"]);
	const st = newBwState();
	const ready = Promise.withResolvers();
	const answer = Promise.withResolvers();
	const host = { askMasterPassword: async () => { ready.resolve(); return answer.promise; } };
	let valid = true;
	const read = assert.rejects(pullBitwardenItems(st, host, undefined, undefined, { current: () => valid }), /cancel/i);
	await ready.promise;
	const next = ensureUnlocked(st, host);
	const offset = readFileSync(join(dir, "bw.log"), "utf8").length;
	valid = false;
	answer.resolve("testmaster");
	await Promise.all([read, next]);
	assert.doesNotMatch(readFileSync(join(dir, "bw.log"), "utf8").slice(offset), /list items|get item/);
	await lock(st, "session-quit", host);
});

test("the last cancellation dismisses the dialog and a later request can retry", { timeout: 15000 }, async () => {
	await settingsCli().run(["bw-session", "clear"]);
	const st = newBwState();
	const ready = Promise.withResolvers();
	let dismissed = false;
	const host = { askMasterPassword: signal => new Promise((_, reject) => {
		ready.resolve();
		signal.addEventListener("abort", () => {
			dismissed = true;
			reject(new Error("dialog cancelled"));
		}, { once: true });
	}) };
	const cancel = new AbortController();
	const pending = assert.rejects(ensureUnlocked(st, host, undefined,
		{ signal: cancel.signal, current: () => true }), /cancel/i);
	await ready.promise;
	cancel.abort();
	await pending;
	assert.ok(dismissed);
	assert.equal(st.key, undefined);
	assert.ok(!existsSync(SEALED));
	await ensureUnlocked(st, { askMasterPassword: async () => "testmaster" });
	await lock(st, "session-quit", host);
});

test("a remaining caller retries the sealed read if its original authorization expires", async t => {
	const cli = settingsCli();
	await cli.run(["bw-session", "put"], { stdin: "GOOD_SESSION" });
	const read = cli.json.bind(cli);
	const ready = Promise.withResolvers();
	const resume = Promise.withResolvers();
	let gets = 0;
	t.mock.method(cli, "json", async (args, opts) => {
		if (args[0] === "bw-session" && args[1] === "get" && ++gets === 1) {
			ready.resolve();
			await resume.promise;
		}
		return read(args, opts);
	});
	const st = newBwState();
	const host = { askMasterPassword: async () => assert.fail("unnecessary prompt") };
	const cancel = new AbortController();
	const leaving = assert.rejects(ensureUnlocked(st, host, cancel.signal,
		{ current: () => !cancel.signal.aborted }), /cancel/i);
	await ready.promise;
	const remaining = ensureUnlocked(st, host);
	cancel.abort();
	resume.resolve();
	await Promise.all([leaving, remaining]);
	assert.equal(gets, 2);
	await lock(st, "session-quit", host);
});

test("native Bitwarden guard shares the old lock and cancels a waiting host on EOF", { timeout: 15000 }, async () => {
	const { once } = await import("node:events");
	const bin = process.env.AI_VAULT_BIN;
	const legacyDir = join(process.env.AI_VAULT_DIR, ".bw-coordination");
	const legacy = spawn(bin, ["prompt-lock"], { env: { ...process.env, AI_VAULT_DIR: legacyDir } });
	try {
		const ready = once(legacy.stdout, "data");
		assert.match(String((await ready)[0]), /^ready\r?\n$/);
		const waiter = spawn(bin, ["bw-session-lock"]);
		let output = "";
		waiter.stdout.on("data", chunk => { output += chunk; });
		const done = once(waiter, "close");
		waiter.stdin.end();
		assert.equal((await done)[0], 0);
		assert.equal(output, "");
	} finally {
		const closed = once(legacy, "close");
		legacy.stdin.end();
		await closed;
	}
});

test("cancellation during a write keeps the native guard until completion", { timeout: 15000 }, async () => {
	const probe = (dir) => spawnSync(process.env.AI_VAULT_BIN, ["prompt-lock"], {
		env: { ...process.env, AI_VAULT_DIR: dir }, input: "", timeout: 3000,
	}).status;
	const dir = process.env.AI_VAULT_DIR;
	const legacyDir = join(dir, ".bw-coordination");
	const controller = new AbortController();
	const result = await settingsCli().withBitwardenLock(async () => {
		controller.abort();
		assert.equal(probe(dir), 0, "the local vault prompt stays independent");
		assert.equal(probe(legacyDir), 1, "legacy hosts cannot race a pending write");
		return "saved";
	}, controller.signal);
	assert.equal(result, "saved");
	assert.equal(probe(legacyDir), 0);
});

test("a second SDK host can cancel while the first still holds the Bitwarden guard", { timeout: 10000 }, async () => {
	const { VaultCli } = await import("@xiaolikt/ai-vault-sdk/cli");
	const peer = new VaultCli();
	let ran = false;
	await settingsCli().withBitwardenLock(async () => {
		const controller = new AbortController();
		const pending = peer.withBitwardenLock(async () => { ran = true; }, controller.signal);
		const timer = setTimeout(() => controller.abort(), 150);
		try {
			await assert.rejects(pending, { name: "AbortError" });
		} finally {
			clearTimeout(timer);
		}
	});
	assert.equal(ran, false);
	assert.equal(await peer.withBitwardenLock(async () => "ok"), "ok");
});

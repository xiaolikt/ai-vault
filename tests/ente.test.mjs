import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, setSetting, textOf, useMocks } from "./helpers.mjs";
const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
/** The extension's one HostSecret, as env for a CLI call made on its behalf. */
const hostSecretFor = () => settingsCli().host.value;

const dir = useMocks();
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
cleanUpOnExit(dir);

// The settings live inside the store now, so changing one needs an
// initialised store — the same throwaway one the vault tests use.
before(async () => {
	answers.master(dir, "correct horse battery", "correct horse battery");
	const boot = bind(aiVault, true);
	await boot.cmd("init", makeCtx().ctx);
});

const enteLog = () => {
	try {
		return readFileSync(join(dir, "ente.log"), "utf8");
	} catch {
		return "";
	}
};
const codePrompts = () => dialogTrace(dir).split("\n").filter((line) => line.includes("Ente Auth")).length;

test("ente_list returns metadata and never touches a code", async () => {
	const b = bind(aiVault, true);
	const result = await b.tool("ente_list", {}, makeCtx().ctx);
	assert.equal(result.isError, undefined);
	const items = JSON.parse(textOf(result));
	assert.deepEqual(items.map((i) => i.name), ["GitHub", "Cloudflare", "Steam"]);
	assert.equal(items[0].otp, undefined, "listing must not leak a code");
	assert.equal(/auth code view/.test(enteLog()), false, "listing must not run a code view");
});

test("ente_code asks a window naming the entry, then returns the code", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const before = codePrompts();
	answers.questions(dir, "y");
	const result = await b.tool("ente_code", { name: "github" }, ctx);
	const body = JSON.parse(textOf(result));
	assert.equal(result.details.via ?? body.via, "ente");
	assert.equal(body.code, "00420731", "leading zeroes survive");
	assert.match(dialogTrace(dir), /GitHub/);
	assert.equal(codePrompts(), before + 1);
});

test("ente.confirm=false reads without a window; turning it on restores the window", async () => {
	const off = setSetting("ente.confirm", "false");
	assert.equal(off.status, 0, off.stderr);
	const b = bind(aiVault, true);
	const before = codePrompts();
	const result = await b.tool("ente_code", { name: "github" }, makeCtx().ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(codePrompts(), before, "ente.confirm=false still opened the code window");

	const on = setSetting("ente.confirm", "true");
	assert.equal(on.status, 0, on.stderr);
	answers.questions(dir, "y");
	await b.tool("ente_code", { name: "github" }, makeCtx().ctx);
	assert.equal(codePrompts(), before + 1, "turning confirmation back on did not restore the window");
});

test("ente_code denial is reported and not retried", async () => {
	const b = bind(aiVault, true);
	answers.questions(dir, "n");
	const result = await b.tool("ente_code", { name: "Cloudflare" }, makeCtx().ctx);
	assert.equal(result.isError, true);
	assert.equal(result.details.denied, true);
	assert.match(textOf(result), /do not retry/);
});

test("ente_code reports the candidates when the name matches more than one", async () => {
	const b = bind(aiVault, true);
	answers.questions(dir, "y");
	const result = await b.tool("ente_code", { name: "example.com" }, makeCtx().ctx);
	// "example.com" is part of two account names, so no single entry is chosen.
	assert.equal(result.isError, true);
	assert.match(textOf(result), /no single Ente entry matches/);
	assert.match(textOf(result), /Cloudflare/);
});

test("ente tools say what to do when the CLI has no account", async () => {
	writeFileSync(join(dir, "unauthenticated"), "");
	writeFileSync(join(dir, "no-cache"), "");
	const b = bind(aiVault, true);
	const result = await b.tool("ente_list", {}, makeCtx().ctx);
	assert.equal(result.isError, true, textOf(result));
	assert.match(textOf(result), /ente account login|no account/i);
	rmSync(join(dir, "unauthenticated"), { force: true });
	rmSync(join(dir, "no-cache"), { force: true });
});

test("a secrets audit line exists for allow and deny, without the code", async () => {
	const log = readFileSync(join(process.env.HOME, ".bw", "pi-extension", "audit.log"), "utf8");
	assert.match(log, /ente\.code session=\S+ allow item="GitHub"/);
	assert.match(log, /ente\.code session=\S+ deny item="Cloudflare"/);
	assert.equal(log.includes("00420731"), false, "the audit log must not carry the code");
});

test("a failed sync falls back to the offline cache", async () => {
	writeFileSync(join(dir, "list-fails-once"), "");
	const b = bind(aiVault, true);
	const result = await b.tool("ente_list", {}, makeCtx().ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(JSON.parse(textOf(result)).length, 3);
});

const enteEnv = () => {
	try {
		return readFileSync(join(dir, "ente.env"), "utf8").trim();
	} catch {
		return "";
	}
};

test("time mode without a saved key passes no vault key", async () => {
	const bin = process.env.AI_VAULT_BIN;
	assert.equal(setSetting("ente.unlock", "time").status, 0);
	spawnSync(bin, ["ente-session", "clear"], { env: process.env });
	const b = bind(aiVault, true);
	await b.tool("ente_list", {}, makeCtx().ctx);
	assert.match(enteEnv(), /^key=$/m);
});

test("/vault ente-key seals the dialog input without printing it", async () => {
	const b = bind(aiVault, true);
	const { ctx, notes, last } = makeCtx();
	answers.master(dir, "correct horse battery");
	answers.entryPassword(dir, "synthetic-ente-key");
	await b.cmd("ente-key", ctx);
	assert.equal(last().type, "info");
	assert.doesNotMatch(JSON.stringify(notes), /synthetic-ente-key/);
	await b.tool("ente_list", {}, ctx);
	assert.match(enteEnv(), /^key=synthetic-ente-key$/m);
});

test("a fresh binding uses the sealed Ente key in every mode", async () => {
	const bin = process.env.AI_VAULT_BIN;
	const set = setSetting("ente.unlock", "never");
	assert.equal(set.status, 0, set.stderr);
	// Make a host unlock that the tokenless put can borrow.
	answers.master(dir, "correct horse battery");
	await bind(aiVault, true).cmd("unlock", makeCtx().ctx);
	const put = spawnSync(bin, ["ente-session", "put"], {
		input: "MY_SECRET_VAULT_KEY",
		env: { ...process.env, AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: hostSecretFor() },
		encoding: "utf8",
	});
	assert.equal(put.status, 0, put.stderr);
	assert.equal(setSetting("vault.unlock", "every").status, 0);
	try {
		const result = await bind(aiVault, true).tool("ente_list", {}, makeCtx({ hasUI: false }).ctx);
		assert.equal(result.isError, undefined, textOf(result));
		assert.match(enteEnv(), /^key=MY_SECRET_VAULT_KEY$/m);
	} finally {
		assert.equal(setSetting("vault.unlock", "time").status, 0);
	}
});

test("an inherited ENTE_CLI_VAULT_KEY is not trusted in time mode", async () => {
	const bin = process.env.AI_VAULT_BIN;
	assert.equal(setSetting("ente.unlock", "time").status, 0);
	spawnSync(bin, ["ente-session", "clear"], { env: process.env });
	const previous = process.env.ENTE_CLI_VAULT_KEY;
	process.env.ENTE_CLI_VAULT_KEY = "LEAKED_FROM_SHELL";
	try {
		const b = bind(aiVault, true);
		await b.tool("ente_list", {}, makeCtx().ctx);
		assert.match(enteEnv(), /^key=$/m, "the shell-exported key must not reach ente");
	} finally {
		if (previous === undefined) delete process.env.ENTE_CLI_VAULT_KEY;
		else process.env.ENTE_CLI_VAULT_KEY = previous;
	}
});

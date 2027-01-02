import { before, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, makeCtx, passwordPrompts, saveDrafts, setSetting, unlockToken, useMocks } from "./helpers.mjs";

const dir = useMocks();
delete process.env.AI_VAULT_BW_ENTRY;
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
cleanUpOnExit(dir);
const sealed = join(process.env.AI_VAULT_DIR, "bitwarden.session.json");
const calls = () => Number(readFileSync(join(dir, "unlocks"), "utf8"));
const cli = (args, input, env) => spawnSync(process.env.AI_VAULT_BIN, [...args, "--json"], {
	input, env: { ...process.env, ...env }, encoding: "utf8", timeout: 10000,
});
const clear = () => assert.equal(cli(["bw-session", "clear"]).status, 0);
const unlock = (args = [], input, env) => {
	const res = cli(["bw-unlock", ...args], input, env);
	assert.doesNotMatch(res.stdout + res.stderr, /testmaster|GOOD_SESSION|bad-test-password/);
	return res;
};

before(() => {
	assert.equal(cli(["init", "--password-stdin"], "correct horse battery\n").status, 0);
	assert.equal(setSetting("vault.unlock", "never").status, 0);
});

test("no saved login: manual input is used once, then the session is reused", () => {
	const manual = unlock(["--bw-password-stdin"], "testmaster\n");
	assert.equal(manual.status, 0, manual.stderr);
	assert.equal(JSON.parse(manual.stdout).via, "manual");
	assert.equal(calls(), 1);
	assert.equal(JSON.parse(cli(["list"]).stdout).count, 0);
	assert.equal(JSON.parse(unlock().stdout).via, "session");
	assert.equal(calls(), 1);
	assert.doesNotMatch(readFileSync(sealed, "utf8"), /testmaster|GOOD_SESSION/);
});

test("missing UI, no login and rejected input do not create sessions", () => {
	clear();
	const before = calls();
	assert.equal(unlock().status, 3);
	assert.match(unlock([], undefined, { OMP_VAULT_BW_MOCK_UNAUTH: "1" }).stderr, /bw login/);
	assert.equal(calls(), before);
	assert.equal(unlock(["--bw-password-stdin"], "bad-test-password\n").status, 1);
	assert.equal(calls(), before + 1);
	assert.equal(existsSync(sealed), false);
});

test("CLI asks in the desktop dialog for a missing entry", { skip: process.platform !== "linux" }, () => {
	answers.master(dir, "testmaster");
	const res = unlock([], undefined, { AI_VAULT_NO_UI: "0" });
	assert.equal(res.status, 0, res.stderr);
	assert.equal(JSON.parse(res.stdout).via, "manual");
	clear();
});

test("cancelling manual entry never starts bw unlock", async () => {
	const { ctx, last } = makeCtx();
	const before = calls();
	answers.master(dir, "");
	await bind(aiVault).commands.get("bw").handler("unlock", ctx);
	assert.equal(last().type, "error");
	assert.equal(calls(), before);
	assert.equal(existsSync(sealed), false);
});

test("Pi prompts without a saved login, then uses only the exact local login on explicit unlock", async () => {
	const b = bind(aiVault);
	const { ctx, last, notes } = makeCtx();
	const bw = command => b.commands.get("bw").handler(command, ctx);
	answers.master(dir, "testmaster");
	const before = passwordPrompts(dir);
	await bw("unlock");
	assert.equal(last().message, "Bitwarden: unlocked");
	assert.equal(passwordPrompts(dir), before + 1);
	await bw("lock");
	assert.equal(saveDrafts([{ name: "bw-cli", type: "login", password: "testmaster" }]).status, 0);
	await bw("unlock");
	assert.equal(last().message, "Bitwarden: unlocked");
	assert.equal(passwordPrompts(dir), before + 1);
	assert.doesNotMatch(JSON.stringify(notes), /testmaster|GOOD_SESSION/);
	await bw("lock");
	assert.equal(existsSync(sealed), false);
});

test("native unlock respects read denial and approval does not grant future reads", { skip: process.platform !== "linux" }, () => {
	assert.equal(setSetting("vault.unlock", "time").status, 0);
	assert.equal(setSetting("vault.confirm", "true").status, 0);
	const token = unlockToken();
	assert.ok(token);
	const before = calls();
	// Zenity exits 1 for both denial and display failure; the native probe checks the Wayland endpoint.
	writeFileSync(join(process.env.XDG_RUNTIME_DIR, "wayland-mock"), "");
	const env = { AI_VAULT_NO_UI: "0", AI_VAULT_TOKEN: token, WAYLAND_DISPLAY: "wayland-mock" };
	answers.questions(dir, "n");
	const denied = unlock([], undefined, env);
	assert.equal(denied.status, 4, denied.stderr);
	assert.equal(calls(), before);
	answers.questions(dir, "y");
	const approved = unlock([], undefined, env);
	assert.equal(approved.status, 0, approved.stderr);
	assert.equal(JSON.parse(approved.stdout).via, "entry");
	assert.equal(calls(), before + 1);
	assert.deepEqual(JSON.parse(cli(["status"], undefined, env).stdout).grants, {});
	clear();
	assert.equal(setSetting("vault.unlock", "never").status, 0);
});

test("the native command selects the local login and Pi reuses the sealed result", async () => {
	const saved = unlock();
	assert.equal(saved.status, 0, saved.stderr);
	assert.equal(JSON.parse(saved.stdout).via, "entry");
	const before = calls();
	const b = bind(aiVault, false);
	const { ctx, last } = makeCtx();
	await b.commands.get("bw").handler("unlock", ctx);
	assert.equal(last().message, "Bitwarden: unlocked");
	assert.equal(calls(), before);
	await b.commands.get("bw").handler("lock", ctx);
	assert.equal(existsSync(sealed), false);
	assert.equal(unlock(["--entry", "bw"]).status, 3);
	assert.doesNotMatch(readFileSync(join(dir, "bw.log"), "utf8"), /testmaster|GOOD_SESSION/);
	assert.doesNotMatch(readFileSync(join(process.env.AI_VAULT_DIR, "audit.log"), "utf8"), /testmaster|GOOD_SESSION/);
});

test("denied local authorization does not retry by prompting for a different password", async () => {
	assert.equal(setSetting("vault.unlock", "time").status, 0);
	assert.equal(setSetting("vault.confirm", "true").status, 0);
	const b = bind(aiVault);
	const { ctx, last } = makeCtx();
	answers.master(dir, "correct horse battery");
	await b.cmd("unlock", ctx);
	const before = calls();
	const prompts = passwordPrompts(dir);
	answers.questions(dir, "n");
	await b.commands.get("bw").handler("unlock", ctx);
	assert.equal(last().type, "error");
	assert.equal(passwordPrompts(dir), prompts);
	assert.equal(calls(), before);
	assert.equal(existsSync(sealed), false);
});

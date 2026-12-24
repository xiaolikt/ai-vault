import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, setSetting, useMocks } from "./helpers.mjs";

const dir = useMocks();
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
cleanUpOnExit(dir);

const PW = "correct horse battery";
const SECRET = "fill-secret-value-42";
const questions = () => dialogTrace(dir).split("\n").filter((line) => line.startsWith("--question")).length;
const audit = () => readFileSync(join(process.env.HOME, ".bw", "pi-extension", "audit.log"), "utf8");

before(async () => {
	const boot = bind(aiVault, true);
	answers.master(dir, PW, PW);
	await boot.cmd("init", makeCtx().ctx);
	// Turn on the per-read window so these tests exercise the relayed approval, not just the unlock.
	const on = setSetting("vault.confirm", "true");
	assert.equal(on.status, 0, on.stderr);
});

async function addLogin() {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	answers.entries(dir, "lisa");
	answers.entryPassword(dir, SECRET);
	await b.cmd("add SiteLogin", ctx);
}

test("omp: the browser secret source resolves a local entry and never reveals it", async () => {
	await addLogin();
	const b = bind(aiVault, true);
	assert.equal(b.secretSources.has("ai-vault"), true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	answers.questions(dir, "y");
	const before = questions();
	const value = await b.resolveSecret(
		"ai-vault",
		{
			name: "SiteLogin",
			field: "password",
			reason: "log in for the test",
			tab: "login",
			url: "https://example.test/signin?token=abc",
			selector: "#password",
		},
		ctx,
	);
	assert.equal(value, SECRET);
	assert.equal(questions(), before + 1);
	const trace = dialogTrace(dir);
	assert.match(trace, /ai-vault · fill in browser/);
	assert.match(trace, /Entry: SiteLogin/);
	assert.match(trace, /Field: #password/);
	assert.doesNotMatch(trace, new RegExp(SECRET));
	const log = audit();
	assert.match(log, /fill .*item="SiteLogin"/);
	assert.match(log, /origin=https:\/\/example\.test/);
	assert.doesNotMatch(log, new RegExp(SECRET));
	assert.doesNotMatch(log, /token=abc/);
});

test("omp: a denied browser fill rejects without revealing a value", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	answers.questions(dir, "n");
	await assert.rejects(
		() => b.resolveSecret("ai-vault", { name: "SiteLogin", reason: "denied test" }, ctx),
		(error) => {
			assert.match(error.message, /denied|cancel/i);
			assert.doesNotMatch(error.message, new RegExp(SECRET));
			return true;
		},
	);
});

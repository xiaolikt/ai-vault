import { before, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, setSetting, textOf, useMocks } from "./helpers.mjs";

const dir = useMocks();
cleanUpOnExit(dir);
const { default: vault } = await import("../packages/pi-ai-vault/src/index.ts");
const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
const cli = settingsCli();
const binding = bind(vault, true);
const ctx = makeCtx().ctx;
const first = "  canary-A=+%中文  ";
const second = "canary-B-secret";
const canary = /canary-[AB]/;
const call = async (tool, params) => {
	const result = await binding.tool(tool, params, ctx);
	assert.doesNotMatch(JSON.stringify(result), canary);
	return result;
};
before(async () => {
	answers.master(dir, "correct horse battery", "correct horse battery");
	await binding.cmd("init", ctx);
	assert.equal(setSetting("vault.unlock", "never").status, 0);
});

test("vault_add supplies a login password through stdin for creates and updates", async t => {
	const run = cli.run.bind(cli);
	const argsSeen = [];
	t.mock.method(cli, "run", async (args, opts) => {
		if (args[0] === "add") {
			assert.doesNotMatch(JSON.stringify([args, opts.env]), canary);
			argsSeen.push(args);
		}
		return run(args, opts);
	});
	const name = "AgentLogin";
	for (const password of [first, second]) {
		answers.questions(dir, "y");
		const saved = await call("vault_add", { name, username: "alice", password });
		assert.equal(saved.isError, undefined, textOf(saved));
		const item = await cli.json(["get", name]);
		assert.equal(item.password, password);
		assert.equal(item.data.password, password);
	}
	answers.questions(dir, "n");
	const denied = await call("vault_add", { name, password: first });
	assert.equal(denied.isError, true);
	assert.equal((await cli.json(["get", name])).password, second);
	answers.questions(dir, "y");
	const metadata = await call("vault_add", { name, notes: "updated notes" });
	assert.equal(metadata.isError, undefined, textOf(metadata));
	assert.equal((await cli.json(["get", name])).password, second);
	assert.ok(argsSeen.some(args => args.includes("--secrets-stdin")));
	assert.doesNotMatch(dialogTrace(dir), canary);
	assert.doesNotMatch(dialogTrace(dir), /AgentLogin · password/);
	assert.doesNotMatch(readFileSync(join(process.env.AI_VAULT_DIR, "audit.log"), "utf8"), canary);
});

test("direct login password cannot be empty, conflicting or applied to a card", async () => {
	for (const args of [{ password: "" }, { type: "card", password: first }, { password: first, fields: { Password: second } }]) {
		const result = await call("vault_add", { name: "Rejected", ...args });
		assert.equal(result.isError, true, textOf(result));
	}
	const refused = await call("bw_create", { name: "Conflicting", password: first, secrets: ["password"] });
	assert.equal(refused.isError, true);
	assert.doesNotMatch(dialogTrace(dir), canary);
});

test("bw_create and bw_edit accept an available password without a password window", async () => {
	const name = "RemoteDirect";
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const created = await call("bw_create", { name, username: "alice", password: first });
	assert.equal(created.isError, undefined, textOf(created));
	const stored = () => {
		const line = readFileSync(join(dir, "bw-items.tsv"), "utf8").split("\n").find(s => s.startsWith(created.details.id + "\t"));
		return JSON.parse(Buffer.from(line.split("\t")[1], "base64").toString());
	};
	assert.equal(stored().login.password, first);
	answers.questions(dir, "n");
	const denied = await call("bw_edit", { item: name, password: second });
	assert.equal(denied.isError, true);
	assert.equal(stored().login.password, first);
	answers.questions(dir, "y");
	const edited = await call("bw_edit", { item: name, password: second });
	assert.equal(edited.isError, undefined, textOf(edited));
	assert.equal(stored().login.password, second);
	assert.doesNotMatch(dialogTrace(dir), /RemoteDirect · password|canary-[AB]/);
	assert.doesNotMatch(readFileSync(join(dir, "bw.log"), "utf8"), canary);
	assert.doesNotMatch(readFileSync(join(process.env.HOME, ".bw", "pi-extension", "audit.log"), "utf8"), canary);
});

test("add --password-stdin rotates an existing login and preserves its metadata", () => {
	const run = (args, input) => spawnSync(process.env.AI_VAULT_BIN, [...args, "--json"], { input, encoding: "utf8" });
	const name = "RotateFromStdin";
	for (const password of [first, second]) {
		const saved = run(["add", "--name", name, "--password-stdin", "--yes", ...(password === first ? ["--username", "alice"] : [])], password + "\n");
		assert.equal(saved.status, 0, saved.stderr);
		assert.doesNotMatch(saved.stdout + saved.stderr, canary);
		const item = JSON.parse(run(["get", name]).stdout);
		assert.equal(item.username, "alice");
		assert.equal(item.password, password);
	}
});

test("JSON stdin preserves multiline passwords and rejects invalid input without disclosure", async () => {
	const name = "Multiline";
	const password = first + "\n" + second + "\r\n";
	answers.questions(dir, "y");
	const result = await call("vault_add", { name, password });
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal((await cli.json(["get", name])).password, password);
	for (const input of [first, JSON.stringify({ username: first }), JSON.stringify({ password: "" }), JSON.stringify({ password: [second] })]) {
		const bad = spawnSync(process.env.AI_VAULT_BIN, ["add", "--name", name, "--secrets-stdin", "--yes", "--json"], { input, encoding: "utf8" });
		assert.equal(bad.status, 2);
		assert.doesNotMatch(bad.stdout + bad.stderr, canary);
	}
	assert.equal((await cli.json(["get", name])).password, password);
});

import { test, before } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, setSetting, textOf, useMocks } from "./helpers.mjs";

const dir = useMocks();
const { default: vault } = await import("../packages/pi-ai-vault/src/index.ts");
const { approvalDecision } = await import("@xiaolikt/ai-vault-sdk/settings");
cleanUpOnExit(dir);
const pw = "correct horse battery";
const id = "aaaa1111-1111-4111-8111-111111111111";
const questions = () => dialogTrace(dir).split("\n").filter(line => line.startsWith("--question")).length;
const cli = (...args) => spawnSync(process.env.AI_VAULT_BIN, [...args, "--json"], { encoding: "utf8" });
const change = (key, value) => {
	const run = setSetting(key, value);
	assert.equal(run.status, 0, run.stderr);
};
const audit = () => readFileSync(join(process.env.HOME, ".bw", "pi-extension", "audit.log"), "utf8");

before(async () => {
	answers.master(dir, pw, pw);
	await bind(vault, true).cmd("init", makeCtx().ctx);
	change("vault.unlock", "never");
	assert.equal(JSON.parse(cli("settings").stdout).bitwarden.import, "never");
});

test("a live never session cannot silently grant new privileges", () => {
	for (const [key, value] of [
		["bitwarden.allowIds", id], ["bitwarden.confirmCreate", "false"], ["bitwarden.confirmEdit", "false"],
		["vault.confirmCreate", "false"], ["vault.confirmEdit", "false"], ["bitwarden.import", "always"],
		["vault.hours", "200"], ["bitwarden.hours", "200"], ["ente.hours", "200"],
	]) {
		assert.equal(cli("settings", key, value).status, 3, key);
	}
	for (const bad of ["*", "TestService", `${id},`, `${id},*`]) {
		assert.notEqual(cli("settings", "bitwarden.allowIds", bad).status, 0);
	}
	const s = JSON.parse(cli("settings").stdout);
	assert.deepEqual(s.bitwarden.allowIds, []);
	assert.ok(s.vault.confirmCreate && s.vault.confirmEdit && s.bitwarden.confirmCreate && s.bitwarden.confirmEdit);
});

test("only the resolved ID skips direct-use confirmation; revoke without a password", async () => {
	change("bitwarden.allowIds", `${id.toUpperCase()},${id}`);
	assert.deepEqual(JSON.parse(cli("settings").stdout).bitwarden.allowIds, [id]);
	const b = bind(vault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	const before = questions();
	const result = await b.tool("bw_run", { item: "TestService", command: "true" }, ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(questions(), before);
	answers.questions(dir, "n");
	await assert.rejects(b.tool("bw_run", { item: "OtherService", command: "true" }, ctx), /declined/i);
	assert.equal(questions(), before + 1);
	for (const action of ["delete", "reveal", "import", "export"]) {
		assert.deepEqual(await approvalDecision(action, undefined, id), { effect: "ask", rule: "mandatory" });
	}
	assert.equal(cli("settings", "bitwarden.allowIds", "none").status, 0);
	answers.questions(dir, "n");
	await assert.rejects(b.tool("bw_run", { item: "TestService", command: "true" }, ctx), /declined/i);
	assert.equal(questions(), before + 2);
	assert.match(audit(), /action=run decision=allow rule=bitwarden.allowIds/);
	assert.match(audit(), /action=run decision=ask rule=bitwarden.confirm/);
	assert.doesNotMatch(audit(), /supersecret-value-123/);
});

test("local create and edit are independent; replacing the type still asks", () => {
	const note = ["add", "--name", "LocalNote", "--type", "note", "--notes", "text"];
	change("vault.confirmCreate", "false");
	assert.equal(cli(...note).status, 0);
	assert.equal(cli(...note).status, 3);
	change("vault.confirmEdit", "false");
	assert.equal(cli(...note).status, 0);
	assert.equal(cli("add", "--name", "LocalNote", "--type", "identity").status, 3);
});

test("Bitwarden create and edit policies do not authorize deletion", async () => {
	const b = bind(vault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	const before = questions();
	change("bitwarden.confirmCreate", "false");
	const saved = await b.tool("bw_create", { name: "PolicyNote", type: "note", notes: "first" }, ctx);
	assert.equal(saved.isError, undefined, textOf(saved));
	assert.equal(questions(), before);
	answers.questions(dir, "n");
	const edit = () => b.tool("bw_edit", { item: "PolicyNote", notes: "second" }, ctx);
	assert.equal((await edit()).isError, true);
	assert.equal(questions(), before + 1);
	change("bitwarden.confirmEdit", "false");
	const result = await edit();
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(questions(), before + 1);
	answers.questions(dir, "n");
	await assert.rejects(b.tool("bw_delete", { item: "PolicyNote" }, ctx), /declined/i);
	assert.equal(questions(), before + 2);
	assert.match(audit(), /action=delete decision=ask rule=mandatory/);
});

test("all unlocks never, confirms off: only explicit import=ask opens a question", async () => {
	for (const provider of ["bitwarden", "ente"]) {
		change(`${provider}.unlock`, "never");
		change(`${provider}.confirm`, "false");
	}
	const b = bind(vault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	for (const mode of ["ask", "never"]) {
		change("bitwarden.import", mode);
		answers.questions(dir, "n");
		const before = questions();
		const result = await b.tool("vault_get", { name: "TestService" }, ctx);
		assert.equal(result.details.via, "bitwarden-meta");
		assert.equal(questions() - before, mode === "ask" ? 1 : 0);
	}
	assert.match(audit(), /action=fallback decision=metadata rule=bitwarden.import=never/);
});

test("missing policy never silently writes or uses secrets", async () => {
	const original = process.env.AI_VAULT_DIR;
	process.env.AI_VAULT_DIR = join(dir, "uninitialized");
	try {
		for (const action of ["run", "inject", "clipboard", "create", "edit", "ente.code", "fallback"]) {
			assert.deepEqual(await approvalDecision(action, undefined, id), {
				effect: action === "fallback" ? "metadata" : "ask", rule: "settings-unavailable",
			});
		}
	} finally {
		process.env.AI_VAULT_DIR = original;
	}
});

test("native decisions match the previous SDK and expose only the decision", async t => {
	const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
	const { CliError, EXIT } = await import("@xiaolikt/ai-vault-sdk/cli");
	const client = settingsCli();
	const original = client.run.bind(client);
	let legacy = false;
	const calls = [];
	t.mock.method(client, "run", async (args, opts) => {
		calls.push(args[0]);
		if (legacy && args[0] === "approval") {
			throw new CliError(EXIT.usage, undefined, "unsupported", "error: unrecognized subcommand 'approval'");
		}
		return original(args, opts);
	});
	const check = async (action, item, effect, rule) => {
		const expected = { effect, rule };
		const direct = cli("approval", action, ...(item ? ["--item-id", item] : []));
		assert.equal(direct.status, 0, direct.stderr);
		assert.deepEqual(JSON.parse(direct.stdout), expected);
		calls.length = 0;
		legacy = false;
		assert.deepEqual(await approvalDecision(action, undefined, item), expected);
		assert.deepEqual(calls, ["approval"]);
		legacy = true;
		assert.deepEqual(await approvalDecision(action, undefined, item), expected);
	};
	change("bitwarden.allowIds", id);
	change("bitwarden.confirm", "true");
	for (const action of ["fill", "run", "inject", "clipboard"]) {
		await check(action, id.toUpperCase(), "allow", "bitwarden.allowIds");
		await check(action, "TestService", "ask", "bitwarden.confirm");
		await check(action, undefined, "ask", "bitwarden.confirm");
	}
	change("bitwarden.confirm", "false");
	await check("run", id, "allow", "bitwarden.confirm");
	for (const action of ["delete", "reveal", "import", "export"]) {
		await check(action, id, "ask", "mandatory");
	}
	for (const [action, rule] of [["create", "bitwarden.confirmCreate"], ["edit", "bitwarden.confirmEdit"], ["ente.code", "ente.confirm"]]) {
		change(rule, "true");
		await check(action, id, "ask", rule);
		change(rule, "false");
		await check(action, id, "allow", rule);
	}
	for (const [mode, effect] of [["always", "allow"], ["ask", "ask"], ["never", "metadata"]]) {
		change("bitwarden.import", mode);
		await check("fallback", id, effect, "bitwarden.import=" + mode);
	}
	assert.equal(cli("approval", "unknown").status, 2);
});

test("denied or malformed native decisions never fall back to permissive settings", async t => {
	const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
	const { CliError, EXIT } = await import("@xiaolikt/ai-vault-sdk/cli");
	const calls = [];
	t.mock.method(settingsCli(), "json", async args => {
		calls.push(args[0]);
		if (args[1] === "run") throw new CliError(EXIT.denied, undefined, "denied", "denied");
		if (args[1] === "delete") return { effect: "allow", rule: "bitwarden.confirm" };
		return { effect: "allow" };
	});
	assert.deepEqual(await approvalDecision("run"), { effect: "ask", rule: "settings-unavailable" });
	assert.deepEqual(await approvalDecision("fallback"), { effect: "metadata", rule: "settings-unavailable" });
	assert.deepEqual(await approvalDecision("delete"), { effect: "ask", rule: "mandatory" });
	assert.deepEqual(calls, ["approval", "approval", "approval"]);
});

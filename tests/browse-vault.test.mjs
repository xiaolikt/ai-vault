import assert from "node:assert/strict";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, saveDrafts, setSetting, textOf, useMocks } from "./helpers.mjs";

const dir = useMocks();
cleanUpOnExit(dir);
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
const { validTarget } = await import("../packages/pi-ai-vault/src/browse.ts");
const target = { name: "Demo", tab: 123, ref: "e2", origin: "https://example.org" };
const PW = "correct horse battery";
const dummy = "demo-'\"`$-密码";

test("Browse target rejects non-origins, insecure hosts and unexpected refs", () => {
	for (const origin of ["http://example.org", "https://example.org/", "https://user@example.org", "file:///", "null"]) {
		assert.equal(validTarget({ ...target, origin }), false);
	}
	assert.equal(validTarget({ ...target, ref: "f1a5" }), false);
	assert.equal(validTarget({ ...target, origin: "http://127.0.0.1:1234" }), true);
});

test("vault_fill: approval, stdin only, origin and field checks, no raw CLI output", { skip: process.platform === "win32" }, async () => {
	const called = join(dir, "browse.called");
	process.env.AI_VAULT_BROWSE_BIN = join(dir, "browse");
	writeFileSync(process.env.AI_VAULT_BROWSE_BIN, `#!/usr/bin/env node
require('node:fs').writeFileSync(${JSON.stringify(called)}, 'called');
const assert = require('node:assert/strict');
assert.deepEqual(process.argv.slice(2), ['execute', '--tab', '123', '--file', '-']);
assert.equal(process.env.VAULT_SECRET, undefined);
const source = require('node:fs').readFileSync(0, 'utf8');
const mode = process.env.TEST_MODE;
const expected = mode === 'bw' ? 'supersecret-value-123' : ${JSON.stringify(dummy)};
const site = 'https://example.org';
const page = { url: () => mode === 'redirect' ? site + '.invalid/' : site + '/login' };
const browse = { eval({ref, expression, arg}) {
	assert.equal(ref, 'e2');
	assert.equal(arg.password, expected);
	if (mode === 'error') { console.error(source); process.exit(1); }
	const win = {};
	class Input {
		type = mode === 'text' ? 'text' : 'password';
		isConnected = true;
		matches() { return false; }
		checkVisibility() { return true; }
		dispatchEvent() {}
	}
	const input = new Input();
	const fn = require('node:vm').runInNewContext('(' + expression + ')', {
		window: win, top: mode === 'frame' ? {} : win, HTMLInputElement: Input, Event,
		location: { origin: mode === 'race' ? 'https://other.example.org' : site }
	});
	const result = fn(input, arg);
	assert.equal(input.value, ['ok','bw'].includes(mode) ? expected : undefined);
	return result;
}};
require('node:vm').runInNewContext('(async () => {' + source + '})()', { page, browse }).then(status => {
	console.log('tab: 123\\n\\n' + status);
	console.log(source);
});
`, { mode: 0o700 });
	const b = bind(aiVault, false);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW, PW);
	await b.cmd("init", ctx);
	assert.equal(saveDrafts([
		{ name: target.name, type: "login", password: dummy, uris: [target.origin + "/login"] },
		{ name: "Unbound", type: "login", password: dummy },
	]).status, 0);
	assert.equal(setSetting("vault.confirm", "true").status, 0);
	answers.master(dir, PW);
	answers.questions(dir, "n");
	const denied = await b.tool("vault_fill", target, ctx);
	assert.equal(denied.details.denied, true);
	assert.match(dialogTrace(dir), /example\.org/);
	answers.questions(dir, "y", "y", "n");
	const mismatch = await b.tool("vault_fill", { ...target, origin: "https://example.org.invalid" }, ctx);
	assert.match(textOf(mismatch), /saved URI/);
	const unbound = await b.tool("vault_fill", { ...target, name: "Unbound" }, ctx);
	assert.match(textOf(unbound), /not approved/);
	assert.equal(existsSync(called), false);
	for (const [mode, message] of Object.entries({
		ok: /Password filled/, redirect: /origin mismatch/, race: /origin mismatch/, frame: /iframe/,
		text: /editable password field/, error: /Browse failed/,
	})) {
		process.env.TEST_MODE = mode;
		const r = await b.tool("vault_fill", target, ctx);
		assert.equal(r.details.ok, mode === "ok", mode + textOf(r));
		assert.match(textOf(r), message, mode);
		assert.doesNotMatch(JSON.stringify(r), /demo-|browse\.eval/);
	}
	rmSync(called);
	process.env.TEST_MODE = "bw";
	answers.master(dir, "testmaster");
	answers.questions(dir, "y", "y");
	const bw = await b.tool("vault_fill", { ...target, name: "TestService", source: "bitwarden" }, ctx);
	assert.equal(bw.details.ok, true, textOf(bw));
	assert.doesNotMatch(JSON.stringify(bw) + dialogTrace(dir), /supersecret-value|demo-|browse\.eval/);
	assert.equal(existsSync(called), true);
});

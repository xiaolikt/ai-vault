import { test, before } from "node:test";
import assert from "node:assert/strict";
import { answers, bind, cleanUpOnExit, makeCtx, saveDrafts, setSetting, useMocks } from "./helpers.mjs";

const dir = useMocks();
cleanUpOnExit(dir);
const { default: vault } = await import("../packages/pi-ai-vault/src/index.ts");
const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
const { newBwState, lock, pullBitwardenItems, queryBitwarden } = await import("@xiaolikt/ai-vault-sdk/bw-core");
const { exportLocalEntries, importProviderEntries } = await import("@xiaolikt/ai-vault-sdk/transfer");
const auth = { current: () => true };
const cli = settingsCli();
const host = {
	askMasterPassword: async () => "testmaster",
	setInterval: () => ({ clear() {} }),
	confirm: async () => true,
};
const name = "ExportTest";
const save = notes => {
	const result = saveDrafts([{ name, type: "login", password: "test-only-pw", notes }]);
	assert.equal(result.status, 0, result.stderr);
};

before(async () => {
	answers.master(dir, "correct horse battery", "correct horse battery");
	await bind(vault, true).cmd("init", makeCtx().ctx);
	assert.equal(setSetting("vault.unlock", "never").status, 0);
	save("first");
});

test("denied export reads only metadata", async t => {
	const commands = [];
	const run = cli.run.bind(cli);
	t.mock.method(cli, "run", (args, opts) => {
		commands.push(args[0]);
		return run(args, opts);
	});
	const result = await exportLocalEntries(auth, newBwState(), { ...host, confirm: async () => false }, { names: [name] });
	assert.equal(result.denied, true);
	assert.deepEqual(commands, ["list", "approval"]);
});

test("a local edit during preview cannot be exported using the stale approval", async () => {
	const result = await exportLocalEntries(auth, newBwState(), {
		...host, confirm: async () => { save("changed"); return true; },
	}, { names: [name] });
	assert.equal(result.failed, 1);
	assert.match(result.items[0].error, /changed after preview/);
});

test("linking an exported revision never overwrites a later edit", async () => {
	const item = await cli.json(["get", name]);
	save("newer");
	const stdin = JSON.stringify({ id: item.id, updatedAt: item.updatedAt, bitwardenId: "test-id" });
	await assert.rejects(cli.json(["link-bitwarden", "--yes"], { stdin }), /changed during export/);
	const current = await cli.json(["get", name]);
	assert.equal(current.notes, "newer");
	assert.equal(current.source, undefined);
});

test("live import stays within the approved IDs and rejects changed previews", async () => {
	const bw = newBwState();
	const meta = await queryBitwarden(bw, host, "TestService");
	assert.equal(meta.length, 1);
	const drafts = await pullBitwardenItems(bw, host, undefined, undefined, auth, meta);
	assert.deepEqual(drafts.map(d => d.source.id), [meta[0].id]);
	await assert.rejects(pullBitwardenItems(bw, host, undefined, undefined, auth,
		[{ ...meta[0], name: "changed" }]), /changed after preview/);
	const result = await importProviderEntries(auth, bw, host, "TestService");
	assert.equal(result.count, 1);
	assert.doesNotMatch(JSON.stringify(result), /supersecret-value/);
	await lock(bw, "test");
});

test("locking Bitwarden during import confirmation cancels before the local save", async () => {
	const bw = newBwState();
	await assert.rejects(importProviderEntries(auth, bw, {
		...host, confirm: async () => { await lock(bw, "test"); return true; },
	}, "OtherService"), /session changed/);
	const { items } = await cli.json(["list"]);
	assert.equal(items.some(item => item.name === "OtherService"), false);
});

test("a failed link reports the remote write and never retries with an older save path", async t => {
	save("before export");
	const run = cli.run.bind(cli);
	const calls = [];
	t.mock.method(cli, "run", (args, opts) => {
		calls.push(args[0]);
		if (args[0] === "link-bitwarden") {
			assert.doesNotMatch(opts.stdin, /test-only-pw/);
			save("edited during write");
		}
		return run(args, opts);
	});
	const bw = newBwState();
	const result = await exportLocalEntries(auth, bw, host, { names: [name] });
	assert.equal(result.created, 1);
	assert.match(result.items[0].warning, /avoid duplicates/);
	assert.equal(calls.includes("save"), false);
	assert.equal((await cli.json(["get", name])).notes, "edited during write");
	await lock(bw, "test");
});

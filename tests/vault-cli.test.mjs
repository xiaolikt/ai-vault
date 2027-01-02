import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, mockBin, runtimeEnv, saveDrafts, setSetting, subCtx, textOf, useFakeCli, useMocks } from "./helpers.mjs";

// The extension is only a client: these drive the real ai-vault binary (built
// by `npm test`) plus the mock zenity, with a throwaway store.
const dir = useMocks();
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
cleanUpOnExit(dir);

const PW = "correct horse battery";
const STORE = join(process.env.AI_VAULT_DIR, "store.json");
const prompts = (prefix) => dialogTrace(dir).split("\n").filter((line) => line.startsWith(prefix)).length;
const masterPrompts = () => prompts("--password");

before(async () => {
	const boot = bind(aiVault, true);
	answers.master(dir, PW, PW);
	await boot.cmd("init", makeCtx().ctx);
	assert.ok(existsSync(STORE), "init created the shared store");
	// The per-read window is off by default (the unlock is the approval). These
	// tests are about the window itself: grant, denial, the signed relay — so
	// it is turned on for this store, the way a user would.
	const on = setSetting("vault.confirm", "true");
	assert.equal(on.status, 0, on.stderr);
});

after(() => answers.deny(dir, false));

/** Add GitHub through the human command: unlock, allow, type a username and password. */
async function addGitHub(b, ctx) {
	answers.master(dir, PW);
	answers.entries(dir, "octo");
	answers.entryPassword(dir, "pw-one");
	await b.cmd("add GitHub", ctx);
}

test("one machine-wide store, reported by /vault status", async () => {
	const b = bind(aiVault, true);
	const { ctx, notes } = makeCtx();
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	await b.cmd("status", ctx);
	assert.match(notes.at(-1).message, /state: unlocked/);
	assert.match(notes.at(-1).message, new RegExp(process.env.AI_VAULT_DIR.replace(/[.\\/]/g, "\\$&")));
});

test("bitwarden.confirm=false skips the direct Allow window; turning it on restores it", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);

	const off = setSetting("bitwarden.confirm", "false", { password: PW });
	assert.equal(off.status, 0, off.stderr);
	answers.master(dir, "testmaster");
	const before = prompts("--question");
	const ran = await b.tool("bw_run", { item: "TestService", command: "true" }, ctx);
	assert.equal(ran.isError, undefined, textOf(ran));
	assert.equal(prompts("--question"), before, "bitwarden.confirm=false still opened Allow");

	const on = setSetting("bitwarden.confirm", "true", { password: PW });
	assert.equal(on.status, 0, on.stderr);
	answers.deny(dir, false);
	await b.tool("bw_run", { item: "TestService", command: "true" }, ctx);
	assert.equal(prompts("--question"), before + 1, "turning confirmation back on did not restore Allow");
	await b.cmd("lock", ctx);
});

test("add stores an entry without a password in the tool call", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	await addGitHub(b, ctx);

	answers.master(dir, PW);
	const listed = await b.tool("vault_list", {}, ctx);
	assert.equal(listed.isError, undefined);
	assert.deepEqual(
		JSON.parse(textOf(listed)).map((i) => i.name),
		["GitHub"],
	);
	// The entry password only ever existed inside a dialog answer.
	assert.doesNotMatch(JSON.stringify(listed.details ?? {}), /pw-one/);
});

/** What the mock bw was told to create or edit, in order: the command and the item JSON it was given. */
const bitwardenWrites = () =>
	existsSync(join(dir, "bw-created.jsonl"))
		? readFileSync(join(dir, "bw-created.jsonl"), "utf8").trim().split("\n").filter(Boolean).map((line) => {
				const { args, b64 } = JSON.parse(line);
				return { args, item: JSON.parse(Buffer.from(b64, "base64").toString("utf8")) };
			})
		: [];
const bitwardenLog = () => (existsSync(join(dir, "bw.log")) ? readFileSync(join(dir, "bw.log"), "utf8") : "");
const EEEE = "eeee5555-5555-4555-8555-555555555555";

test("bw_save creates the Bitwarden item once and links it: a second save finds it unchanged", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	answers.questions(dir, "y", "y");
	const before = prompts("--question");
	const first = await b.tool("bw_save", { name: "GitHub" }, ctx);
	assert.equal(first.isError, undefined, textOf(first));
	assert.equal(first.details.created, 1, textOf(first));
	const id = first.details.items[0].id;
	assert.match(textOf(first), /Created the Bitwarden item "GitHub"/);
	assert.doesNotMatch(JSON.stringify(first), /pw-one/, "the local password entered the tool result");

	const second = await b.tool("bw_save", { name: "GitHub" }, ctx);
	assert.equal(second.isError, undefined, textOf(second));
	assert.equal(second.details.unchanged, 1, textOf(second));
	// One window per call: the read the CLI wants confirmed is covered by it.
	assert.equal(prompts("--question"), before + 2, `one window per bw_save: ${dialogTrace(dir)}`);
	assert.match(bitwardenLog(), new RegExp(`get item ${id} --nointeraction`), "the linked item was not looked up");
	const writes = bitwardenWrites();
	assert.equal(writes.length, 1, "an unchanged entry was written again");
	assert.equal(writes[0].args, "create item --nointeraction");
	assert.equal(writes[0].item.name, "GitHub");
	assert.equal(writes[0].item.type, 1);
	assert.ok("username" in writes[0].item.login);
	assert.equal(writes[0].item.login.password, "pw-one");
	rmSync(join(dir, "passwords"), { force: true });
});
test("vault_get: metadata only, never the secret", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	const before = prompts("--question");
	const result = await b.tool("vault_get", { name: "GitHub" }, ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(result.details.via, "local");
	const body = JSON.parse(textOf(result));
	assert.equal(body.name, "GitHub");
	assert.equal(body.type, "login");
	assert.equal(body.via, "local");
	assert.doesNotMatch(textOf(result), /pw-one/);
	assert.equal(prompts("--question"), before, "reading metadata opens no window");
});

test("vault_run: a confirm window, then a grant reused without another window", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	const before = prompts("--question");
	const first = await b.tool("vault_run", { name: "GitHub", reason: "test", command: 'printf %s "$VAULT_SECRET"' }, ctx);
	assert.equal(first.isError, undefined, textOf(first));
	assert.equal(first.details.exit, 0);
	assert.match(textOf(first), /BW_SCRUBBED:VAULT_SECRET/);
	assert.doesNotMatch(textOf(first), /pw-one/);

	const second = await b.tool("vault_run", { name: "GitHub", command: 'test "$VAULT_SECRET" = pw-one && echo matched' }, ctx);
	assert.equal(second.isError, undefined, textOf(second));
	assert.match(textOf(second), /matched/);
	assert.equal(prompts("--question"), before + 1, "a live grant must not open a second window");
});

test("a denied window is reported and not retried", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	answers.deny(dir);
	const result = await b.tool("vault_run", { name: "GitHub", command: "true" }, ctx);
	assert.equal(result.isError, true);
	assert.equal(result.details.denied, true);
	assert.match(textOf(result), /do not retry/);
	answers.deny(dir, false);
});

test("a subagent has its own session: the parent's grant is not inherited", async () => {
	const parent = bind(aiVault, true);
	const sub = bind(aiVault, true);
	const pc = makeCtx().ctx;
	answers.master(dir, PW);
	await parent.tool("vault_run", { name: "GitHub", command: "true" }, pc);

	const before = prompts("--question");
	answers.master(dir, PW);
	const result = await sub.tool("vault_run", { name: "GitHub", command: 'test -n "$VAULT_SECRET" && echo sub-ok' }, subCtx().ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.match(textOf(result), /sub-ok/);
	assert.equal(prompts("--question"), before + 1, "the subagent needs its own approval");
});

test("/new drops the binding's own session and grants, not the machine-wide unlock", async () => {
	const a = bind(aiVault, true);
	const b = bind(aiVault, true);
	const ac = makeCtx({ sessionId: "11111111-0000-4000-8000-000000000001" }).ctx;
	const bc = makeCtx({ sessionId: "22222222-0000-4000-8000-000000000002" }).ctx;
	answers.master(dir, PW);
	await a.cmd("unlock", ac);
	answers.master(dir, PW);
	await b.cmd("unlock", bc);

	await a.fire("session_switch", { reason: "new" }, ac);

	answers.master(dir, PW);
	const before = masterPrompts();
	// `time` mode: the unlock is the machine's, so the switched binding picks
	// it back up without a password — only its own session and grants are gone.
	assert.equal((await a.tool("vault_list", {}, ac)).isError, undefined);
	assert.equal(masterPrompts(), before, "/new does not ask for the password again");

	const untouched = await b.tool("vault_list", {}, bc);
	assert.equal(untouched.isError, undefined);
	assert.equal(masterPrompts(), before, "the other binding keeps its token");
});

test("the extension owns its adopted session even when the shell exports a token", async () => {
	const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
	const cli = settingsCli();
	const original = await cli.open("unlock", ["--requester", "original", "--password-stdin"], { stdin: `${PW}\n` });
	const saved = process.env.AI_VAULT_TOKEN;
	try {
		process.env.AI_VAULT_TOKEN = original.token;
		const b = bind(aiVault, true);
		const { ctx, notes } = makeCtx();
		await b.cmd("unlock", ctx);
		await b.cmd("status", ctx);
		assert.match(notes.at(-1).message, /state: unlocked/);
		assert.doesNotMatch(notes.at(-1).message, /session: original/);
		await b.cmd("lock", ctx);
		const status = await cli.json(["status", "--token", original.token]);
		assert.equal(status.requester, "original");
	} finally {
		if (saved === undefined) delete process.env.AI_VAULT_TOKEN;
		else process.env.AI_VAULT_TOKEN = saved;
		await cli.run(["lock", "--token", original.token]);
	}
});

test("a missing entry names what is available", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	const result = await b.tool("vault_get", { name: "nope" }, ctx);
	assert.equal(result.isError, true);
	assert.match(textOf(result), /no such entry/);
	assert.match(textOf(result), /GitHub/);
});

test("a local miss falls back to Bitwarden: metadata only, no import", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	const before = prompts("--question");
	const result = await b.tool("vault_get", { name: "TestService" }, ctx);
	assert.equal(prompts("--question"), before, "the default does not offer an import");
	assert.equal(result.details.via, "bitwarden-meta");
	assert.match(textOf(result), /alice/);
	assert.match(textOf(result), /TestService/);
	assert.doesNotMatch(textOf(result), /supersecret-value-123|note-secret-abc|hf_sk-abc987xyz456/);

	answers.master(dir, PW);
	const listed = await b.tool("vault_list", {}, ctx);
	assert.equal(
		JSON.parse(textOf(listed)).some((i) => i.name === "TestService"),
		false,
		"metadata without import must not write the entry",
	);
});

test("a local miss can be imported from Bitwarden", async () => {
	assert.equal(setSetting("bitwarden.import", "ask").status, 0);
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const result = await b.tool("vault_get", { name: "TestService" }, ctx);
	assert.equal(result.details.via, "imported-from-bitwarden");
	assert.doesNotMatch(textOf(result), /supersecret-value-123/);

	answers.master(dir, PW);
	const listed = await b.tool("vault_list", {}, ctx);
	assert.equal(
		JSON.parse(textOf(listed)).some((i) => i.name === "TestService"),
		true,
		"the import must land in the local vault",
	);
});

test("bw_save updates the item an imported entry came from, keeping what only Bitwarden holds", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	// An entry imported from eeee… whose password and notes changed here since.
	const saved = saveDrafts([
		{
			name: "LinkedLogin",
			type: "login",
			username: "alice",
			password: "rotated-locally",
			uris: ["https://test.example.com"],
			notes: "new note",
			fields: [{ name: "API_KEY", value: "hf_sk-abc987xyz456", type: 1 }],
			source: { kind: "bitwarden", id: EEEE },
		},
	]);
	assert.equal(saved.status, 0, saved.stderr);
	const before = bitwardenWrites().length;
	answers.questions(dir, "y");
	const result = await b.tool("bw_save", { name: "LinkedLogin" }, ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(result.details.updated, 1);
	const [write] = bitwardenWrites().slice(before);
	assert.equal(write.args, `edit item ${EEEE} --nointeraction`);
	const item = write.item;
	assert.equal(item.id, EEEE);
	assert.equal(item.folderId, "folder-1", "the folder Bitwarden had was dropped");
	assert.equal(item.favorite, true);
	assert.equal(item.login.password, "rotated-locally", "the local copy is what is written");
	assert.notEqual(item.login.passwordRevisionDate, "2026-01-01T00:00:00Z", "a changed password gets a new revision date");
	assert.equal(item.login.uris[0].match, 1, "the URI match rule was dropped");
	assert.equal(item.notes, "new note");
	assert.deepEqual(item.fields, [{ name: "API_KEY", value: "hf_sk-abc987xyz456", type: 1 }]);
	assert.doesNotMatch(JSON.stringify(result), /rotated-locally|hf_sk-abc987xyz456/);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_save makes a new item when the one the entry points at is gone, and links that one", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	const saved = saveDrafts([
		{ name: "GhostLogin", type: "login", username: "bob", password: "ghost-pw", source: { kind: "bitwarden", id: "deadbeef-0000-4000-8000-000000000000" } },
	]);
	assert.equal(saved.status, 0, saved.stderr);
	answers.questions(dir, "y", "y");
	const first = await b.tool("bw_save", { name: "GhostLogin" }, ctx);
	assert.equal(first.isError, undefined, textOf(first));
	assert.equal(first.details.created, 1, textOf(first));
	const id = first.details.items[0].id;
	const again = await b.tool("bw_save", { name: "GhostLogin" }, ctx);
	assert.equal(again.isError, undefined, textOf(again));
	assert.equal(again.details.unchanged, 1, textOf(again));
	assert.match(bitwardenLog(), new RegExp(`get item ${id} --nointeraction`), "the second save did not use the new item");
	const ghostWrites = bitwardenWrites().filter((write) => write.item.name === "GhostLogin");
	assert.deepEqual(ghostWrites.map((write) => write.args), ["create item --nointeraction"], "a second item was made for the same entry");
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_save puts the item in a folder the user names; an unknown or ambiguous name writes nothing", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	answers.questions(dir, "y", "y", "y");
	const before = bitwardenWrites().length;
	const unknown = await b.tool("bw_save", { name: "GitHub", folder: "Nope" }, ctx);
	assert.equal(unknown.isError, true);
	assert.match(textOf(unknown), /no Bitwarden folder matches "Nope". folders: Clients, Personal/);
	const vague = await b.tool("bw_save", { name: "GitHub", folder: "l" }, ctx);
	assert.equal(vague.isError, true);
	assert.match(textOf(vague), /several Bitwarden folders match "l": Clients, Personal/);
	assert.equal(bitwardenWrites().length, before, "a bad folder name still wrote something");

	const moved = await b.tool("bw_save", { name: "GitHub", folder: "clients" }, ctx);
	assert.equal(moved.isError, undefined, textOf(moved));
	assert.equal(moved.details.updated, 1, textOf(moved));
	assert.equal(moved.details.folderId, "folder-1");
	assert.match(dialogTrace(dir), /Folder: clients/);
	const [write] = bitwardenWrites().slice(before);
	assert.equal(write.item.folderId, "folder-1");
	rmSync(join(dir, "passwords"), { force: true });
});

/** A local entry to delete the Bitwarden item of. The window before its read is answered "y". */
async function savedBitwardenItem(b, ctx, name) {
	answers.master(dir, PW);
	answers.entries(dir, "octo");
	answers.entryPassword(dir, "pw-one");
	await b.cmd(`add ${name}`, ctx);
	// bw_save unlocks Bitwarden on its first use: that window takes the Bitwarden password.
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const saved = await b.tool("bw_save", { name }, ctx);
	assert.equal(saved.isError, undefined, textOf(saved));
	return saved.details.items[0].id;
}
const bwDeletes = () =>
	bitwardenLog()
		.split("\n")
		.filter((line) => line.startsWith("delete item "));

test("bw_delete moves the item to Bitwarden's trash, naming what it resolved to", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const id = await savedBitwardenItem(b, ctx, "ToDelete");
	answers.questions(dir, "y");
	const before = prompts("--question");
	const result = await b.tool("bw_delete", { item: "ToDelete" }, ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(result.details.id, id);
	assert.equal(result.details.name, "ToDelete");
	assert.equal(result.details.permanent, false);
	assert.equal(prompts("--question"), before + 1, "exactly one window for the deletion");
	// The window names the item that was really matched, and says it is a trash.
	const window = dialogTrace(dir).split("\n").filter((line) => line.startsWith("--question")).at(-1);
	assert.match(window, /Bitwarden · delete item/);
	assert.match(window, /Item:   ToDelete⏎Field:  \(the whole item\)/);
	assert.match(window, /trash/i);
	assert.deepEqual(bwDeletes(), [`delete item ${id} --nointeraction`], "the id was deleted, and nothing else");
	// Gone from Bitwarden: a later lookup no longer finds it.
	answers.questions(dir, "y");
	const listed = await b.tool("bw_list", { search: "ToDelete" }, ctx);
	assert.equal(listed.isError, undefined, textOf(listed));
	assert.match(textOf(listed), /0 of 0 item\(s\) matching "ToDelete"/);
	assert.equal(listed.details?.length ?? 0, 0, "the listing no longer holds the deleted item");
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_delete permanent: true deletes for good and says so in the window", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const id = await savedBitwardenItem(b, ctx, "ToPurge");
	answers.questions(dir, "y");
	const result = await b.tool("bw_delete", { item: "ToPurge", permanent: true }, ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(result.details.permanent, true);
	assert.equal(bwDeletes().at(-1), `delete item ${id} --permanent --nointeraction`);
	const window = dialogTrace(dir).split("\n").filter((line) => line.startsWith("--question")).at(-1);
	assert.match(window, /Item:   ToPurge/);
	assert.match(window, /PERMANENT/i);
	assert.match(window, /cannot be undone/i);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_delete: a denial is final and bw delete never runs; nothing reads a secret", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const id = await savedBitwardenItem(b, ctx, "Kept");
	const deletesBefore = bwDeletes().length;
	const getsBefore = bitwardenLog().split("\n").filter((line) => line.startsWith("get item")).length;
	answers.deny(dir);
	await assert.rejects(b.tool("bw_delete", { item: "Kept" }, ctx), /declined the deletion/i);
	assert.equal(bwDeletes().length, deletesBefore, "a denied deletion must not reach bw");
	// Resolving the reference reads the listing only; no item body was fetched.
	assert.equal(bitwardenLog().split("\n").filter((line) => line.startsWith("get item")).length, getsBefore);
	// The denial is audited, without a value.
	assert.match(bitwardenLog(), /delete/);
	// Still there.
	answers.deny(dir, false);
	answers.questions(dir, "y");
	const listed = await b.tool("bw_list", { search: "Kept" }, ctx);
	assert.match(textOf(listed), /Kept/);
	assert.equal(id.startsWith("saved-item-"), true);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_delete opens its window even with bitwarden.confirm off", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	await savedBitwardenItem(b, ctx, "ToTrash");
	const off = setSetting("bitwarden.confirm", "false", { password: PW });
	assert.equal(off.status, 0, off.stderr);
	answers.questions(dir, "n");
	const before = prompts("--question");
	await assert.rejects(b.tool("bw_delete", { item: "ToTrash" }, ctx), /declined the deletion/i);
	assert.equal(prompts("--question"), before + 1, "a deletion asks whatever bitwarden.confirm says");
	// An unknown reference deletes nothing and opens no window.
	await assert.rejects(b.tool("bw_delete", { item: "no-such-item-here" }, ctx), /No Bitwarden item matches/);
	assert.equal(prompts("--question"), before + 1, "an unknown reference opens no window");
	const on = setSetting("bitwarden.confirm", "true", { password: PW });
	assert.equal(on.status, 0, on.stderr);
	rmSync(join(dir, "passwords"), { force: true });
});

/** One bw_create call: the Bitwarden password, a "y" for its window, then one typed value per secret window. */
async function createInBitwarden(b, ctx, params, passwords = ["typed-secret"]) {
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	// One line per secret window, in the order they open.
	writeFileSync(join(dir, "entry-passwords"), passwords.map((value) => `${value}\n`).join(""));
	return b.tool("bw_create", params, ctx);
}

/** What bw was asked to create, in order: the item JSON it was given on stdin. */
const bitwardenCreates = () =>
	bitwardenWrites()
		.filter((write) => write.args === "create item --nointeraction")
		.map((write) => write.item);

test("bw_create makes a Bitwarden item from the model's fields and the user's typed secret", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const before = prompts("--question");
	const result = await createInBitwarden(b, ctx, {
		name: "DirectLogin",
		type: "login",
		username: "octo",
		uri: "https://direct.example.com",
		notes: "made by bw_create",
	});
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(result.details.mode, "created");
	assert.match(textOf(result), /Created the Bitwarden login "DirectLogin"/);
	assert.equal(prompts("--question"), before + 1, "one window asks before the secrets are typed");
	// The window lists what will be saved, the password as dots.
	const window = dialogTrace(dir).split("\n").filter((line) => line.startsWith("--question")).at(-1);
	assert.match(window, /DirectLogin/);
	assert.match(window, /Username: octo/);
	assert.match(window, /password ••••/);
	assert.doesNotMatch(window, /typed-secret/);
	// One item, built as bw takes it; the secret went in on stdin. (Looked up
	// by name: the bw_save tests above have created items of their own.)
	const item = bitwardenCreates().find((entry) => entry.name === "DirectLogin");
	assert.ok(item, "the item was created");
	assert.equal(item.type, 1);
	assert.equal(item.login.username, "octo");
	assert.deepEqual(item.login.uris, [{ uri: "https://direct.example.com", match: null }]);
	assert.equal(item.notes, "made by bw_create");
	// The secret is in no argument line, no window text and no result.
	assert.doesNotMatch(bitwardenLog(), /typed-secret/);
	assert.doesNotMatch(dialogTrace(dir), /typed-secret/);
	assert.doesNotMatch(JSON.stringify(result), /typed-secret/);
	// Nothing was written to the local store.
	answers.master(dir, PW);
	const local = await b.tool("vault_list", {}, ctx);
	assert.doesNotMatch(textOf(local), /DirectLogin/);
	// A login is asked for its password only: TOTP is typed just when it is named.
	const asked = dialogTrace(dir)
		.split("\n")
		.filter((line) => line.startsWith("--password") && line.includes("DirectLogin"))
		.map((line) => (line.match(/DirectLogin · (\w+)/) ?? [])[1]);
	assert.deepEqual(asked, ["password"]);
	const withTotp = await createInBitwarden(b, ctx, { name: "WithTotp", secrets: ["totp"] }, ["typed-secret", "JBSWY3DPEHPK3PXP"]);
	assert.equal(withTotp.isError, undefined, textOf(withTotp));
	const made = bitwardenCreates().at(-1);
	assert.equal(made.login.totp, "JBSWY3DPEHPK3PXP");
	const askedTotp = dialogTrace(dir)
		.split("\n")
		.filter((line) => line.startsWith("--password") && line.includes("WithTotp"))
		.map((line) => (line.match(/WithTotp · (\w+)/) ?? [])[1]);
	assert.deepEqual(askedTotp, ["password", "totp"]);
	assert.doesNotMatch(dialogTrace(dir), /JBSWY3DPEHPK3PXP/);
	// Naming an optional secret the type does not have is refused before any window.
	const beforeBogus = prompts("--question");
	const bogus = await b.tool("bw_create", { name: "Bogus", secrets: ["privateKey"] }, ctx);
	assert.equal(bogus.isError, true);
	assert.match(textOf(bogus), /"privateKey" is not a secret field of a login/);
	assert.match(textOf(bogus), /optional secrets: totp/);
	assert.equal(prompts("--question"), beforeBogus, "a refused request opens no window");
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_create refuses a secret the model filled in, and stores nothing", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const before = prompts("--question");
	const createdBefore = bitwardenCreates().length;
	const logBefore = bitwardenLog().length;
	const result = await createInBitwarden(b, ctx, { name: "Slipped", fields: { password: "model-supplied" } });
	assert.equal(result.isError, true);
	assert.match(textOf(result), /"password" is a secret field/);
	assert.equal(prompts("--question"), before, "a refused call opens no window at all");
	assert.equal(bitwardenCreates().length, createdBefore, "nothing reached bw");
	assert.doesNotMatch(bitwardenLog().slice(logBefore), /model-supplied/);
	assert.doesNotMatch(dialogTrace(dir), /model-supplied/);
	// An unknown field is refused the same way, before any window.
	const unknown = await b.tool("bw_create", { name: "Slipped", fields: { notAField: "x" } }, ctx);
	assert.equal(unknown.isError, true);
	assert.match(textOf(unknown), /not a field of a login/);
	assert.equal(prompts("--question"), before);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_create: a name already in the vault is refused before any secret is typed", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const before = prompts("--question");
	const createdBefore = bitwardenCreates().length;
	const result = await createInBitwarden(b, ctx, { name: "TestService" });
	assert.equal(result.isError, true);
	assert.match(textOf(result), /already exists/);
	assert.match(textOf(result), /bw_save/);
	// The duplicate is caught at the window, so no secret window follows it.
	assert.equal(prompts("--question"), before + 1, "the window opened");
	assert.equal(dialogTrace(dir).includes("TestService · password"), false, "no window asked for a secret");
	assert.equal(bitwardenCreates().length, createdBefore, "a refused create must not reach bw");
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_create: a denied confirmation or a cancelled secret window creates nothing", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const createdBefore = bitwardenCreates().length;
	// Denied at the first window.
	answers.master(dir, "testmaster");
	answers.deny(dir);
	const denied = await b.tool("bw_create", { name: "DeniedOne" }, ctx);
	assert.equal(denied.isError, true);
	assert.equal(denied.details.denied, true);
	assert.match(textOf(denied), /do not retry/);
	assert.equal(bitwardenCreates().length, createdBefore, "a denied create must not reach bw");
	answers.deny(dir, false);
	// Allowed, then the password window is cancelled: still nothing.
	answers.questions(dir, "y");
	answers.entryPassword(dir, "");
	const cancelled = await b.tool("bw_create", { name: "CancelledOne" }, ctx);
	assert.equal(cancelled.isError, true);
	assert.match(textOf(cancelled), /Cancelled/);
	assert.equal(bitwardenCreates().length, createdBefore, "a create with no typed secret must not reach bw");
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_create: a note opens no secret window; a card asks for its code, and for its number only when named", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const createdBefore = bitwardenCreates().length;
	// A note has no secret of its own: confirmed, then written, with no password window.
	const pwBefore = dialogTrace(dir).split("\n").filter((line) => line.startsWith("--password")).length;
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const note = await b.tool("bw_create", { name: "PlainNote", type: "note", notes: "just a note" }, ctx);
	assert.equal(note.isError, undefined, textOf(note));
	assert.equal(note.details.mode, "created");
	assert.equal(bitwardenCreates().length, createdBefore + 1);
	assert.equal(dialogTrace(dir).split("\n").filter((line) => line.startsWith("--password") && line.includes("PlainNote")).length, 0);
	assert.equal(bitwardenCreates().at(-1).type, 2);
	assert.equal(bitwardenCreates().at(-1).notes, "just a note");
	// A card: its code is always typed; its number only when the request names it.
	// cardholderName and brand come from the model.
	writeFileSync(join(dir, "entry-passwords"), "123\n");
	const codeOnly = await b.tool(
		"bw_create",
		{ name: "Plastic", type: "card", fields: { cardholderName: "Li Jun", brand: "Visa" } },
		ctx,
	);
	assert.equal(codeOnly.isError, undefined, textOf(codeOnly));
	const made = bitwardenCreates().at(-1);
	assert.equal(made.type, 3);
	assert.equal(made.card.cardholderName, "Li Jun");
	assert.equal(made.card.brand, "Visa");
	assert.equal(made.card.code, "123");
	assert.equal("number" in made.card, false, "a number nobody typed is left out, not stored empty");
	const windowsFor = (name) =>
		dialogTrace(dir)
			.split("\n")
			.filter((line) => line.startsWith("--password") && line.includes(`${name} · `))
			.map((line) => (line.match(new RegExp(`${name} · (\\w+)`)) ?? [])[1]);
	assert.deepEqual(windowsFor("Plastic"), ["code"]);
	// Named, the number is asked for too: after the code.
	writeFileSync(join(dir, "entry-passwords"), "454\n4111111111111111\n");
	const both = await b.tool("bw_create", { name: "Plastic2", type: "card", secrets: ["number"] }, ctx);
	assert.equal(both.isError, undefined, textOf(both));
	assert.equal(bitwardenCreates().at(-1).card.number, "4111111111111111");
	assert.equal(bitwardenCreates().at(-1).card.code, "454");
	assert.deepEqual(windowsFor("Plastic2"), ["code", "number"]);
	// No typed value is in a window title, the log, or a result.
	assert.doesNotMatch(dialogTrace(dir), /4111111111111111|· 123|· 454/);
	assert.doesNotMatch(bitwardenLog(), /4111111111111111/);
	assert.doesNotMatch(JSON.stringify([codeOnly, both]), /4111111111111111|"123"|"454"/);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_create writes custom fields: text from the model, hidden ones typed by the user", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const createdBefore = bitwardenCreates().length;
	const before = prompts("--question");
	// The model's text fields, plus two the user types in a window, in the order named.
	// (The password window comes first: it is the login's own secret.)
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	writeFileSync(join(dir, "entry-passwords"), "typed-secret\nsk-live-abc123\nR3C0VERY\n");
	const result = await b.tool(
		"bw_create",
		{
			name: "WithFields",
			customFields: { Region: "eu-west-1", Plan: "Team", "Note only": undefined },
			customSecrets: ["API_KEY", "Recovery code"],
		},
		ctx,
	);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(prompts("--question"), before + 1, "one window for the whole item");
	const item = bitwardenCreates().slice(createdBefore).find((entry) => entry.name === "WithFields");
	assert.ok(item, "the item was created");
	// The window listed the text fields by value and the hidden ones as dots.
	const window = dialogTrace(dir).split("\n").filter((line) => line.startsWith("--question")).at(-1);
	assert.match(window, /Region eu-west-1/);
	assert.match(window, /Plan Team/);
	assert.match(window, /API_KEY ••••/);
	assert.match(window, /Recovery code ••••/);
	// Stored as Bitwarden keeps them: 0 text, 1 hidden; the empty-named-value field is an empty text field.
	const byName = Object.fromEntries(item.fields.map((field) => [field.name, field]));
	assert.deepEqual(byName.Region, { name: "Region", value: "eu-west-1", type: 0 });
	assert.deepEqual(byName.Plan, { name: "Plan", value: "Team", type: 0 });
	assert.deepEqual(byName["Note only"], { name: "Note only", value: "", type: 0 });
	assert.deepEqual(byName.API_KEY, { name: "API_KEY", value: "sk-live-abc123", type: 1 });
	assert.deepEqual(byName["Recovery code"], { name: "Recovery code", value: "R3C0VERY", type: 1 });
	// Three secret windows, in order: the password, then the hidden fields as named.
	const asked = dialogTrace(dir)
		.split("\n")
		.filter((line) => line.startsWith("--password") && line.includes("WithFields · "))
		.map((line) => (line.match(/WithFields · (.+?) --width/) ?? [])[1]);
	assert.deepEqual(asked, ["password", "API_KEY", "Recovery code"]);
	// No secret is in a window text, a bw argument line, or the result.
	assert.doesNotMatch(dialogTrace(dir), /sk-live-abc123|R3C0VERY|typed-secret/);
	assert.doesNotMatch(bitwardenLog(), /sk-live-abc123|R3C0VERY/);
	assert.doesNotMatch(JSON.stringify(result), /sk-live-abc123|R3C0VERY/);
	// What was written reads back as it was written: the import's view of the item.
	const { bitwardenItems } = await import("@xiaolikt/ai-vault-sdk/import-map");
	const [draft] = bitwardenItems([item]);
	assert.deepEqual(
		draft.fields.map((field) => [field.name, field.type]),
		[["Region", 0], ["Plan", 0], ["Note only", 0], ["API_KEY", 1], ["Recovery code", 1]],
	);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_create: a custom field given both ways, or without a name, is refused before any window", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const before = prompts("--question");
	const createdBefore = bitwardenCreates().length;
	const both = await b.tool(
		"bw_create",
		{ name: "Both", customFields: { API_KEY: "model-supplied" }, customSecrets: ["API_KEY"] },
		ctx,
	);
	assert.equal(both.isError, true);
	assert.match(textOf(both), /given both as text and as a secret/);
	assert.equal(prompts("--question"), before, "a refused request opens no window");
	assert.equal(bitwardenCreates().length, createdBefore, "nothing reached bw");
	// The case of a name does not make it a different field.
	const caseClash = await b.tool("bw_create", { name: "Case", customFields: { api_key: "x" }, customSecrets: ["API_KEY"] }, ctx);
	assert.equal(caseClash.isError, true);
	assert.match(textOf(caseClash), /given both as text and as a secret/);
	// Twice as text, an empty name, and an empty secret name are refusals too.
	for (const params of [
		{ customFields: { Region: "a", REGION: "b" } },
		{ customFields: { "   ": "x" } },
		{ customSecrets: [""] },
	]) {
		const refused = await b.tool("bw_create", { name: "Bad", ...params }, ctx);
		assert.equal(refused.isError, true, JSON.stringify(params));
	}
	assert.equal(prompts("--question"), before, "none of them opened a window");
	assert.equal(bitwardenCreates().length, createdBefore);
	// A model-supplied value never reached a window or bw.
	assert.doesNotMatch(dialogTrace(dir), /model-supplied/);
	rmSync(join(dir, "passwords"), { force: true });
});

/** An item made by bw_create with Bitwarden-only extras, as `bw get item` would hand it back: the mock's store plus a folder, a favourite, password history. */
async function editableItem(b, ctx, name) {
	writeFileSync(join(dir, "entry-passwords"), "first-pw\n");
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const created = await b.tool("bw_create", { name, username: "alice", uri: "https://one.example", customFields: { Region: "us" } }, ctx);
	assert.equal(created.isError, undefined, textOf(created));
	const id = created.details.id;
	// Give it what only Bitwarden keeps, the way a real item has it, so the edit can be seen to keep it.
	const file = join(dir, "bw-items.tsv");
	const line = readFileSync(file, "utf8").split("\n").find((l) => l.startsWith(`${id}\t`));
	const item = JSON.parse(Buffer.from(line.slice(line.indexOf("\t") + 1), "base64").toString("utf8"));
	Object.assign(item, { folderId: "folder-1", favorite: true, reprompt: 0 });
	item.login.passwordHistory = [{ password: "old", lastUsedDate: "2020-01-01T00:00:00Z" }];
	item.login.uris = [{ uri: "https://one.example", match: 1 }];
	writeFileSync(file, readFileSync(file, "utf8").replace(line, `${id}\t${Buffer.from(JSON.stringify(item)).toString("base64")}`));
	return id;
}
/** The item as the mock now holds it. */
const storedItem = (id) => {
	const file = join(dir, "bw-items.tsv");
	const line = readFileSync(file, "utf8").split("\n").find((l) => l.startsWith(`${id}\t`));
	return line ? JSON.parse(Buffer.from(line.slice(line.indexOf("\t") + 1), "base64").toString("utf8")) : undefined;
};
const bwEdits = () =>
	bitwardenWrites()
		.filter((write) => write.args.startsWith("edit item "))
		.map((write) => ({ args: write.args, item: write.item }));

test("bw_edit changes what is named and leaves the rest, with what only Bitwarden keeps", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const id = await editableItem(b, ctx, "Editable");
	const editsBefore = bwEdits().length;
	const before = prompts("--question");
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const result = await b.tool(
		"bw_edit",
		{ item: "Editable", notes: "now with notes", username: "bob", uri: ["https://one.example", "https://two.example"], customFields: { Region: "eu", Plan: "team" } },
		ctx,
	);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(result.details.id, id);
	assert.equal(result.details.changes, 5, textOf(result));
	assert.match(textOf(result), /Changed 5 fields on the Bitwarden item "Editable"/);
	assert.equal(prompts("--question"), before + 1, "one window lists the whole edit");
	const sent = bwEdits().at(-1).item;
	// What was named: set.
	assert.equal(sent.notes, "now with notes");
	assert.equal(sent.login.username, "bob");
	assert.deepEqual(sent.login.uris, [
		{ uri: "https://one.example", match: 1 }, // kept its match rule
		{ uri: "https://two.example", match: null },
	]);
	assert.deepEqual(sent.fields, [
		{ name: "Region", value: "eu", type: 0 },
		{ name: "Plan", value: "team", type: 0 },
	]);
	// What was not named: as it was.
	assert.equal(sent.login.password, "first-pw");
	assert.equal(sent.name, "Editable");
	assert.equal(sent.type, 1);
	// What only Bitwarden keeps: kept.
	assert.equal(sent.folderId, "folder-1");
	assert.equal(sent.favorite, true);
	assert.equal(sent.reprompt, 0);
	assert.deepEqual(sent.login.passwordHistory, [{ password: "old", lastUsedDate: "2020-01-01T00:00:00Z" }]);
	// The window showed before → after, and no secret.
	const window = dialogTrace(dir).split("\n").filter((line) => line.startsWith("--question")).at(-1);
	assert.match(window, /username:  alice  →  bob/);
	assert.match(window, /Region:  us  →  eu/);
	assert.match(window, /Plan:  \(none\)  →  team/);
	assert.doesNotMatch(window, /first-pw/);
	assert.equal(storedItem(id).login.username, "bob");
	assert.equal(bwEdits().length, editsBefore + 1);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_edit: an empty string clears, a new secret is typed, a name is renamed, a custom field is removed", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const id = await editableItem(b, ctx, "Clearable");
	answers.questions(dir, "y");
	writeFileSync(join(dir, "entry-passwords"), "second-pw\nJBSWY3DPEHPK3PXP\nR3C0VERY\n");
	const result = await b.tool(
		"bw_edit",
		{ item: "Clearable", name: "Renamed", username: "", secrets: ["password", "totp"], customFields: { Region: "" }, removeCustomFields: ["Region"] },
		ctx,
	);
	// Removing and clearing the same field is refused, before any window.
	assert.equal(result.isError, true);
	assert.match(textOf(result), /both removed and set/);
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	writeFileSync(join(dir, "entry-passwords"), "second-pw\nJBSWY3DPEHPK3PXP\nR3C0VERY\n");
	const ok = await b.tool(
		"bw_edit",
		{ item: "Clearable", name: "Renamed", username: "", secrets: ["password", "totp"], customFields: { Region: "" }, customSecrets: ["Recovery code"] },
		ctx,
	);
	assert.equal(ok.isError, undefined, textOf(ok));
	const sent = bwEdits().at(-1).item;
	assert.equal(sent.name, "Renamed");
	assert.equal(sent.login.username, "");
	assert.equal(sent.login.password, "second-pw");
	assert.equal(sent.login.totp, "JBSWY3DPEHPK3PXP");
	assert.deepEqual(sent.fields, [
		{ name: "Region", value: "", type: 0 },
		{ name: "Recovery code", value: "R3C0VERY", type: 1 },
	]);
	// The password's revision date moved: it changed.
	assert.notEqual(sent.login.passwordRevisionDate, "2020-01-01T00:00:00Z");
	// Three secret windows, in the order named, after the one that listed the edit.
	// (The label still names the item as it is: the rename is part of the same edit.)
	// (Only the edit's own windows count: the item's creation asked for a password too.)
	const typed = dialogTrace(dir)
		.split("\n")
		.filter((line) => line.startsWith("--password") && line.includes("new value") && line.includes("Clearable · "))
		.map((line) => (line.match(/Clearable · (.+?) --width/) ?? [])[1]);
	assert.deepEqual(typed, ["password", "totp", "Recovery code"]);
	// No typed secret is anywhere it should not be.
	assert.doesNotMatch(dialogTrace(dir), /second-pw|JBSWY3DPEHPK3PXP|R3C0VERY/);
	assert.doesNotMatch(bitwardenLog(), /second-pw|JBSWY3DPEHPK3PXP|R3C0VERY/);
	assert.doesNotMatch(JSON.stringify(ok), /second-pw|JBSWY3DPEHPK3PXP|R3C0VERY/);
	rmSync(join(dir, "passwords"), { force: true });
});

test("bw_edit: nothing to change, a denied window, or a secret given a value — nothing reaches bw", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const id = await editableItem(b, ctx, "Steady");
	const editsBefore = bwEdits().length;
	// The same values: refused without a window.
	const before = prompts("--question");
	const noOp = await b.tool("bw_edit", { item: "Steady", username: "alice", notes: "" }, ctx);
	assert.equal(noOp.isError, true);
	assert.match(textOf(noOp), /nothing to change/);
	assert.equal(prompts("--question"), before, "a no-op edit opens no window");
	// A secret given a value: refused before any window.
	const slipped = await b.tool("bw_edit", { item: "Steady", fields: { password: "model-supplied" } }, ctx);
	assert.equal(slipped.isError, true);
	assert.match(textOf(slipped), /"password" is a secret field/);
	assert.equal(prompts("--question"), before);
	// Denied at the window: the edit stops, and no secret window follows.
	answers.master(dir, "testmaster");
	answers.questions(dir, "n");
	const denied = await b.tool("bw_edit", { item: "Steady", username: "carol", secrets: ["password"] }, ctx);
	assert.equal(denied.isError, true);
	assert.equal(denied.details.denied, true);
	assert.match(textOf(denied), /do not retry/);
	assert.equal(prompts("--question"), before + 1, "exactly the one window");
	assert.equal(dialogTrace(dir).includes("new value — Steady · "), false, "the edit asked for no secret");
	assert.equal(bwEdits().length, editsBefore, "none of the three reached bw");
	assert.equal(storedItem(id).login.username, "alice");
	// A secret the type does not have is refused by name.
	const bogus = await b.tool("bw_edit", { item: "Steady", secrets: ["privateKey"] }, ctx);
	assert.equal(bogus.isError, true);
	assert.match(textOf(bogus), /"privateKey" is not a secret field of a login/);
	rmSync(join(dir, "passwords"), { force: true });
});

test("vault_export copies a batch with one window, links what it creates, and skips what has not changed", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, "testmaster");
	const saved = saveDrafts([
		{ name: "BulkAlpha", type: "login", username: "a", password: "bulk-alpha-pw" },
		{ name: "BulkBeta", type: "secureNote", notes: "bulk-beta-body" },
	]);
	assert.equal(saved.status, 0, saved.stderr);
	answers.questions(dir, "y");
	const windows = prompts("--question");
	const first = await b.tool("vault_export", { search: "bulk" }, ctx);
	assert.equal(first.isError, undefined, textOf(first));
	assert.equal(first.details.created, 2, textOf(first));
	assert.equal(prompts("--question"), windows + 1, `one window for the batch: ${dialogTrace(dir)}`);
	assert.match(dialogTrace(dir), /Copy 2 local entries to Bitwarden\?⏎• BulkAlpha  \(login\)  user:a⏎• BulkBeta  \(secureNote\)⏎/);
	const made = bitwardenWrites().filter((write) => /^Bulk/.test(write.item.name));
	assert.deepEqual(
		made.map((write) => [write.item.name, write.item.type]),
		[
			["BulkAlpha", 1],
			["BulkBeta", 2],
		],
	);
	assert.deepEqual(made[1].item.secureNote, {});
	assert.equal(made[1].item.notes, "bulk-beta-body");
	assert.doesNotMatch(JSON.stringify(first), /bulk-alpha-pw|bulk-beta-body/);

	let total = bitwardenWrites().length;
	answers.questions(dir, "y");
	const again = await b.tool("vault_export", { search: "bulk" }, ctx);
	assert.equal(again.isError, undefined, textOf(again));
	assert.equal(again.details.unchanged, 2, textOf(again));
	assert.equal(bitwardenWrites().length, total, "an unchanged entry was written again");

	answers.questions(dir, "y");
	const filed = await b.tool("vault_export", { search: "bulk", folder: "Personal" }, ctx);
	assert.equal(filed.isError, undefined, textOf(filed));
	assert.equal(filed.details.updated, 2, textOf(filed));
	assert.equal(filed.details.folderId, "folder-2");
	const moves = bitwardenWrites().slice(total);
	assert.deepEqual(
		moves.map((write) => write.args.replace(/saved-item-\d+/, "saved-item-N")),
		["edit item saved-item-N --nointeraction", "edit item saved-item-N --nointeraction"],
	);
	for (const write of moves) assert.equal(write.item.folderId, "folder-2");

	total = bitwardenWrites().length;
	answers.questions(dir, "n");
	const denied = await b.tool("vault_export", { search: "bulk" }, ctx);
	assert.equal(denied.isError, true);
	assert.equal(denied.details.denied, true);
	assert.match(textOf(denied), /do not retry/);
	assert.equal(bitwardenWrites().length, total, "a denied export still wrote something");
	const none = await b.tool("vault_export", { search: "zzz-nothing" }, ctx);
	assert.equal(none.isError, true);
	assert.match(textOf(none), /no local entries match/);
	rmSync(join(dir, "passwords"), { force: true });
});

test("the extension's knobs are settings in the store; a plugin config file grants nothing", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	// The file an older extension kept is not read any more, even when it
	// says reveal is allowed.
	const old = join(dir, "home", ".bw", "pi-extension");
	mkdirSync(old, { recursive: true });
	writeFileSync(join(old, "config.json"), JSON.stringify({ allowReveal: true, autoLockMinutes: 15 }));
	await assert.rejects(b.tool("bw_reveal", { item: "TestService", reason: "test" }, ctx), /disabled/);
	const on = setSetting("extension.allowReveal", "true");
	assert.equal(on.status, 0, on.stderr);
	try {
		answers.master(dir, "testmaster");
		answers.questions(dir, "n");
		// Past the switch now: the tool asks, and the answer is the user's.
		await assert.rejects(b.tool("bw_reveal", { item: "TestService", reason: "test" }, ctx), /declined/);
	} finally {
		setSetting("extension.allowReveal", "false");
		rmSync(join(dir, "home", ".bw"), { recursive: true, force: true });
	}
});

test("/vault export runs the same copy from the command line", async () => {
	const b = bind(aiVault, true);
	const { ctx, notes } = makeCtx();
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const before = bitwardenWrites().length;
	await b.cmd("export --folder Clients bulk", ctx);
	assert.match(notes.at(-1).message, /Copied 2 local entries to Bitwarden: 0 created, 2 updated, 0 unchanged/);
	const moves = bitwardenWrites().slice(before);
	assert.equal(moves.length, 2);
	for (const write of moves) assert.equal(write.item.folderId, "folder-1");
	rmSync(join(dir, "passwords"), { force: true });
});
test("a denied Bitwarden import writes nothing", async () => {
	assert.equal(setSetting("bitwarden.import", "ask").status, 0);
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	answers.questions(dir, "n");
	const result = await b.tool("vault_get", { name: "OtherService" }, ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.equal(result.details.via, "bitwarden-meta");
	assert.doesNotMatch(textOf(result), /other-pw-999/);
	answers.master(dir, PW);
	const listed = await b.tool("vault_list", {}, ctx);
	assert.equal(
		JSON.parse(textOf(listed)).some((i) => i.name === "OtherService"),
		false,
		"a denied import must not write the entry",
	);
});

test("a local lock or abort during Bitwarden import confirmation discards the fallback result", { timeout: 15_000 }, async () => {
	const saved = [process.env.DISPLAY, process.env.WAYLAND_DISPLAY];
	const change = setSetting("bitwarden.import", "ask");
	assert.equal(change.status, 0, change.stderr);
	const run = async ({ abort }) => {
		const b = bind(aiVault, true);
		answers.master(dir, PW);
		await b.cmd("unlock", makeCtx().ctx);
		delete process.env.DISPLAY;
		delete process.env.WAYLAND_DISPLAY;
		const controller = new AbortController();
		const { promise: showing, resolve: started } = Promise.withResolvers();
		const { promise: answer, resolve: finish } = Promise.withResolvers();
		const { ctx } = makeCtx({
			input: async () => "testmaster",
			confirm: async () => {
				started();
				return answer;
			},
		});
		const pending = b.tools.get("vault_get").execute("call", { name: "OtherService" }, controller.signal, undefined, ctx);
		try {
			await Promise.race([showing, pending.then((r) => assert.fail(`expected fallback confirmation: ${r.details?.via ?? r.isError}`))]);
			if (abort) controller.abort();
			else await b.cmd("lock", ctx);
			finish(true);
			const result = await pending;
			assert.equal(result.isError, true);
			assert.equal(result.details.denied, true);
			assert.match(textOf(result), /cancelled|已取消/);
		} finally {
			finish(false);
			await pending;
			for (const [i, key] of ["DISPLAY", "WAYLAND_DISPLAY"].entries()) {
				if (saved[i] === undefined) delete process.env[key];
				else process.env[key] = saved[i];
			}
		}
	};
	await run({ abort: false });
	await run({ abort: true });
});

test("never mode reads without any window, and the switch needs the password", async () => {
	const bin = process.env.AI_VAULT_BIN;
	// `mode set` reads and writes the settings inside the store: it needs an
	// unlocked session (the helper opens one) and the master password.
	const switchMode = (mode) => setSetting("vault.unlock", mode);
	const toNever = switchMode("never");
	assert.equal(toNever.status, 0, "set never: " + toNever.stderr + " | env HOST=" + process.env.AI_VAULT_HOST + " SECRET=" + (process.env.AI_VAULT_HOST_SECRET ? "set" : "unset"));

	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const before = prompts("--question") + prompts("--password");
	const result = await b.tool("vault_run", { name: "GitHub", command: 'test -n "$VAULT_SECRET" && echo secret-present' }, ctx);
	assert.equal(result.isError, undefined, textOf(result));
	assert.match(textOf(result), /secret-present/);
	assert.doesNotMatch(textOf(result), /pw-one/);
	assert.equal(prompts("--question") + prompts("--password"), before, "no window in never mode");

	// A wrong password must not change the policy.
	const wrong = setSetting("vault.unlock", "session", { password: "definitely-wrong" });
	assert.equal(wrong.status, 5);

	const back = switchMode("session");
	assert.equal(back.status, 0, back.stderr);
});

test("bitwarden.import=never reports metadata without any window or import", async () => {
	const bin = process.env.AI_VAULT_BIN;
	setSetting("bitwarden.import", "never");
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	const before = prompts("--question");
	const result = await b.tool("vault_get", { name: "OtherService" }, ctx);
	assert.equal(result.details.via, "bitwarden-meta");
	assert.equal(prompts("--question"), before, "never: no window at all");
	assert.doesNotMatch(textOf(result), /other-pw-999/);
});

test("bitwarden.import=always pulls the entry in without a window", async () => {
	const bin = process.env.AI_VAULT_BIN;
	setSetting("bitwarden.import", "always");
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	const before = prompts("--question");
	const result = await b.tool("vault_get", { name: "OtherService" }, ctx);
	assert.equal(result.details.via, "imported-from-bitwarden");
	assert.equal(prompts("--question"), before, "always: no window at all");

	answers.master(dir, PW);
	const listed = await b.tool("vault_list", {}, ctx);
	assert.equal(
		JSON.parse(textOf(listed)).some((i) => i.name === "OtherService"),
		true,
	);
	setSetting("bitwarden.import", "ask");
});

test("a fresh binding uses the sealed Bitwarden key in every mode", async () => {
	const bin = process.env.AI_VAULT_BIN;
	const set = (key, value) => setSetting(key, value);
	assert.equal(set("bitwarden.unlock", "never").status, 0);
	answers.master(dir, PW);
	await bind(aiVault, true).cmd("unlock", makeCtx().ctx);
	const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
	const put = spawnSync(bin, ["bw-session", "put"], {
		input: "GOOD_SESSION",
		env: { ...process.env, AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: settingsCli().host.value },
		encoding: "utf8",
	});
	assert.equal(put.status, 0, put.stderr);

	assert.equal(set("vault.unlock", "every").status, 0);
	try {
		answers.master(dir);
		const before = prompts("--password");
		const listed = await bind(aiVault, true).tool("bw_list", {}, makeCtx({ hasUI: false }).ctx);
		assert.equal(listed.isError, undefined, textOf(listed));
		assert.equal(prompts("--password"), before, "the stored bw session must be used silently");
	} finally {
		assert.equal(set("vault.unlock", "time").status, 0);
	}

	// Provider policies are machine-wide: `time` keeps the key with an expiry,
	// while the removed per-process `session` mode is rejected.
	assert.equal(set("bitwarden.unlock", "session").status, 2);
	assert.equal(set("bitwarden.unlock", "time").status, 0);
	const get = spawnSync(bin, ["bw-session", "get", "--json"], { env: process.env, encoding: "utf8" });
	assert.equal(get.status, 0, "time mode must keep the stored key");
	assert.ok(JSON.parse(get.stdout).expiresAt > Date.now(), "time mode must give the key a deadline");
});

test("a relayed read approval is signed by the host: the raw CLI refuses a bare 'y'", async () => {
	const bin = process.env.AI_VAULT_BIN;
	// A session opened by a human (no host identity): the attacker's position.
	const human = spawnSync(bin, ["unlock", "--password-stdin", "--json"], {
		input: `${PW}\n`,
		env: { ...process.env, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "" },
		encoding: "utf8",
	});
	const token = JSON.parse(human.stdout).token;
	assert.equal(JSON.parse(human.stdout).hostSecret ?? null, null, "a human caller is not handed a secret");
	const bare = spawnSync(bin, ["get", "GitHub", "--token", token, "--answer-stdin", "--json"], {
		input: "y\n",
		env: { ...process.env, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "" },
		encoding: "utf8",
	});
	assert.equal(bare.status, 2, bare.stderr);
	assert.match(bare.stderr, /--approval/);

	// The same token, with the file edited to carry a grant: rejected on load.
	const { readdirSync, readFileSync, writeFileSync } = await import("node:fs");
	const { join } = await import("node:path");
	const dir = join(process.env.XDG_RUNTIME_DIR ?? "/tmp", "ai-vault", "sessions");
	const file = join(dir, `${token}.json`);
	const edited = JSON.parse(readFileSync(file, "utf8"));
	edited.grants = { github: 9999999999999 };
	edited.requester = "主会话";
	writeFileSync(file, JSON.stringify(edited));
	const tampered = spawnSync(bin, ["get", "GitHub", "--token", token, "--json"], { encoding: "utf8" });
	assert.equal(tampered.status, 5);
	assert.match(tampered.stderr, /modified outside ai-vault/);
	assert.equal(readdirSync(dir).includes(`${token}.json`), false, "the tampered file is deleted");
});

test("vault_add stores a card: non-secret fields from the model, the CVV typed in a dialog", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	answers.questions(dir, "y");
	answers.entryPassword(dir, "000");
	const result = await b.tool(
		"vault_add",
		{
			name: "MyCard",
			type: "card",
			fields: { brand: "Mastercard", cardholderName: "Li Jun", expMonth: "01", expYear: "2030", code: undefined },
		},
		ctx,
	);
	assert.equal(result.isError, undefined, textOf(result));
	assert.match(textOf(result), /as a card/);
	// The list shows the type and the non-secret fields, never the code.
	answers.master(dir, PW);
	const listed = JSON.parse(textOf(await b.tool("vault_list", {}, ctx)));
	const card = listed.find((i) => i.name === "MyCard");
	assert.equal(card.type, "card");
	assert.equal(card.fields.brand, "Mastercard");
	assert.equal(JSON.stringify(listed).includes("000"), false);
});

test("vault_add refuses a secret the model tried to supply itself", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	const result = await b.tool("vault_add", { name: "Leaky", type: "card", fields: { code: "123" } }, ctx);
	assert.equal(result.isError, true);
	assert.match(textOf(result), /secret field/);
});

test("vault_get falls back to Bitwarden for a non-login hit and imports it with its fields", async () => {
	assert.equal(setSetting("bitwarden.import", "ask").status, 0);
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	answers.questions(dir, "y");
	const result = await b.tool("vault_get", { name: "CorpCard" }, ctx);
	assert.equal(result.details.via, "imported-from-bitwarden");
	const body = JSON.parse(textOf(result));
	assert.equal(body.type, "card");
	assert.equal(body.fields.cardholderName, "Li Jun");
	assert.equal(JSON.stringify(body).includes("4111111111111111"), false, "the card number must stay in the vault");
	assert.equal(JSON.stringify(body).includes("\"code\""), false, "the CVV must stay in the vault");
	// The imported secret is usable through vault_run without being shown.
	const used = await b.tool("vault_run", { name: "CorpCard", field: "number", command: 'test ${#VAULT_SECRET} -eq 16 && echo number-ok' }, ctx);
	assert.equal(used.isError, undefined, textOf(used));
	assert.match(textOf(used), /number-ok/);
	assert.doesNotMatch(textOf(used), /4111111111111111/);
	answers.master(dir, PW);
	const listed = JSON.parse(textOf(await b.tool("vault_list", {}, ctx)));
	const card = listed.find((i) => i.name === "CorpCard");
	assert.equal(card.type, "card");
	assert.equal(card.fields.cardholderName, "Li Jun");
	assert.equal(JSON.stringify(listed).includes("4111111111111111"), false, "list must mask the card number");
});


test("two processes on one machine share the host secret: a session opened in one is usable in the other", async () => {
	// Each `bind()` is a fresh extension; each VaultCli is a fresh process as far
	// as the secret goes. Before, each minted its own and the second could not
	// read what the first had opened — so every herdr tab asked again.
	const { VaultCli } = await import("@xiaolikt/ai-vault-sdk/cli");
	const { mkdtempSync, readFileSync, statSync } = await import("node:fs");
	const { join } = await import("node:path");
	const previous = process.env.AI_VAULT_DIR;
	const store = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-shared-"));
	process.env.AI_VAULT_DIR = store;
	try {
		const a = new VaultCli();
		const b = new VaultCli();
		assert.notEqual(a.host.value, undefined);
		assert.equal(a.host.value, b.host.value, "both read the same <store>/.host");
		const secret = readFileSync(join(store, ".host"), "utf8").trim();
		assert.equal(secret, a.host.value);
		if (process.platform !== "win32") assert.equal(statSync(join(store, ".host")).mode & 0o777, 0o600);

		// A session minted under a's secret is accepted by a call made under b's.
		const init = await a.json(["init", "--requester", "tab-a", "--password-stdin"], { stdin: `${PW}\n` });
		const status = await b.json(["status", "--token", init.token]);
		assert.equal(status.unlocked, true);
		assert.equal(status.requester, "tab-a");
	} finally {
		if (previous === undefined) delete process.env.AI_VAULT_DIR;
		else process.env.AI_VAULT_DIR = previous;
	}
});

test("by default a read after unlock opens no window: the unlock is the approval (and it is audited)", async () => {
	// Through the raw CLI on a fresh store, so the default is the CLI's and not
	// whatever this file's other tests set on the shared one.
	const { mkdtempSync, readFileSync } = await import("node:fs");
	const { join } = await import("node:path");
	const { spawnSync } = await import("node:child_process");
	const bin = process.env.AI_VAULT_BIN;
	const dir = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-default-"));
	const run = (args, input) => spawnSync(bin, args, { input, env: { ...process.env, AI_VAULT_DIR: dir, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "" }, encoding: "utf8" });
	assert.equal(run(["init", "--password-stdin"], `${PW}\n`).status, 0);
	const token = JSON.parse(run(["unlock", "--password-stdin", "--json"], `${PW}\n`).stdout).token;
	assert.equal(run(["add", "--name", "DefaultRead", "--username", "u", "--password-stdin", "--yes", "--token", token], "default-pw\n").status, 0);
	// No --answer-stdin, no approval: the bare read must succeed with no window.
	const read = run(["get", "DefaultRead", "--token", token, "--json"]);
	assert.equal(read.status, 0, read.stderr);
	assert.equal(JSON.parse(read.stdout).via, "unlocked-no-confirm");
	const audit = readFileSync(join(dir, "audit.log"), "utf8");
	assert.match(audit, /"event":"read_allow","item":"DefaultRead"/, "the read is still audited");
	assert.match(audit, /"reason":"confirm-off"/, "and says the window was off");
});

test("every mode keeps separate approvals and never opens overlapping desktop prompts", { timeout: 20_000 }, async () => {
	// Fully isolated: its own mock state (zenity answers), store and runtime,
	// so the other tests' windows and tokens cannot leak in or be counted.
	const { mkdtempSync, readdirSync, existsSync, rmSync } = await import("node:fs");
	const { join } = await import("node:path");
	const { spawnSync } = await import("node:child_process");
	const box = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-every-"));
	const store = join(box, "store");
	const runtime = join(box, "runtime");
	const saved = Object.fromEntries(["AI_VAULT_DIR", "XDG_RUNTIME_DIR", "TEMP", "TMP", "OMP_VAULT_MOCK", "DISPLAY", "WAYLAND_DISPLAY", "AI_VAULT_PASSWORD"].map((key) => [key, process.env[key]]));
	process.env.AI_VAULT_DIR = store;
	process.env.XDG_RUNTIME_DIR = runtime;
	process.env.TEMP = runtime;
	process.env.TMP = runtime;
	process.env.OMP_VAULT_MOCK = box;
	const bin = process.env.AI_VAULT_BIN;
	const env = { ...process.env, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "", AI_VAULT_PASSWORD: "" };
	const cli = (args, input) => spawnSync(bin, args, { input, env, encoding: "utf8" });
	try {
		answers.master(box, PW, PW);
		const b = bind(aiVault, true);
		const ctx = makeCtx().ctx;
		await b.cmd("init", ctx);
		answers.questions(box, "y");
		answers.entries(box, "u");
		answers.entryPassword(box, "every-pw");
		await b.cmd("add EveryRead", ctx);
		assert.equal(readdirSync(join(runtime, "ai-vault", "sessions")).length, 1, "time mode: one token on disk");

		// Switch the store to `every` (the strict direction: no password needed).
		const token = JSON.parse(cli(["unlock", "--password-stdin", "--json"], `${PW}\n`).stdout).token;
		const switched = cli(["settings", "vault.unlock", "every", "--token", token, "--json"]);
		assert.equal(switched.status, 0, switched.stderr);
		assert.equal(readdirSync(join(runtime, "ai-vault", "sessions")).length, 0, "every token of the store is gone");
		assert.equal(existsSync(join(store, "agent.session.json")), false, "no machine session either");

		answers.master(box, PW, PW);
		writeFileSync(join(box, "hold-master"), "");
		const before = dialogTrace(box).split("\n").filter((line) => line.startsWith("--password")).length;
		const first = b.tool("vault_list", {}, ctx);
		try {
			for (let i = 0; i < 100 && !existsSync(join(box, "master-open")); i++) await delay(20);
			assert.ok(existsSync(join(box, "master-open")), "the first desktop prompt opened");
			const other = bind(aiVault, true);
			const busy = makeCtx();
			const blocked = await other.tool("vault_list", {}, busy.ctx);
			assert.equal(blocked.isError, true);
			assert.match(busy.notes.at(-1).message, /already open|密码窗口开着/);
			const native = cli(["prompt-lock"], "");
			assert.equal(native.status, 1, "a CLI process also sees the store's prompt lock");
			assert.match(native.stderr, /already open|密码窗口开着/);
		} finally {
			writeFileSync(join(box, "master-release"), "");
			await first;
		}
		assert.equal((await first).isError, undefined);
		const retry = await b.tool("vault_list", {}, ctx);
		assert.equal(retry.isError, undefined, textOf(retry));
		assert.equal(dialogTrace(box).split("\n").filter((line) => line.startsWith("--password")).length, before + 2);

		writeFileSync(join(box, "master-no-ui"), "");
		let resolveInput;
		let inputOpened;
		const opened = new Promise((resolve) => { inputOpened = resolve; });
		const fallback = makeCtx({ input: () => new Promise((resolve) => {
			resolveInput = resolve;
			inputOpened();
		}) }).ctx;
		const controller = new AbortController();
		const waiting = b.tools.get("vault_list").execute("fallback", {}, controller.signal, undefined, fallback);
		try {
			await Promise.race([opened, waiting.then(() => assert.fail("list did not reach host input"))]);
			const native = cli(["prompt-lock"], "");
			assert.equal(native.status, 0, native.stderr, "host input does not hold the desktop lock");
			controller.abort();
			assert.equal((await waiting).isError, true);
		} finally {
			controller.abort();
			resolveInput?.(PW);
			rmSync(join(box, "master-no-ui"), { force: true });
		}

		delete process.env.DISPLAY;
		delete process.env.WAYLAND_DISPLAY;
		// Even a valid password inherited from the shell is not an approval
		// for an extension call.
		process.env.AI_VAULT_PASSWORD = PW;
		let prompts = 0;
		const { ctx: tui, notes } = makeCtx({ input: async () => { prompts++; return PW; } });
		const reads = await Promise.all(
			Array.from({ length: 2 }, () =>
				b.tool("vault_run", { name: "EveryRead", command: 'test -n "$VAULT_SECRET" && echo every-ok' }, tui),
			),
		);
		for (const read of reads) {
			assert.equal(read.isError, undefined, textOf(read));
			assert.match(textOf(read), /every-ok/);
			assert.doesNotMatch(textOf(read), /every-pw/);
		}
		assert.equal(prompts, 2, "one master-password prompt per overlapping call");
		await b.cmd("settings vault.unlock", tui);
		assert.equal(prompts, 3, "a settings read gets its own prompt");
		assert.match(notes.at(-1).message, /vault\.unlock: every/);
		await b.cmd("status", tui);
		assert.match(notes.at(-1).message, /state: locked/);
		assert.equal(prompts, 3, "status doesn't prompt or reuse a previous password");

		let finishPrompt;
		let startedPrompt;
		const started = new Promise((resolve) => { startedPrompt = resolve; });
		const late = makeCtx({
			input: () => new Promise((resolve) => {
				finishPrompt = resolve;
				startedPrompt();
			}),
		}).ctx;
		const pending = b.tool("vault_list", {}, late);
		await Promise.race([started, pending.then(() => assert.fail("list finished before its password prompt"))]);
		await b.cmd("lock", tui);
		finishPrompt(PW);
		assert.equal((await pending).isError, true, "a password returned after lock is discarded");
		assert.equal(readdirSync(join(runtime, "ai-vault", "sessions")).length, 0, "still nothing on disk");
	} finally {
		for (const [k, v] of Object.entries(saved)) {
			if (v === undefined) delete process.env[k];
			else process.env[k] = v;
		}
		rmSync(box, { recursive: true, force: true });
	}
});

test("aborting a locked time-mode desktop unlock releases the window and mints no session", { timeout: 12_000 }, async () => {
	const box = mkdtempSync(join(tmpdir(), "ai-vault-abort-"));
	const keys = ["AI_VAULT_DIR", "XDG_RUNTIME_DIR", "TEMP", "TMP", "OMP_VAULT_MOCK"];
	const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
	process.env.AI_VAULT_DIR = join(box, "store");
	process.env.XDG_RUNTIME_DIR = join(box, "runtime");
	process.env.TEMP = join(box, "runtime");
	process.env.TMP = join(box, "runtime");
	process.env.OMP_VAULT_MOCK = box;
	const cli = (args, input) => spawnSync(process.env.AI_VAULT_BIN, args, { input, encoding: "utf8" });
	const b = bind(aiVault, false);
	const ctx = makeCtx().ctx;
	const controller = new AbortController();
	try {
		const init = cli(["init", "--password-stdin"], `${PW}\n`);
		assert.equal(init.status, 0, init.stderr);
		assert.equal(cli(["lock", "--all"]).status, 0);
		answers.master(box, PW);
		writeFileSync(join(box, "hold-master"), "");
		const pending = b.tools.get("vault_list").execute("cancel", {}, controller.signal, undefined, ctx);
		for (let i = 0; i < 100 && !existsSync(join(box, "master-open")); i++) await delay(20);
		assert.ok(existsSync(join(box, "master-open")), "started desktop unlock");
		controller.abort();
		assert.equal((await pending).isError, true);
		await b.cmd("lock", ctx);
		const probe = cli(["prompt-lock"], "");
		assert.equal(probe.status, 0, probe.stderr);
		const sessions = join(box, "runtime", "ai-vault", "sessions");
		assert.deepEqual(readdirSync(sessions), []);
		rmSync(join(box, "hold-master"));
		const retry = await b.tool("vault_list", {}, ctx);
		assert.equal(retry.isError, undefined, textOf(retry));
		assert.equal(readdirSync(sessions).length, 1);
	} finally {
		controller.abort();
		for (const key of keys) {
			if (previous[key] === undefined) delete process.env[key];
			else process.env[key] = previous[key];
		}
		rmSync(box, { recursive: true, force: true });
	}
});

test("an existing CLI client renegotiates capabilities after the binary is replaced", async () => {
	const { VaultCli } = await import("@xiaolikt/ai-vault-sdk/cli");
	const box = mkdtempSync(join(tmpdir(), "ai-vault-cli-version-"));
	const windows = process.platform === "win32";
	const executable = join(box, windows ? "ai-vault.exe" : "ai-vault");
	const previous = process.env.AI_VAULT_BIN;
	const previousVersion = process.env.AV_CLI_VERSION;
	process.env.AI_VAULT_BIN = executable;
	try {
		if (windows) {
			copyFileSync(join(mockBin(box), "mock.exe"), executable);
			process.env.AV_CLI_VERSION = "legacy";
		} else {
			writeFileSync(executable, `#!/bin/sh
case "$1:$2" in
status:--requester) echo "error: unexpected argument '--requester' found" >&2; exit 2 ;;
prompt-lock:*) echo "error: unrecognized subcommand 'prompt-lock'" >&2; exit 2 ;;
status:*) echo '{"requester":"legacy"}' ;;
esac
`, { mode: 0o700 });
		}
		const client = new VaultCli();
		assert.equal((await client.adoptStatus("binding")).requester, "legacy");
		assert.equal(await client.withPromptLock(async () => "legacy", {}), "legacy");
		if (windows) {
			process.env.AV_CLI_VERSION = "next";
			copyFileSync(join(mockBin(box), "mock.exe"), executable);
		} else {
			const next = join(box, "next");
			writeFileSync(next, `#!/bin/sh
case "$1:$2" in
status:--requester) printf '{"requester":"%s"}\\n' "$3" ;;
prompt-lock:*) printf 'ready\\n'; read -r unused; exit 0 ;;
*) exit 1 ;;
esac
`, { mode: 0o700 });
			renameSync(next, executable);
		}
		assert.equal((await client.adoptStatus("binding")).requester, "binding");
		assert.equal(await client.withPromptLock(async () => "locked", {}), "locked");
	} finally {
		process.env.AI_VAULT_BIN = previous;
		if (previousVersion === undefined) delete process.env.AV_CLI_VERSION;
		else process.env.AV_CLI_VERSION = previousVersion;
		rmSync(box, { recursive: true, force: true });
	}
});
test("a tokenless legacy status is re-probed with --requester (the binary may have been replaced)", async () => {
	const { VaultCli } = await import("@xiaolikt/ai-vault-sdk/cli");
	const box = mkdtempSync(join(tmpdir(), "ai-vault-reprobe-"));
	const marker = join(box, "probed");
	const fake = useFakeCli(box, "reprobe", `#!/bin/sh
case "$1:$2" in
status:--requester)
	if [ ! -f "${marker}" ]; then : > "${marker}"; echo "error: unexpected argument '--requester' found" >&2; exit 2; fi
	printf '{"mode":"time","requester":"%s","token":"t-new"}\\n' "$3" ;;
status:*) printf '{"mode":"time","requester":"legacy","token":null}\\n' ;;
*) exit 1 ;;
esac
`);
	try {
		const client = new VaultCli();
		// v0.15 minted a token on a plain status; a legacy answer with no token
		// may also mean the binary was replaced between probe and fallback, so
		// the owned-session request is retried instead of inherited.
		const adopted = await client.adoptStatus("binding");
		assert.equal(adopted.requester, "binding");
		assert.equal(adopted.token, "t-new");
	} finally {
		fake.restore();
		rmSync(box, { recursive: true, force: true });
	}
});

test("time mode: a second process with the store's secret adopts an existing unlock; one without it does not", async () => {
	// The whole point of `time`: tab A unlocks, tab B (a fresh process, no
	// token) reads without asking. droid's review found this was never true —
	// the shared secret only let a token be *verified*, never *found*.
	const { mkdtempSync, readdirSync, rmSync } = await import("node:fs");
	const { join } = await import("node:path");
	const { spawnSync } = await import("node:child_process");
	const box = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-time-"));
	const store = join(box, "store");
	const runtime = join(box, "runtime");
	const bin = process.env.AI_VAULT_BIN;
	const secret = "a".repeat(64);
	const asHost = (secret) => ({ ...process.env, AI_VAULT_DIR: store, XDG_RUNTIME_DIR: runtime, TEMP: runtime, TMP: runtime, AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: secret });
	const run = (env, args, input) => spawnSync(bin, args, { input, env, encoding: "utf8" });
	try {
		assert.equal(run(asHost(secret), ["init", "--password-stdin", "--json"], `${PW}\n`).status, 0);
		const token = JSON.parse(run(asHost(secret), ["unlock", "--password-stdin", "--json"], `${PW}\n`).stdout).token;
		assert.equal(run(asHost(secret), ["add", "--name", "Shared", "--username", "u", "--password-stdin", "--yes", "--token", token], "shared-pw\n").status, 0);
		const dir = join(runtime, "ai-vault", "sessions");
		const original = readdirSync(dir).sort();
		assert.ok(original.includes(`${token}.json`));
		const passive = run(asHost(secret), ["status", "--json"]);
		assert.equal(passive.status, 0, passive.stderr);
		assert.equal(JSON.parse(passive.stdout).token, null);
		const borrowed = run(asHost(secret), ["get", "Shared", "--json"]);
		assert.equal(borrowed.status, 0, borrowed.stderr);
		assert.equal(JSON.parse(borrowed.stdout).password, "shared-pw");
		assert.deepEqual(readdirSync(dir).sort(), original, "tokenless probes and reads don't create sessions");
		const adopted = run(asHost(secret), ["status", "--requester", "tab-b", "--json"]);
		assert.equal(adopted.status, 0, adopted.stderr);
		const owned = JSON.parse(adopted.stdout);
		assert.equal(owned.requester, "tab-b");
		assert.notEqual(owned.token, token);
		assert.deepEqual(owned.grants, {});
		assert.ok(owned.token);
		assert.deepEqual(readdirSync(dir).sort(), [...original, `${owned.token}.json`].sort());
		assert.equal(run(asHost(secret), ["status", "--token", owned.token, "--json"]).status, 0);

		const idle = run(asHost(secret), ["unlock", "--idle-min", "1", "--password-stdin", "--json"], `${PW}\n`);
		assert.equal(idle.status, 0, idle.stderr);
		assert.equal(run(asHost(secret), ["status", "--token", JSON.parse(idle.stdout).token, "--json"]).status, 0);
		const adoptedIdle = run(asHost(secret), ["status", "--requester", "idle-tab", "--json"]);
		assert.equal(adoptedIdle.status, 0, adoptedIdle.stderr);
		const record = JSON.parse(readFileSync(join(dir, `${JSON.parse(adoptedIdle.stdout).token}.json`), "utf8"));
		assert.equal(record.idleMs, 60_000);
		assert.equal(record.expiresAt, undefined, "activity must keep moving an adopted idle deadline");
		// A process without the secret is refused, token or not.
		assert.equal(run(asHost("0".repeat(64)), ["list", "--json"]).status, 5);
		assert.equal(run(asHost("0".repeat(64)), ["status", "--token", token, "--json"]).status, 5);
		// A human (the wrap key) cannot adopt a host's session either.
		const human = { ...process.env, AI_VAULT_DIR: store, XDG_RUNTIME_DIR: runtime, TEMP: runtime, TMP: runtime, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "" };
		assert.equal(run(human, ["list", "--json"]).status, 5);

		if (process.platform === "linux") {
			const elsewhere = { ...asHost(secret), XDG_RUNTIME_DIR: join(box, "other-runtime") };
			const unlock = run(elsewhere, ["unlock", "--password-stdin", "--json"], `${PW}\n`);
			assert.equal(unlock.status, 0, unlock.stderr);
			const otherToken = JSON.parse(unlock.stdout).token;
			const status = () => run(elsewhere, ["status", "--token", otherToken, "--json"]);
			assert.equal(status().status, 0);
			const toEvery = run(asHost(secret), ["mode", "set", "every", "--token", owned.token, "--json"]);
			assert.equal(toEvery.status, 0, toEvery.stderr);
			assert.equal(status().status, 5, "every revokes sessions in other runtime directories");
			const toTime = run(asHost(secret), ["mode", "set", "time", "--password-stdin", "--json"], `${PW}\n`);
			assert.equal(toTime.status, 0, toTime.stderr);
			assert.equal(status().status, 5, "leaving every does not restore revoked sessions");
		}
	} finally {
		rmSync(box, { recursive: true, force: true });
	}
});

test("/vault mode never from a time-mode binding reaches the window, not a 'locked' error", async () => {
	// 0.14.1's review fix missed the mode-set call: it went out without --token,
	// the CLI answered "vault is locked", and the user never saw a window.
	const saved = { AI_VAULT_DIR: process.env.AI_VAULT_DIR, XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR, TEMP: process.env.TEMP, TMP: process.env.TMP };
	const { mkdtempSync, rmSync } = await import("node:fs");
	const { join } = await import("node:path");
	const box = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-mode-"));
	process.env.AI_VAULT_DIR = join(box, "store");
	process.env.XDG_RUNTIME_DIR = join(box, "runtime");
	process.env.TEMP = join(box, "runtime");
	process.env.TMP = join(box, "runtime");
	try {
		const b = bind(aiVault, true);
		const { ctx, notes } = makeCtx();
		answers.master(dir, PW, PW);
		await b.cmd("init", ctx);
		// The master password for the switch (the unlock is adopted from disk).
		answers.master(dir, PW);
		await b.cmd("mode never", ctx);
		// The plugin parses the CLI's answer: with `--json` missing it showed
		// `Unexpected token 'v', "vault.unlo"...` while the switch itself worked.
		const said = notes.map((n) => `${n.type}: ${n.message}`).join("\n");
		assert.doesNotMatch(said, /not valid JSON|Unexpected token/, `the switch must be parsed, not reported as a JSON error: ${said}`);
		assert.match(said, /mode → never/, `the switch is reported: ${said}`);
		const { existsSync } = await import("node:fs");
		assert.ok(existsSync(join(process.env.AI_VAULT_DIR, "agent.session.json")), "never mode keeps the machine-wide session: the switch went through");
		// And a bare CLI call now opens without any password — the meaning of never.
		const { spawnSync } = await import("node:child_process");
		const bare = spawnSync(process.env.AI_VAULT_BIN, ["status", "--json"], { env: { ...process.env, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "" }, encoding: "utf8" });
		assert.equal(bare.status, 0, bare.stderr);
		assert.equal(JSON.parse(bare.stdout).mode, "never");
	} finally {
		for (const [key, value] of Object.entries(saved)) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		rmSync(box, { recursive: true, force: true });
	}
});

test("two callers share one unlock; cancelling the first leaves the second alive", { timeout: 15_000 }, async () => {
	const box = mkdtempSync(join(tmpdir(), "ai-vault-shared-unlock-"));
	const env = { AI_VAULT_DIR: join(box, "store"), ...runtimeEnv(join(box, "runtime")), OMP_VAULT_MOCK: box };
	const keys = Object.keys(env);
	const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
	Object.assign(process.env, env);
	const cli = (args, input) => spawnSync(process.env.AI_VAULT_BIN, args, { input, encoding: "utf8" });
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const controller = new AbortController();
	try {
		assert.equal(cli(["init", "--password-stdin"], `${PW}\n`).status, 0);
		assert.equal(cli(["lock", "--all"]).status, 0);
		answers.master(box, PW);
		writeFileSync(join(box, "hold-master"), "");
		const promptsBefore = dialogTrace(box).split("\n").filter((line) => line.startsWith("--password")).length;
		const first = b.tools.get("vault_list").execute("first", {}, controller.signal, undefined, ctx);
		const second = b.tool("vault_list", {}, ctx);
		for (let i = 0; i < 100 && !existsSync(join(box, "master-open")); i++) await delay(20);
		assert.ok(existsSync(join(box, "master-open")), "the shared unlock opened its window");
		controller.abort();
		assert.equal((await first).isError, true, "the cancelled caller fails");
		writeFileSync(join(box, "master-release"), "");
		assert.equal((await second).isError, undefined, "the surviving caller still unlocks");
		const promptsAfter = dialogTrace(box).split("\n").filter((line) => line.startsWith("--password")).length;
		assert.equal(promptsAfter, promptsBefore + 1, "one window served both callers");
		assert.equal(readdirSync(join(box, "runtime", "ai-vault", "sessions")).length, 1, "the unlock was not cancelled with the first caller");
	} finally {
		controller.abort();
		for (const key of keys) {
			if (previous[key] === undefined) delete process.env[key];
			else process.env[key] = previous[key];
		}
		rmSync(box, { recursive: true, force: true });
	}
});

test("a session shutdown is awaited: the binding's token is revoked when the event returns", { timeout: 12_000 }, async () => {
	const box = mkdtempSync(join(tmpdir(), "ai-vault-shutdown-"));
	const env = { AI_VAULT_DIR: join(box, "store"), ...runtimeEnv(join(box, "runtime")), OMP_VAULT_MOCK: box };
	const keys = Object.keys(env);
	const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
	Object.assign(process.env, env);
	const cli = (args, input) => spawnSync(process.env.AI_VAULT_BIN, args, { input, encoding: "utf8" });
	const b = bind(aiVault, false);
	const ctx = makeCtx().ctx;
	try {
		assert.equal(cli(["init", "--password-stdin"], `${PW}\n`).status, 0);
		assert.equal(cli(["lock", "--all"]).status, 0);
		answers.master(box, PW);
		assert.equal((await b.tool("vault_list", {}, ctx)).isError, undefined);
		const sessions = join(box, "runtime", "ai-vault", "sessions");
		assert.equal(readdirSync(sessions).length, 1, "the binding holds one token");
		// The leave handler returns its cleanup; a host that awaits the event
		// (pi does on shutdown) only continues once the token is gone.
		await b.fire("session_shutdown", { reason: "quit" }, ctx);
		assert.deepEqual(readdirSync(sessions), [], "the token is revoked before the event resolves");
	} finally {
		for (const key of keys) {
			if (previous[key] === undefined) delete process.env[key];
			else process.env[key] = previous[key];
		}
		rmSync(box, { recursive: true, force: true });
	}
});

test("an external switch to never drops the stale token; reads use the machine session", { timeout: 12_000 }, async () => {
	const box = mkdtempSync(join(tmpdir(), "ai-vault-never-"));
	const env = { AI_VAULT_DIR: join(box, "store"), ...runtimeEnv(join(box, "runtime")), OMP_VAULT_MOCK: box };
	const keys = Object.keys(env);
	const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
	Object.assign(process.env, env);
	const bin = process.env.AI_VAULT_BIN;
	const cli = (args, input) => spawnSync(bin, args, { input, encoding: "utf8" });
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	try {
		const init = JSON.parse(cli(["init", "--password-stdin", "--json"], `${PW}\n`).stdout);
		assert.equal(cli(["add", "--name", "StaleRead", "--username", "u", "--password-stdin", "--yes", "--token", init.token], "stale-pw\n").status, 0);
		assert.equal(cli(["lock", "--all"]).status, 0);
		answers.master(box, PW);
		assert.equal((await b.tool("vault_list", {}, ctx)).isError, undefined);
		const sessions = join(box, "runtime", "ai-vault", "sessions");
		assert.equal(readdirSync(sessions).length, 1, "the binding unlocked with its own token");
		// An outside client switches the store to never and revokes everything.
		const outsider = JSON.parse(cli(["unlock", "--password-stdin", "--json"], `${PW}\n`).stdout).token;
		assert.equal(cli(["settings", "vault.unlock", "never", "--password-stdin", "--token", outsider], `${PW}\n`).status, 0);
		assert.equal(cli(["lock", "--all"]).status, 0);
		// lock --all also deletes the machine session, so the never-mode key is
		// gone from disk: exactly one re-unlock prompt re-derives it, and the
		// stale Normal token plays no part in either the unlock or the read.
		answers.master(box, PW);
		const promptsBefore = dialogTrace(box).split("\n").filter((line) => line.startsWith("--password")).length;
		const read = await b.tool("vault_run", { name: "StaleRead", command: 'test -n "$VAULT_SECRET" && echo stale-ok' }, ctx);
		assert.equal(read.isError, undefined, textOf(read));
		assert.match(textOf(read), /stale-ok/);
		assert.doesNotMatch(textOf(read), /stale-pw/);
		const promptsAfter = dialogTrace(box).split("\n").filter((line) => line.startsWith("--password")).length;
		assert.equal(promptsAfter, promptsBefore + 1, "one re-unlock prompt, not a stale-token read");
		assert.ok(existsSync(join(box, "store", "agent.session.json")), "never mode runs on the machine session");
		assert.ok(!existsSync(sessions) || readdirSync(sessions).length === 0, "the stale token is gone, not reused");
	} finally {
		for (const key of keys) {
			if (previous[key] === undefined) delete process.env[key];
			else process.env[key] = previous[key];
		}
		rmSync(box, { recursive: true, force: true });
	}
});

test("a host password prompt receives the abort signal and the secret flag", { timeout: 12_000 }, async () => {
	const box = mkdtempSync(join(tmpdir(), "ai-vault-host-signal-"));
	const keys = ["AI_VAULT_DIR", "XDG_RUNTIME_DIR", "OMP_VAULT_MOCK", "DISPLAY", "WAYLAND_DISPLAY"];
	const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
	process.env.AI_VAULT_DIR = join(box, "store");
	process.env.XDG_RUNTIME_DIR = join(box, "runtime");
	process.env.OMP_VAULT_MOCK = box;
	delete process.env.DISPLAY;
	delete process.env.WAYLAND_DISPLAY;
	const cli = (args, input) => spawnSync(process.env.AI_VAULT_BIN, args, { input, encoding: "utf8" });
	const b = bind(aiVault, true);
	const controller = new AbortController();
	try {
		assert.equal(cli(["init", "--password-stdin"], `${PW}\n`).status, 0);
		assert.equal(cli(["lock", "--all"]).status, 0);
		let seen;
		let opened;
		const opening = new Promise((resolve) => { opened = resolve; });
		const ctx = makeCtx({
			input: (title, placeholder, opts) => {
				seen = opts;
				opened();
				return new Promise(() => {});
			},
		}).ctx;
		const pending = b.tools.get("vault_list").execute("signal", {}, controller.signal, undefined, ctx);
		await Promise.race([opening, pending.then(() => assert.fail("list finished before its password prompt"))]);
		assert.equal(seen?.secret, true, "a master password is typed into a secret field");
		assert.ok(seen?.signal instanceof AbortSignal, "the prompt carries the caller's signal");
		controller.abort();
		assert.equal((await pending).isError, true);
		assert.equal(seen.signal.aborted, true, "cancelling the call reaches the open prompt");
	} finally {
		controller.abort();
		for (const key of keys) {
			if (previous[key] === undefined) delete process.env[key];
			else process.env[key] = previous[key];
		}
		rmSync(box, { recursive: true, force: true });
	}
});

test("prompt-password stays host-only and a closed control pipe mints nothing", () => {
	const box = mkdtempSync(join(tmpdir(), "ai-vault-prompt-password-"));
	const bin = process.env.AI_VAULT_BIN;
	const env = { ...process.env, AI_VAULT_DIR: join(box, "store"), XDG_RUNTIME_DIR: join(box, "runtime") };
	try {
		const plain = spawnSync(bin, ["prompt-password", "--json"], {
			env: { ...env, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "" },
			encoding: "utf8",
		});
		assert.equal(plain.status, 2, "not a host: a usage error");
		assert.equal(plain.stdout.trim(), "");
		const host = { ...env, AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: "a".repeat(64) };
		assert.equal(spawnSync(bin, ["init", "--password-stdin"], { input: `${PW}\n`, env: host, encoding: "utf8" }).status, 0);
		const sessions = join(box, "runtime", "ai-vault", "sessions");
		const before = existsSync(sessions) ? readdirSync(sessions).length : 0;
		// stdin closes at once: the control pipe says cancel. Denied (or, where
		// no native window exists, needs-ui) — never a password, never a token.
		const eof = spawnSync(bin, ["prompt-password", "--json"], { env: host, encoding: "utf8" });
		assert.notEqual(eof.status, 0);
		assert.doesNotMatch(eof.stdout, /"password"/, "no password leaves the cancelled dialog");
		const after = existsSync(sessions) ? readdirSync(sessions).length : 0;
		assert.equal(after, before, "prompt-password never mints a session");
	} finally {
		rmSync(box, { recursive: true, force: true });
	}
});

test("a garbled CLI answer is a clean error, not a parse exception", async () => {
	const { VaultCli } = await import("@xiaolikt/ai-vault-sdk/cli");
	const box = mkdtempSync(join(tmpdir(), "ai-vault-garbled-"));
	const fake = useFakeCli(box, "garbled", "#!/bin/sh\nprintf 'not json\\n'\n");
	try {
		const client = new VaultCli();
		await assert.rejects(() => client.json(["status"]), /non-JSON/);
	} finally {
		fake.restore();
		rmSync(box, { recursive: true, force: true });
	}
});

test("bw_edit moves folders alone and keeps built-in and custom secrets independent", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	const id = await editableItem(b, ctx, "FolderOnly");
	answers.questions(dir, "y");
	const moved = await b.tool("bw_edit", { item: "FolderOnly", folder: "Personal" }, ctx);
	assert.equal(moved.isError, undefined, textOf(moved));
	assert.equal(moved.details.changes, 1);
	assert.equal(storedItem(id).folderId, "folder-2");
	answers.questions(dir, "y");
	writeFileSync(join(dir, "entry-passwords"), "native-test-pw\ncustom-test-pw\n");
	const changed = await b.tool("bw_edit", {
		item: "FolderOnly", secrets: ["password"], customSecrets: ["password"],
	}, ctx);
	assert.equal(changed.isError, undefined, textOf(changed));
	assert.equal(storedItem(id).login.password, "native-test-pw");
	assert.equal(storedItem(id).fields.find(f => f.name === "password").value, "custom-test-pw");
	assert.doesNotMatch(JSON.stringify(changed), /native-test-pw|custom-test-pw/);
	answers.questions(dir, "y");
	const custom = await b.tool("bw_edit", { item: "FolderOnly", customFields: { notes: "custom note" } }, ctx);
	assert.equal(custom.isError, undefined, textOf(custom));
	assert.equal(storedItem(id).fields.find(f => f.name === "notes").value, "custom note");
});

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, setSetting, subCtx, textOf, useMocks } from "./helpers.mjs";

// The extension is only a client: these drive the real ai-vault binary (built
// by `npm test`) plus the mock zenity, with a throwaway store.
const dir = useMocks();
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
const { forgetSettings } = await import("../packages/pi-ai-vault/src/settings.ts");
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

test("vault_get: a confirm window, then a grant reused without another window", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	const before = prompts("--question");
	const first = await b.tool("vault_get", { name: "GitHub", reason: "test" }, ctx);
	assert.equal(first.details.via, "interactive-grant");
	assert.match(textOf(first), /pw-one/);

	const second = await b.tool("vault_get", { name: "GitHub" }, ctx);
	assert.equal(second.details.via, "existing-grant");
	assert.equal(prompts("--question"), before + 1, "a live grant must not open a second window");
});

test("a denied window is reported and not retried", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	answers.deny(dir);
	const result = await b.tool("vault_get", { name: "GitHub" }, ctx);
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
	await parent.tool("vault_get", { name: "GitHub" }, pc);

	const before = prompts("--question");
	answers.master(dir, PW);
	const result = await sub.tool("vault_get", { name: "GitHub" }, subCtx().ctx);
	assert.match(textOf(result), /pw-one/);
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

test("a missing entry names what is available", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	const result = await b.tool("vault_get", { name: "nope" }, ctx);
	assert.equal(result.isError, true);
	assert.match(textOf(result), /no such entry/);
	assert.match(textOf(result), /GitHub/);
});

test("a local miss falls back to Bitwarden: read once, no import", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	// The Bitwarden mock unlocks with "testmaster"; the two windows are the
	// read approval (yes) and the import offer (no).
	answers.master(dir, "testmaster");
	answers.questions(dir, "y", "n");
	const result = await b.tool("vault_get", { name: "TestService" }, ctx);
	assert.equal(result.details.via, "bitwarden-once");
	assert.match(textOf(result), /supersecret-value-123/);

	answers.master(dir, PW);
	const listed = await b.tool("vault_list", {}, ctx);
	assert.equal(
		JSON.parse(textOf(listed)).some((i) => i.name === "TestService"),
		false,
		"a one-off read must not write the entry",
	);
});

test("a local miss can be imported from Bitwarden", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	answers.questions(dir, "y", "y");
	const result = await b.tool("vault_get", { name: "TestService" }, ctx);
	assert.equal(result.details.via, "imported-from-bitwarden");
	assert.match(textOf(result), /supersecret-value-123/);

	answers.master(dir, PW);
	const listed = await b.tool("vault_list", {}, ctx);
	assert.equal(
		JSON.parse(textOf(listed)).some((i) => i.name === "TestService"),
		true,
		"the import must land in the local vault",
	);
});

test("a denied Bitwarden read is not retried", async () => {
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	answers.questions(dir, "n");
	const result = await b.tool("vault_get", { name: "OtherService" }, ctx);
	assert.equal(result.isError, true);
	assert.match(textOf(result), /do not retry/);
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
	const result = await b.tool("vault_get", { name: "GitHub" }, ctx);
	assert.equal(result.details.via, "no-password", textOf(result));
	assert.match(textOf(result), /pw-one/);
	assert.equal(prompts("--question") + prompts("--password"), before, "no window in never mode");

	// A wrong password must not change the policy.
	const wrong = setSetting("vault.unlock", "session", { password: "definitely-wrong" });
	assert.equal(wrong.status, 5);

	const back = switchMode("session");
	assert.equal(back.status, 0, back.stderr);
});

test("bitwarden.import=never reads once with a single window", async () => {
	const bin = process.env.AI_VAULT_BIN;
	setSetting("bitwarden.import", "never");
	forgetSettings();
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	const before = prompts("--question");
	answers.questions(dir, "y");
	const result = await b.tool("vault_get", { name: "OtherService" }, ctx);
	assert.equal(result.details.via, "bitwarden-once");
	assert.equal(prompts("--question"), before + 1, "never: read approval only, no import question");
});

test("bitwarden.import=always pulls the entry in without a window", async () => {
	const bin = process.env.AI_VAULT_BIN;
	setSetting("bitwarden.import", "always");
	forgetSettings();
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
	forgetSettings();
});

test("a persisted Bitwarden session costs no password", async () => {
	const bin = process.env.AI_VAULT_BIN;
	const set = (key, value) => setSetting(key, value);
	assert.equal(set("bitwarden.unlock", "never").status, 0);
	forgetSettings();
	answers.master(dir, PW);
	await bind(aiVault, true).cmd("unlock", makeCtx().ctx);
	const { settingsToken: st, settingsCli: sc } = await import("../packages/pi-ai-vault/src/settings.ts");
	forgetSettings();
	const put = spawnSync(bin, ["bw-session", "put", "--token", st() ?? ""], {
		input: "GOOD_SESSION",
		env: { ...process.env, AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: sc().host.value },
		encoding: "utf8",
	});
	assert.equal(put.status, 0, put.stderr);

	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	answers.master(dir, PW); // would be consumed only by a Bitwarden prompt
	const before = prompts("--password");
	const listed = await b.tool("bw_list", {}, ctx);
	assert.equal(listed.isError, undefined);
	assert.equal(prompts("--password"), before, "the stored bw session must be used silently");

	// Restoring the session policy drops the key from disk.
	assert.equal(set("bitwarden.unlock", "session").status, 0);
	forgetSettings();
	const get = spawnSync(bin, ["bw-session", "get"], { env: process.env, encoding: "utf8" });
	assert.equal(get.status, 5, "switching back to session must remove the stored key");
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
	const b = bind(aiVault, true);
	const ctx = makeCtx().ctx;
	answers.master(dir, PW);
	await b.cmd("unlock", ctx);
	answers.master(dir, "testmaster");
	answers.questions(dir, "y", "y");
	const result = await b.tool("vault_get", { name: "CorpCard" }, ctx);
	assert.equal(result.details.via, "imported-from-bitwarden");
	const body = JSON.parse(textOf(result));
	assert.equal(body.type, "card");
	assert.equal(body.data.number, "4111111111111111");
	assert.equal(body.data.code, "123");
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
	const { VaultCli } = await import("../packages/pi-ai-vault/src/cli.ts");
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
		assert.equal(statSync(join(store, ".host")).mode & 0o777, 0o600);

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

test("every mode: each call asks for the master password, nothing that opens the store is kept", async () => {
	// Fully isolated: its own mock state (zenity answers), store and runtime,
	// so the other tests' windows and tokens cannot leak in or be counted.
	const { mkdtempSync, readdirSync, existsSync, readFileSync } = await import("node:fs");
	const { join } = await import("node:path");
	const { spawnSync } = await import("node:child_process");
	const box = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-every-"));
	const store = join(box, "store");
	const runtime = join(box, "runtime");
	const saved = { AI_VAULT_DIR: process.env.AI_VAULT_DIR, XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR, OMP_VAULT_MOCK: process.env.OMP_VAULT_MOCK };
	mkdtempSync(join(box, "x")); // no-op keep
	process.env.AI_VAULT_DIR = store;
	process.env.XDG_RUNTIME_DIR = runtime;
	process.env.OMP_VAULT_MOCK = box;
	const bin = process.env.AI_VAULT_BIN;
	const env = { ...process.env, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "", AI_VAULT_PASSWORD: "" };
	const cli = (args, input) => spawnSync(bin, args, { input, env, encoding: "utf8" });
	const windows = () => (existsSync(join(box, "zenity.log")) ? readFileSync(join(box, "zenity.log"), "utf8").split("\n").filter((l) => l.includes("--password")) : []);
	try {
		const { forgetSettings } = await import("../packages/pi-ai-vault/src/settings.ts");
		forgetSettings();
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
		forgetSettings();

		// Two reads, two master-password windows, no Allow, nothing on disk after.
		answers.master(box, PW, PW);
		const before = windows().length;
		const first = await b.tool("vault_get", { name: "EveryRead" }, ctx);
		assert.equal(first.isError, undefined, textOf(first));
		const second = await b.tool("vault_get", { name: "EveryRead" }, ctx);
		assert.equal(second.isError, undefined, textOf(second));
		assert.equal(windows().length - before, 2, "one master-password window per call");
		assert.match(textOf(second), /every-pw/);
		assert.equal(readdirSync(join(runtime, "ai-vault", "sessions")).length, 0, "still nothing on disk");
	} finally {
		for (const [k, v] of Object.entries(saved)) {
			if (v === undefined) delete process.env[k];
			else process.env[k] = v;
		}
	}
});

test("time mode: a second process with the store's secret adopts an existing unlock; one without it does not", async () => {
	// The whole point of `time`: tab A unlocks, tab B (a fresh process, no
	// token) reads without asking. droid's review found this was never true —
	// the shared secret only let a token be *verified*, never *found*.
	const { mkdtempSync, readdirSync } = await import("node:fs");
	const { join } = await import("node:path");
	const { spawnSync } = await import("node:child_process");
	const box = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-time-"));
	const store = join(box, "store");
	const runtime = join(box, "runtime");
	const bin = process.env.AI_VAULT_BIN;
	const secret = "a".repeat(64);
	const asHost = (secret) => ({ ...process.env, AI_VAULT_DIR: store, XDG_RUNTIME_DIR: runtime, AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: secret });
	const run = (env, args, input) => spawnSync(bin, args, { input, env, encoding: "utf8" });
	const { forgetSettings } = await import("../packages/pi-ai-vault/src/settings.ts");
	forgetSettings();
	try {
		assert.equal(run(asHost(secret), ["init", "--password-stdin", "--json"], `${PW}\n`).status, 0);
		const token = JSON.parse(run(asHost(secret), ["unlock", "--password-stdin", "--json"], `${PW}\n`).stdout).token;
		assert.equal(run(asHost(secret), ["add", "--name", "Shared", "--username", "u", "--password-stdin", "--yes", "--token", token], "shared-pw\n").status, 0);
		assert.ok(readdirSync(join(runtime, "ai-vault", "sessions")).length >= 1, "an unlock is on disk");
		// Tab B: the same store secret, no token, a fresh process.
		const adopted = run(asHost(secret), ["get", "Shared", "--json"]);
		assert.equal(adopted.status, 0, adopted.stderr);
		assert.equal(JSON.parse(adopted.stdout).password, "shared-pw");
		// A process without the secret is refused, token or not.
		assert.equal(run(asHost("0".repeat(64)), ["list", "--json"]).status, 5);
		assert.equal(run(asHost("0".repeat(64)), ["status", "--token", token, "--json"]).status, 5);
		// A human (the wrap key) cannot adopt a host's session either.
		const human = { ...process.env, AI_VAULT_DIR: store, XDG_RUNTIME_DIR: runtime, AI_VAULT_HOST: "", AI_VAULT_HOST_SECRET: "" };
		assert.equal(run(human, ["list", "--json"]).status, 5);
	} finally {
		forgetSettings();
	}
});

test("/vault mode never from a time-mode binding reaches the window, not a 'locked' error", async () => {
	// 0.14.1's review fix missed the mode-set call: it went out without --token,
	// the CLI answered "vault is locked", and the user never saw a window.
	const previous = process.env.AI_VAULT_DIR;
	const { mkdtempSync, readdirSync } = await import("node:fs");
	const { join } = await import("node:path");
	const box = mkdtempSync(join(process.env.TMPDIR ?? "/tmp", "ai-vault-mode-"));
	process.env.AI_VAULT_DIR = join(box, "store");
	process.env.XDG_RUNTIME_DIR = join(box, "runtime");
	try {
		const { forgetSettings } = await import("../packages/pi-ai-vault/src/settings.ts");
		forgetSettings();
		const b = bind(aiVault, true);
		const { ctx, notes } = makeCtx();
		answers.master(dir, PW, PW);
		await b.cmd("init", ctx);
		forgetSettings();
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
		forgetSettings();
		if (previous === undefined) delete process.env.AI_VAULT_DIR;
		else process.env.AI_VAULT_DIR = previous;
	}
});

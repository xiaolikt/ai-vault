import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { answers, bind, cleanUpOnExit, dialogTrace, makeCtx, passwordPrompts, subCtx, textOf, useMocks } from "./helpers.mjs";

const dir = useMocks();
const { default: ompVault } = await import("../packages/pi-ai-vault/src/index.ts");
cleanUpOnExit(dir);

const SECRET = "supersecret-value-123";
const bwAudit = () => {
	const file = join(process.env.HOME, ".bw", "pi-extension", "audit.log");
	return existsSync(file) ? readFileSync(file, "utf8") : "";
};

test("bash parser errors redact OpenSSH blocks even before injection", async () => {
	const b = bind(ompVault, false);
	const header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----";
	const key = header + "\nmock-key-body\n-----END OPENSSH PRIVATE KEY-----";
	const [result] = await b.fire("tool_result", {
		toolName: "bash",
		content: [{ type: "text", text: "parse error " + JSON.stringify({ privateKey: key }) }],
		details: { partial: header + "\nmock-key-body" },
	});
	assert.match(textOf(result), /BW_SCRUBBED:SSH/);
	assert.ok(!JSON.stringify(result).includes("mock-key-body"));
});

test("one binding's lock does not destroy another binding's Bitwarden key", async () => {
	// First test in the file: no earlier binding has left a key behind.
	const first = bind(ompVault, true);
	const second = bind(ompVault, true);
	answers.master(dir, "testmaster", "testmaster");
	await first.tool("bw_list", {}, makeCtx().ctx);
	await second.tool("bw_list", {}, makeCtx().ctx);

	await first.commands.get("bw").handler("lock", makeCtx().ctx);
	assert.equal(existsSync(join(dir, "locked")), false, "the first lock ran a global bw lock");

	await second.commands.get("bw").handler("lock", makeCtx().ctx);
	assert.equal(existsSync(join(dir, "locked")), true, "the last lock did not run bw lock");
	// Leave the mock back at its default password for the tests that follow.
	answers.master(dir);
});

test("/bw lock reports a failed CLI lock and retries it without an in-memory key", async () => {
	const b = bind(ompVault, true);
	const ctx = makeCtx();
	await b.tool("bw_list", {}, ctx.ctx);
	const command = b.commands.get("bw");
	const failure = join(dir, "fail-lock");
	writeFileSync(failure, "1");
	try {
		await command.handler("lock", ctx.ctx);
		assert.equal(ctx.last().type, "error");
		assert.match(bwAudit(), /bw-lock-failed/);
	} finally {
		rmSync(failure);
	}
	await command.handler("lock", ctx.ctx);
	assert.equal(ctx.last().type, "info");
	assert.ok(existsSync(join(dir, "locked")));
});

test("/bw subcommands are case-insensitive", async () => {
	const b = bind(ompVault, true);
	answers.master(dir, "testmaster");
	await b.tool("bw_list", {}, makeCtx().ctx);
	const ctx = makeCtx();
	await b.commands.get("bw").handler("LOCK", ctx.ctx);
	assert.match(ctx.last().message, /locked/);
});

test("omp: bw_run gives one command the secret and scrubs it and its base64, for short passwords too", async () => {
	const b = bind(ompVault, true);
	assert.equal(b.tools.has("bw_inject"), false, "bw_inject cannot work on omp, so it is not offered");

	const out = textOf(
		await b.tool("bw_run", {
			item: "TestService",
			command: 'echo LEN=${#VAULT_SECRET}; printf %s "$VAULT_SECRET" | base64; printf "\\n%s\\n" "$VAULT_SECRET"',
		}),
	);
	assert.match(out, /LEN=21/);
	assert.match(out, /\[BW_SCRUBBED:VAULT_SECRET\]/);
	assert.match(out, /\[BW_SCRUBBED-B64:VAULT_SECRET\]/);
	assert.equal(out.includes("c3VwZXJzZWNyZXQ"), false, "base64 of the secret leaked");

	// 12 characters: below the old 16-character threshold for base64 scrubbing.
	const short = textOf(await b.tool("bw_run", { item: "OtherService", command: 'printf %s "$VAULT_SECRET" | base64' }));
	assert.equal(short.includes("b3RoZXItcHctOTk5"), false, "base64 of a short secret leaked");
	assert.match(short, /\[BW_SCRUBBED-B64:VAULT_SECRET\]/);
});

test("a BW_SESSION exported in the host shell does not reach bw_run", async () => {
	const b = bind(ompVault, true);
	answers.master(dir, "testmaster");
	answers.deny(dir, false);
	const saved = process.env.BW_SESSION;
	process.env.BW_SESSION = "LEAKED_HOST_SESSION";
	try {
		const out = textOf(
			await b.tool("bw_run", { item: "TestService", command: 'printf "session=%s\\n" "${BW_SESSION:-unset}"' }),
		);
		assert.equal(out.includes("LEAKED_HOST_SESSION"), false);
		assert.match(out, /session=unset/);
	} finally {
		if (saved === undefined) delete process.env.BW_SESSION;
		else process.env.BW_SESSION = saved;
	}
});

test("only bash's own temp output artifact can be scrubbed or removed", async () => {
	const b = bind(ompVault, true);
	answers.master(dir, "testmaster");
	answers.deny(dir, false);
	await b.tool("bw_run", { item: "TestService", command: "true" });

	// A real bash artifact: scrubbed in place.
	const artifact = join(tmpdir(), `pi-bash-${randomBytes(8).toString("hex")}.log`);
	writeFileSync(artifact, `before ${SECRET} after`);
	try {
		await b.fire("tool_result", {
			toolName: "bash",
			content: [{ type: "text", text: "ok" }],
			details: { fullOutputPath: artifact },
		});
		const text = readFileSync(artifact, "utf8");
		assert.equal(text.includes(SECRET), false);
		assert.match(text, /BW_SCRUBBED/);
	} finally {
		rmSync(artifact, { force: true });
	}

	// A non-bash result, or a bash result pointing outside the temp dir, is ignored.
	const outside = mkdtempSync(join(tmpdir(), "ai-vault-artifact-"));
	const big = join(outside, "big.log");
	writeFileSync(big, "x".repeat(9 * 1024 * 1024));
	try {
		await b.fire("tool_result", {
			toolName: "read",
			content: [{ type: "text", text: "ok" }],
			details: { fullOutputPath: big },
		});
		assert.equal(existsSync(big), true, "a non-bash result deleted a file");
		await b.fire("tool_result", {
			toolName: "bash",
			content: [{ type: "text", text: "ok" }],
			details: { fullOutputPath: big },
		});
		assert.equal(existsSync(big), true, "a bash result deleted a file outside the temp dir");
	} finally {
		rmSync(outside, { recursive: true, force: true });
	}

	// A symlink with an artifact name is not followed.
	const targetDir = mkdtempSync(join(tmpdir(), "ai-vault-artifact-"));
	const target = join(targetDir, "target");
	writeFileSync(target, `target ${SECRET}`);
	const link = join(tmpdir(), `pi-bash-${randomBytes(8).toString("hex")}.log`);
	try {
		symlinkSync(target, link);
	} catch (error) {
		// Creating a file symlink on Windows needs Developer Mode or elevation.
		if (process.platform === "win32" && error?.code === "EPERM") {
			rmSync(targetDir, { recursive: true, force: true });
			return;
		}
		throw error;
	}
	try {
		await b.fire("tool_result", {
			toolName: "bash",
			content: [{ type: "text", text: "ok" }],
			details: { fullOutputPath: link },
		});
		assert.match(readFileSync(target, "utf8"), /target/);
	} finally {
		rmSync(link, { force: true });
		rmSync(targetDir, { recursive: true, force: true });
	}
});

test("the confirm window names the entry that was really matched", async () => {
	const b = bind(ompVault, true);
	await b.tool("bw_run", { item: "Test", command: "true" });
	assert.match(dialogTrace(dir), /--question .*Item:   TestService \(user: alice\)⏎Field:  password⏎Env:     \$VAULT_SECRET/);

	answers.deny(dir, true);
	await assert.rejects(b.tool("bw_run", { item: "Test", command: "true" }), /User declined/);
	assert.match(bwAudit(), /run session=\S+ deny item="TestService" field=password/);
	answers.deny(dir, false);
});

test("a denied confirmation never fetches the entry; an approved one fetches it by id", async () => {
	const b = bind(ompVault, true);
	answers.master(dir, "testmaster");
	answers.deny(dir, true);
	rmSync(join(dir, "bw.log"), { force: true });
	await assert.rejects(b.tool("bw_run", { item: "TestService", command: "true" }), /User declined/);
	const denied = existsSync(join(dir, "bw.log")) ? readFileSync(join(dir, "bw.log"), "utf8") : "";
	assert.equal(denied.includes("get item"), false, "the entry was fetched before the user agreed");

	answers.deny(dir, false);
	rmSync(join(dir, "bw.log"), { force: true });
	await b.tool("bw_run", { item: "TestService", command: "true" });
	assert.match(
		readFileSync(join(dir, "bw.log"), "utf8"),
		/get item aaaa1111-1111-4111-8111-111111111111/,
		"the approved entry was not fetched by the id the window showed",
	);

	// An id is looked up in the listing, so a wrong one fails before any window.
	await assert.rejects(
		b.tool("bw_run", { item: "ffff9999-9999-4999-8999-999999999999", command: "true" }),
		/No Bitwarden item with id ffff9999/,
	);
});

test("the Bitwarden audit names the session, or the subagent, behind each command", async () => {
	const b = bind(ompVault, true);
	answers.master(dir, "testmaster", "testmaster");
	answers.deny(dir, false);
	const main = makeCtx();
	await b.tool("bw_run", { item: "TestService", command: "true" }, main.ctx);
	await b.tool("bw_run", { item: "TestService", command: "true" }, subCtx().ctx);
	const log = bwAudit();
	assert.match(log, new RegExp(`run session=${main.sid.replace(/-/g, "").slice(0, 8)} allow`));
	assert.match(log, /run session=[0-9a-f]{8}\/0-Explore allow/);
});

test("omp: /new and /fork lock Bitwarden; session_start and /resume do not", async () => {
	// No store in this file, so no key is ever sealed: a binding that locks has
	// to ask again. What a sealed key survives is bitwarden-session.test.mjs.
	const b = bind(ompVault, true);
	const ctx = makeCtx();
	await b.tool("bw_list", {}, ctx.ctx);
	const prompts = passwordPrompts(dir);

	await b.fire("session_start", {}, ctx.ctx);
	await b.fire("session_switch", { reason: "resume" }, ctx.ctx);
	await b.tool("bw_list", {}, ctx.ctx);
	assert.equal(passwordPrompts(dir), prompts, "session_start or /resume locked Bitwarden");

	await b.fire("session_switch", { reason: "new" }, ctx.ctx);
	await b.tool("bw_list", {}, ctx.ctx);
	assert.equal(passwordPrompts(dir), prompts + 1, "/new did not lock Bitwarden");

	await b.fire("session_switch", { reason: "fork" }, ctx.ctx);
	await b.tool("bw_list", {}, ctx.ctx);
	assert.equal(passwordPrompts(dir), prompts + 2, "/fork did not lock Bitwarden");
	assert.match(bwAudit(), /lock session=\S+ reason=session-new/);
});

test("a second binding, a subagent or another session, does not inherit the unlock", async () => {
	const first = bind(ompVault, true);
	const second = bind(ompVault, true);
	await first.tool("bw_list", {}, makeCtx().ctx);
	const prompts = passwordPrompts(dir);
	await second.tool("bw_list", {}, makeCtx().ctx);
	assert.equal(passwordPrompts(dir), prompts + 1, "the second binding used the first one's unlock");
});

test("bw_reveal stays off until allowReveal is set", async () => {
	const b = bind(ompVault, true);
	await assert.rejects(b.tool("bw_reveal", { item: "TestService", reason: "test" }), /disabled/);
});

test("a session switch while the master password is being typed discards the unlock", async () => {
	delete process.env.DISPLAY;
	delete process.env.WAYLAND_DISPLAY;
	try {
		const b = bind(ompVault, true);
		let answer;
		const ctx = makeCtx({ input: () => new Promise((resolve) => (answer = resolve)) });
		const pending = b.tool("bw_list", {}, ctx.ctx).then(
			() => "resolved",
			(error) => error.message,
		);
		// Wait for the dialog to open, with a real deadline: a fixed number of
		// setImmediate ticks raced under a full test run.
		const deadline = Date.now() + 10_000;
		while (!answer && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 5));
		assert.equal(typeof answer, "function", "the password dialog opened");

		await b.fire("session_switch", { reason: "new" }, ctx.ctx);
		answer("testmaster");
		assert.equal(await pending, "Cancelled.");
	} finally {
		process.env.DISPLAY = ":99";
	}
});

test("bw_run stops buffering runaway output instead of growing without bound", async () => {
	const b = bind(ompVault, true);
	const result = await b.tool("bw_run", { item: "TestService", command: "head -c 10485760 /dev/zero | tr '\\0' x" });
	assert.equal(result.details.truncated, true);
	assert.match(textOf(result), /output past 8 MiB was dropped/);
});

test("a timed-out bw_run takes the processes it spawned down with it", async () => {
	const b = bind(ompVault, true);
	const windows = process.platform === "win32";
	// MSYS can reparent its own `sleep` outside the Windows process tree; a
	// PowerShell child is an ordinary descendant and exercises the same contract.
	const command = windows ? 'powershell.exe -NoProfile -Command "Start-Sleep 987"' : "sleep 987 & wait";
	await assert.rejects(b.tool("bw_run", { item: "TestService", command, timeout: 1 }), /timed out/);
	const count = windows
		? () => spawnSync(
			join(process.env.SystemRoot ?? "C:/Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
			["-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.Name -eq 'powershell.exe' -and $_.CommandLine -like '*Start-Sleep 987*' } | Measure-Object).Count"],
			{ encoding: "utf8", timeout: 20_000, windowsHide: true },
		).stdout.trim()
		: () => String(spawnSync("pgrep", ["-f", "sleep 987"]).status);
	let left = count();
	for (let i = 0; i < 50 && left !== (windows ? "0" : "1"); i++) {
		await new Promise((resolve) => setTimeout(resolve, 100));
		left = count();
	}
	assert.equal(left, windows ? "0" : "1", "the spawned sleep outlived the command");
});

test("bw_clipboard copies the value without it entering the result, and registers it for scrubbing", async () => {
	delete process.env.DISPLAY;
	process.env.WAYLAND_DISPLAY = "wayland-99";
	// A custom field that no earlier test has put in the scrub list.
	const CLIP = "hf_sk-abc987xyz456";
	try {
		const b = bind(ompVault, true);
		const out = textOf(await b.tool("bw_clipboard", { item: "TestService", field: "field:API_KEY" }));
		assert.match(out, /Copied "TestService" \(field:API_KEY\) to clipboard/);
		assert.equal(out.includes(CLIP), false);
		assert.equal(readFileSync(join(dir, "clipboard"), "utf8"), CLIP);

		// `pbpaste`/`xclip -o`/`wl-paste` in bash can now read the value back,
		// so its appearance in any tool result must be scrubbed.
		const [scrubbed] = await b.fire("tool_result", {
			toolName: "bash",
			content: [{ type: "text", text: `clip=${CLIP}` }],
			details: {},
		});
		assert.match(textOf(scrubbed), /\[BW_SCRUBBED:CLIPBOARD\]/);
		assert.equal(textOf(scrubbed).includes(CLIP), false);
	} finally {
		delete process.env.WAYLAND_DISPLAY;
		process.env.DISPLAY = ":99";
	}
});

test("a lock that runs while a copy is in flight clears the value when it lands", async () => {
	delete process.env.DISPLAY;
	process.env.WAYLAND_DISPLAY = "wayland-99";
	const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
	const hold = join(dir, "clipboard-hold");
	const started = join(dir, "clipboard-started");
	const clipboardText = () => (existsSync(join(dir, "clipboard")) ? readFileSync(join(dir, "clipboard"), "utf8") : "");
	writeFileSync(hold, "");
	try {
		const b = bind(ompVault, true);
		answers.master(dir, "testmaster");
		answers.deny(dir, false);
		const ctx = makeCtx();
		const pending = b.tool("bw_clipboard", { item: "OtherService" }, ctx.ctx).then(
			(result) => result,
			(error) => error,
		);
		for (let i = 0; i < 200 && !existsSync(started); i++) await sleep(10);
		assert.ok(existsSync(started), "the copy started");

		await b.commands.get("bw").handler("lock", ctx.ctx);
		const outcome = await pending;
		assert.ok(outcome instanceof Error, "a copy that crossed a lock must not report success");
		assert.match(outcome.message, /locked while copying/);

		// The held copy lands the value only now; the delayed clear takes it away.
		rmSync(hold, { force: true });
		for (let i = 0; i < 300 && clipboardText() !== "other-pw-999"; i++) await sleep(10);
		assert.equal(clipboardText(), "other-pw-999", "the held copy landed");
		for (let i = 0; i < 300 && clipboardText() !== ""; i++) await sleep(10);
		assert.equal(clipboardText(), "", "the clipboard kept the secret after the lock");
	} finally {
		rmSync(hold, { force: true });
		rmSync(started, { force: true });
		delete process.env.WAYLAND_DISPLAY;
		process.env.DISPLAY = ":99";
	}
});

test("locking during approval invalidates the pending Bitwarden request", async () => {
	const { approveItem, lock, newBwState } = await import("@xiaolikt/ai-vault-sdk/bw-core");
	const st = newBwState();
	let confirmed = false;
	const host = {
		askMasterPassword: async () => "testmaster",
		setInterval: () => ({ clear() {} }),
		confirm: async () => {
			confirmed = true;
			await lock(st, "test");
			return true;
		},
	};
	await assert.rejects(approveItem(st, host, "run", "test", "TestService", "password", ""), /session changed/);
	assert.ok(confirmed);
	assert.equal(st.key, undefined);
});

test("locking during secret entry prevents the pending Bitwarden write", async () => {
	const { createFromTool, lock, newBwState } = await import("@xiaolikt/ai-vault-sdk/bw-core");
	const st = newBwState();
	const host = { askMasterPassword: async () => "testmaster", confirm: async () => true, setInterval: () => ({ clear() {} }) };
	const log = join(dir, "bw.log");
	rmSync(log, { force: true });
	const askSecret = async () => {
		await lock(st, "test");
		return "mock-password";
	};
	await assert.rejects(
		createFromTool(st, host, { name: "CancelledCreate", type: "login", secrets: ["password"] }, askSecret),
		/session changed/,
	);
	assert.doesNotMatch(readFileSync(log, "utf8"), /create item/);
});

test("SSH privateKey uses the active unlock, normalizes LF and stays out of results", async () => {
	const b = bind(ompVault, false);
	const { ctx } = makeCtx();
	const store = join(dir, "bw-items.tsv");
	const item = { id: "ssh-test", name: "SSHTest", type: 5, sshKey: { privateKey: "mock-first\r\nmock-last" } };
	try {
		writeFileSync(store, item.id + "\t" + Buffer.from(JSON.stringify(item)).toString("base64") + "\n");
		await b.tool("bw_list", { search: "SSHTest" }, ctx);
		const before = passwordPrompts(dir);
		const params = { item: item.name, field: "privateKey" };
		const out = await b.tool("bw_run", {
			...params,
			command: 'printf %s "$VAULT_SECRET" | wc -c; printf %s "$VAULT_SECRET"',
		}, ctx);
		assert.match(textOf(out), /\b21\b/);
		assert.match(textOf(out), /BW_SCRUBBED/);
		const injected = await b.tool("bw_inject", { ...params, env: "TEST_SSH_KEY" }, ctx);
		assert.ok(!JSON.stringify([out, injected]).includes("mock-first"));
		assert.equal(passwordPrompts(dir), before);
		await assert.rejects(b.tool("bw_clipboard", params, ctx), /Invalid field/);
	} finally {
		rmSync(store, { force: true });
	}
});

test("bw_list sees SSH keys added by an external sync even after a partial hit", async () => {
	const b = bind(ompVault, true);
	const { ctx } = makeCtx();
	const file = join(dir, "list.json");
	const list = async (search) => textOf(await b.tool("bw_list", { search }, ctx));
	const login = { name: "example.com", login: { uris: [{ uri: "primary" }, { uri: "secondary" }] } };
	try {
		writeFileSync(file, JSON.stringify([login]));
		assert.match(await list("example"), /1 of 1/);
		writeFileSync(file, JSON.stringify([login, { name: "example", type: 5, sshKey: { privateKey: SECRET, keyFingerprint: "SHA256:exampleKey" } }]));
		const result = await list("example");
		assert.match(result, /2 of 2/);
		assert.match(result, /type: sshKey/);
		assert.ok(!result.includes(SECRET));
		assert.match(await list("sshkey"), /fingerprint: SHA256:exampleKey/);
		assert.match(await list("SHA256:exampleKey"), /1 of 1/);
		const prompts = passwordPrompts(dir);
		rmSync(join(dir, "bw.log"), { force: true });
		await b.tool("bw_list", { search: "example", sync: true }, ctx);
		assert.equal(passwordPrompts(dir), prompts);
		assert.match(readFileSync(join(dir, "bw.log"), "utf8"), /sync --nointeraction\r?\nlist items --nointeraction/);
		assert.match(await list("secondary"), /example.com/);
	} finally {
		rmSync(file, { force: true });
	}
});

test("locking during the create preview cancels before unlock or secret entry", async () => {
	const { createFromTool, lock, newBwState } = await import("@xiaolikt/ai-vault-sdk/bw-core");
	const st = newBwState();
	const host = {
		confirm: async (_title, preview) => {
			assert.match(preview, /CancelledPreview/);
			assert.match(preview, /password ••••/);
			await lock(st, "test");
			return true;
		},
		askMasterPassword: async () => assert.fail("must not unlock after lock"),
	};
	await assert.rejects(
		createFromTool(st, host, { name: "CancelledPreview" }, async () => assert.fail("must not ask for secrets")),
		/session changed/,
	);
});

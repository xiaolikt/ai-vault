// Windows: how the extension finds and starts things there.
//
// The other suites answer through POSIX shell-script mocks, which cannot run
// on Windows; these use the real npm wrapper format, the real Windows
// PowerShell and, when it is installed, the real Bitwarden CLI and Git Bash.
// The first group is plain parsing and runs everywhere; the rest skip off
// Windows.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { after, test as nodeTest } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { cleanUpOnExit, cliBinary, mockBin, useMocks } from "./helpers.mjs";

const WIN32 = process.platform === "win32";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
/** Taken once, before any test clears AI_VAULT_BIN. */
const CLI_BINARY = cliBinary();
const PS = join(process.env.SystemRoot ?? "C:/", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const PS_ARGS = ["-NoProfile", "-NonInteractive", "-STA"];
const CSC = join(process.env.SystemRoot ?? "C:/", "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe");
const windowsOnly = { skip: WIN32 ? false : "Windows only" };

// A test that fails after starting a timer can leave the process alive, and
// `node --test` then prints no summary: the job waits for its six-hour timeout
// (v0.21.0 sat on that). The failures are counted here; after the last test
// the suite says what still holds the event loop, and if the process is still
// up a moment later it is ended with the code the tests earned.
let failures = 0;
const test = (name, options, run) => {
	const body = typeof options === "function" ? options : run;
	nodeTest(name, typeof options === "function" ? undefined : options, async (t) => {
		try {
			await body(t);
		} catch (error) {
			failures += 1;
			throw error;
		}
	});
};
after(() => {
	const active = () => JSON.stringify(process.getActiveResourcesInfo());
	console.log(`# still active after the last test: ${active()}`);
	const watchdog = setTimeout(() => {
		console.log(`# the process did not end by itself; still active: ${active()}`);
		process.exit(failures > 0 ? 1 : (process.exitCode ?? 0));
	}, 15_000);
	// Ref'd it would be the thing that keeps the process up.
	watchdog.unref();
});

const { npmShimLaunch, resolveDialog } = await import("@xiaolikt/ai-vault-sdk/cli");

/** npm's `.cmd` wrapper, byte for byte in the parts that matter. */
function cmdShim(target) {
	return [
		"@ECHO off",
		"GOTO start",
		":find_dp0",
		"SET dp0=%~dp0",
		"EXIT /b",
		":start",
		"SETLOCAL",
		"CALL :find_dp0",
		'IF EXIST "%dp0%\\node.exe" (',
		'  SET "_prog=%dp0%\\node.exe"',
		") ELSE (",
		'  SET "_prog=node"',
		")",
		`endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\\${target}" %*`,
	].join("\r\n");
}

/**
 * A small but faithful npm tree: the plugin, the dispatcher package with its
 * JavaScript shim, the prebuilt platform package, and the `.cmd` wrapper npm
 * links into .bin.
 */
function fakeNpm(dir, { wrapper = true, platform = "hoisted", dispatcher = true } = {}) {
	const nm = join(dir, "node_modules");
	const plugin = join(nm, "pi-ai-vault", "src");
	mkdirSync(plugin, { recursive: true });
	const src = join(ROOT, "packages", "pi-ai-vault", "src");
	for (const name of readdirSync(src)) copyFileSync(join(src, name), join(plugin, name));
	// The vault CLI wrapper moved into the SDK: the tree carries it too.
	const sdkSrc = join(ROOT, "packages", "sdk", "src");
	const sdk = join(nm, "@xiaolikt", "ai-vault-sdk");
	mkdirSync(join(sdk, "src"), { recursive: true });
	copyFileSync(join(ROOT, "packages", "sdk", "package.json"), join(sdk, "package.json"));
	for (const name of readdirSync(sdkSrc)) copyFileSync(join(sdkSrc, name), join(sdk, "src", name));
	if (dispatcher) {
		const pkg = join(nm, "@xiaolikt", "ai-vault");
		mkdirSync(join(pkg, "bin"), { recursive: true });
		writeFileSync(
			join(pkg, "package.json"),
			JSON.stringify({ name: "@xiaolikt/ai-vault", version: "0.0.0", bin: { "ai-vault": "./bin/ai-vault.cjs" } }),
		);
		copyFileSync(join(ROOT, "bin", "ai-vault.cjs"), join(pkg, "bin", "ai-vault.cjs"));
	}
	if (platform !== "none") {
		// "hoisted": resolvable from the plugin. "nested": only from the dispatcher.
		const pkg =
			platform === "nested"
				? join(nm, "@xiaolikt", "ai-vault", "node_modules", "@xiaolikt", `ai-vault-${process.platform}-${process.arch}`)
				: join(nm, "@xiaolikt", `ai-vault-${process.platform}-${process.arch}`);
		mkdirSync(join(pkg, "bin"), { recursive: true });
		writeFileSync(
			join(pkg, "package.json"),
			JSON.stringify({ name: `@xiaolikt/ai-vault-${process.platform}-${process.arch}`, version: "0.0.0", os: [process.platform], cpu: [process.arch] }),
		);
		copyFileSync(CLI_BINARY, join(pkg, "bin", WIN32 ? "ai-vault.exe" : "ai-vault"));
	}
	if (wrapper) {
		mkdirSync(join(nm, ".bin"), { recursive: true });
		writeFileSync(join(nm, ".bin", WIN32 ? "ai-vault.cmd" : "ai-vault"), cmdShim("..\\@xiaolikt\\ai-vault\\bin\\ai-vault.cjs"));
	}
	return { nm, cli: join(nm, "@xiaolikt", "ai-vault-sdk", "src", "cli.ts") };
}

function scratch() {
	return mkdtempSync(join(tmpdir(), "ai-vault-windows-"));
}

/**
 * Remove a scratch directory. On Windows a binary that just ran from it can
 * still be held for a moment (an antivirus scanning the fresh copy), so the
 * removal is retried before it is left to the temp cleaner.
 */
function removeScratch(dir) {
	for (let attempt = 0; attempt < 30; attempt++) {
		try {
			rmSync(dir, { recursive: true, force: true });
			return;
		} catch {
			Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
		}
	}
}

/** Run `fn` with these variables unset: `AI_VAULT_BIN` in particular always wins, and the tests set it. */
async function withoutEnv(names, fn) {
	const saved = Object.fromEntries(names.map((name) => [name, process.env[name]]));
	for (const name of names) delete process.env[name];
	try {
		return await fn();
	} finally {
		Object.assign(process.env, saved);
	}
}

// ---------------------------------------------------------------- parsing the wrapper

// The fixture is npm's Windows wrapper, backslashes and all: on a POSIX host
// `join` keeps those inside one file name, so nothing it names can exist.
test("an npm .cmd wrapper is read, not run: it names a script for this Node, or a program", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const dir = scratch();
	const sep = WIN32 ? "\\" : "/";
	const shim = join(dir, "tool.cmd");
	const script = join(dir, "node_modules", "pkg", "bin", "tool.cjs");
	const program = join(dir, "node_modules", "pkg", "bin", "tool.exe");
	try {
		mkdirSync(dirname(script), { recursive: true });
		writeFileSync(script, "");
		writeFileSync(program, "");
		writeFileSync(shim, cmdShim(["node_modules", "pkg", "bin", "tool.cjs"].join(sep)));
		assert.deepEqual(npmShimLaunch(shim), { program: process.execPath, pre: [script] }, "a .cjs is started with this Node");

		writeFileSync(shim, cmdShim(["node_modules", "pkg", "bin", "tool.exe"].join(sep)));
		assert.deepEqual(npmShimLaunch(shim), { program, pre: [] }, "a program is started as itself");

		writeFileSync(shim, cmdShim(["node_modules", "pkg", "bin", "missing.js"].join(sep)));
		assert.equal(npmShimLaunch(shim), undefined, "what it names must exist");

		writeFileSync(shim, "@ECHO off\r\nsomething else entirely\r\n");
		assert.equal(npmShimLaunch(shim), undefined, "not npm's format");
		assert.equal(npmShimLaunch(join(dir, "no-such.cmd")), undefined, "no wrapper at all");

		// The other place npm puts one: node_modules/.bin, where it points with `..\\`.
		const binShim = join(dir, "node_modules", ".bin", "tool.cmd");
		mkdirSync(dirname(binShim), { recursive: true });
		writeFileSync(binShim, cmdShim(["..", "pkg", "bin", "tool.cjs"].join(sep)));
		assert.deepEqual(npmShimLaunch(binShim), { program: process.execPath, pre: [join(dir, "node_modules", "pkg", "bin", "tool.cjs")] });
	} finally {
		removeScratch(dir);
	}
});

// ---------------------------------------------------------------- starting the CLI

test("Windows: npm layout, everything hoisted: the prebuilt ai-vault.exe is started directly", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const dir = scratch();
	return withoutEnv(["AI_VAULT_BIN"], async () => {
	try {
		const tree = fakeNpm(dir);
		const mod = await import(pathToFileURL(tree.cli).href);
		const cli = new mod.VaultCli();
		assert.equal(cli.bin, join(tree.nm, "@xiaolikt", "ai-vault-win32-x64", "bin", "ai-vault.exe"));
		const run = await cli.run(["--version"]);
		assert.equal(run.code, 0, run.stderr);
		assert.match(run.stdout, /^ai-vault \d+\.\d+\.\d+/, "the real binary answered, not a wrapper error");
	} finally {
		removeScratch(dir);
	}
	});
});

test("Windows: platform package nested under the dispatcher: the .cmd is unwrapped to Node + its script", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const dir = scratch();
	return withoutEnv(["AI_VAULT_BIN"], async () => {
	try {
		const tree = fakeNpm(dir, { platform: "nested" });
		const mod = await import(pathToFileURL(tree.cli).href);
		const cli = new mod.VaultCli();
		assert.equal(cli.bin, process.execPath, "never the .cmd itself");
		const launch = mod.resolveLaunch();
		assert.deepEqual(launch.pre, [join(tree.nm, "@xiaolikt", "ai-vault", "bin", "ai-vault.cjs")]);
		const run = await cli.run(["--version"]);
		assert.equal(run.code, 0, run.stderr);
		assert.match(run.stdout, /^ai-vault \d+\.\d+\.\d+/);
	} finally {
		removeScratch(dir);
	}
	});
});

test("Windows: only a .ps1 and a sh wrapper, nothing on PATH: the CLI is reported missing, and run() says so", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const dir = scratch();
	return withoutEnv(["AI_VAULT_BIN"], async () => {
	const saved = { PATH: process.env.PATH, USERPROFILE: process.env.USERPROFILE };
	try {
		const tree = fakeNpm(dir, { wrapper: false, platform: "none", dispatcher: false });
		mkdirSync(join(tree.nm, ".bin"), { recursive: true });
		writeFileSync(join(tree.nm, ".bin", "ai-vault.ps1"), "# a wrapper Node cannot start either");
		writeFileSync(join(tree.nm, ".bin", "ai-vault"), "#!/bin/sh\n");
		process.env.PATH = "";
		process.env.USERPROFILE = join(dir, "home"); // the "usual install spots" look under the profile
		const mod = await import(pathToFileURL(tree.cli).href);
		assert.equal(mod.resolveLaunch(), undefined);
		const cli = new mod.VaultCli();
		assert.equal(cli.available, false);
		await assert.rejects(cli.run(["--version"]), (error) => error instanceof mod.CliError && error.code === 1 && /not found/.test(error.message));
	} finally {
		Object.assign(process.env, saved);
		removeScratch(dir);
	}
	});
});

test("Windows: AI_VAULT_BIN pointing at a wrapper is unwrapped too; at nothing, it is ignored", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const dir = scratch();
	return withoutEnv(["AI_VAULT_BIN"], async () => {
	const saved = process.env.AI_VAULT_BIN;
	try {
		const tree = fakeNpm(dir, { platform: "none" });
		const mod = await import(pathToFileURL(tree.cli).href);
		process.env.AI_VAULT_BIN = join(tree.nm, ".bin", "ai-vault.cmd");
		assert.equal(mod.resolveLaunch().program, process.execPath);
		process.env.AI_VAULT_BIN = join(dir, "nowhere", "ai-vault.exe");
		assert.equal(mod.resolveLaunch(), undefined);
	} finally {
		if (saved === undefined) delete process.env.AI_VAULT_BIN;
		else process.env.AI_VAULT_BIN = saved;
		removeScratch(dir);
	}
	});
});

// ---------------------------------------------------------------- the Bitwarden half, with the real machine

const mocks = useMocks();
const { clipboardBackend } = await import("@xiaolikt/ai-vault-sdk/clipboard");
const { killTree, resolveBash, resolveBw } = await import("@xiaolikt/ai-vault-sdk/bw-core");
cleanUpOnExit(mocks);

test("Windows: npm's bw.cmd is found and started through Node", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	// useMocks() puts a cross-platform bw.exe first; this test is about the
	// real npm-installed CLI, so take the double out of PATH for the probe.
	const mockPath = mockBin(mocks);
	const savedPath = process.env.PATH;
	process.env.PATH = savedPath.split(delimiter).filter((dir) => dir !== mockPath).join(delimiter);
	try {
		const bw = await resolveBw().catch(() => undefined);
		if (!bw) return t.skip("no Bitwarden CLI on this machine");
		const r = spawnSync(bw.program, [...bw.pre, "--version"], { encoding: "utf8", timeout: 60_000, windowsHide: true });
		assert.equal(r.status, 0, r.stderr);
		assert.match(r.stdout, /\d{4}\.\d+\.\d+/);
	} finally {
		process.env.PATH = savedPath;
	}
});

test("Windows: the clipboard carries a non-ASCII value byte for byte", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	// No interactive session (a CI runner): there is no clipboard anyone could read.
	const interactive = spawnSync(PS, ["-NoProfile", "-NonInteractive", "-Command", "[Environment]::UserInteractive"], { encoding: "utf8", windowsHide: true, timeout: 20_000 });
	if (interactive.stdout.trim() !== "True") return t.skip("not an interactive session");
	// The real clipboard is used: put back whatever text the user had, and
	// leave alone anything that is not text.
	const probe = spawnSync(
		PS,
		[...PS_ARGS, "-Command", "Add-Type -AssemblyName System.Windows.Forms; if ([System.Windows.Forms.Clipboard]::ContainsImage() -or [System.Windows.Forms.Clipboard]::ContainsFileDropList() -or [System.Windows.Forms.Clipboard]::ContainsAudio()) { 'nontext'; exit 0 }; [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([System.Windows.Forms.Clipboard]::GetText()))"],
		{ encoding: "utf8", timeout: 20_000, windowsHide: true },
	);
	if (probe.stdout.trim() === "nontext") return t.skip("the clipboard holds something that is not text");
	// GetText() throws when the clipboard cannot be opened (a locked or
	// disconnected session, another tool holding it): nothing to test against then.
	if (probe.status !== 0) return t.skip("the clipboard cannot be opened right now (a locked session?)");
	const saved = probe.stdout.trim();
	const backend = clipboardBackend();
	assert.ok(backend, "Windows has a clipboard backend");
	const read = () => {
		const r = spawnSync(backend.read[0], backend.read[1], { windowsHide: true, timeout: 20_000 });
		assert.equal(r.status, 0, r.stderr?.toString());
		return new TextDecoder().decode(r.stdout);
	};
	const value = "密码-Pässw0rd-42";
	try {
		await new Promise((resolve, reject) => {
			const child = spawn(backend.copy[0], backend.copy[1], { stdio: ["pipe", "ignore", "pipe"], windowsHide: true });
			let stderr = "";
			child.stderr.on("data", (chunk) => (stderr += chunk));
			child.on("error", reject);
			child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`copy exited with ${code}: ${stderr}`))));
			child.stdin.on("error", reject);
			child.stdin.end(value);
		});
		assert.equal(read(), value);
		assert.equal(backend.lingers, false, "the copy command exits after setting the clipboard");
		assert.equal(spawnSync(backend.clear[0], backend.clear[1], { windowsHide: true, timeout: 20_000 }).status, 0);
		assert.equal(read(), "", "cleared");
	} finally {
		const restore = saved
			? `$t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${saved}')); [System.Windows.Forms.Clipboard]::SetText($t)`
			: "[System.Windows.Forms.Clipboard]::Clear()";
		spawnSync(PS, [...PS_ARGS, "-Command", `Add-Type -AssemblyName System.Windows.Forms; ${restore}`], { windowsHide: true, timeout: 20_000 });
	}
});

test("Windows: bw_run's shell is found even when bash.exe is not on PATH", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const gitCmd = join(process.env.ProgramFiles ?? "", "Git", "cmd");
	if (!existsSync(join(gitCmd, "git.exe"))) return t.skip("Git for Windows is not in its default place");
	const saved = process.env.PATH;
	process.env.PATH = gitCmd; // git.exe only: Git's installer does not add bin\bash.exe
	try {
		const bash = resolveBash();
		assert.equal(bash.program, join(process.env.ProgramFiles, "Git", "bin", "bash.exe"), "derived from where git.exe came from");
	} finally {
		process.env.PATH = saved;
	}
});

test("Windows: a command that is killed takes what it started with it", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const bash = resolveBash();
	if (!existsSync(bash.program)) return t.skip("no bash on this machine");
	const child = spawn(bash.program, [...bash.pre, "-c", "sleep 60 & wait"], { stdio: "ignore", windowsHide: true });
	await new Promise((resolve) => setTimeout(resolve, 1500)); // let `sleep` start
	// Asynchronous on purpose: a kill happens while the host's UI must stay live.
	// The loop must get a tick in before the kill is done: a kill that blocked
	// it would finish first. (Waiting a fixed 5 ms and counting 10 ms ticks said
	// nothing: the wait ended before the first tick was due.)
	const killing = killTree(child.pid);
	let beat;
	const ticked = new Promise((resolve) => {
		beat = setInterval(() => {
			clearInterval(beat);
			resolve(true);
		}, 10);
	});
	try {
		assert.equal(await Promise.race([killing.then(() => false), ticked]), true, "the event loop kept running while the tree was being killed");
	} finally {
		clearInterval(beat);
	}
	await killing;
	await new Promise((resolve) => setTimeout(resolve, 800));
	assert.notEqual(child.exitCode, null, "the shell itself is gone");
	const left = spawnSync(
		PS,
		[...PS_ARGS, "-Command", `(Get-CimInstance Win32_Process -Filter "Name='sleep.exe'" | Where-Object { $_.ParentProcessId -eq ${child.pid} } | Measure-Object).Count`],
		{ encoding: "utf8", timeout: 20_000, windowsHide: true },
	);
	assert.equal(left.stdout.trim(), "0", "the sleep it started is gone as well");
});

// ---------------------------------------------------------------- the CLI's own windows

// The windows are the CLI's own program (windows/dialog.cs): each test builds a
// copy that answers itself after a moment, so the real Form, the real IME-capable
// field and the real JSON on stdout are covered with nobody at the keyboard.
// They need a desktop; a locked screen is fine, a service session is not.
const canShowWindows = () =>
	WIN32 &&
	spawnSync(PS, [...PS_ARGS, "-Command", "[Environment]::UserInteractive"], { encoding: "utf8", windowsHide: true, timeout: 20_000 }).stdout.trim() === "True";
const onDesktop = { skip: WIN32 ? (canShowWindows() ? false : "no interactive session") : "Windows only" };

/** The dialog program the CLI ships (`build.rs` compiles windows/dialog.cs). */
const DIALOG = join(ROOT, "target", "release", "dialog.exe");

/**
 * Ask the dialog program exactly as the CLI does: one JSON request on stdin,
 * one JSON answer on stdout. A testing copy answers itself after a moment, so
 * the suite needs nobody at the keyboard; the windows are real. `before` is
 * C# that runs after the window is built and before it is shown: a test can
 * subscribe to its events there.
 */
function askProgram(request, { action = "dialog.DialogResult = DialogResult.Cancel", ms = 400, before = "" } = {}) {
	const dir = scratch();
	const source = join(ROOT, "crates", "ai-vault", "windows", "dialog.cs");
	const anchored = "            var dialog = new Dialog(theme, request);\n            var result = dialog.ShowDialog();";
	// A checkout with core.autocrlf=true (GitHub's Windows runners) has CRLF
	// line endings; the anchor is written with LF, so normalise before matching.
	const text = readFileSync(source, "utf8").replace(/\r\n/g, "\n");
	const occurrences = text.split(anchored).length - 1;
	assert.equal(occurrences, 1, "dialog.cs still shows the dialog the same way");
	const script = text.replace(anchored, `${anchored.replace("var result = dialog.ShowDialog();", "")}
${before}
            var auto = new Timer(); auto.Interval = ${ms};
            auto.Tick += delegate {
                auto.Stop();
${action.replace(/;?\s*$/, ";")}
                dialog.Close();
            };
            auto.Start();
            var result = dialog.ShowDialog();`);
	const file = join(dir, "auto.cs");
	writeFileSync(file, script);
	const exe = join(dir, "auto.exe");
	const build = spawnSync(CSC, ["/nologo", "/target:winexe", "/optimize+", `/out:${exe}`, "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll", file], { encoding: "utf8", timeout: 120_000 });
	assert.equal(build.status, 0, build.stderr || build.stdout);
	// Not `windowsHide`: that puts SW_HIDE in the program's STARTUPINFO, and Windows
	// applies it to the first window the process shows — here one of the dialog's
	// controls, a different one each time, which then draws nothing and cannot be
	// focused. (The CLI starts the program without it; so must the suite.) The
	// program is a winexe, so no console comes up either way.
	const run = spawnSync(exe, [], { input: Buffer.from(JSON.stringify(request), "utf8"), timeout: 120_000 });
	// UTF-8 on the wire, checked as bytes: decoding a mojibake stream would hide
	// exactly the bug this suite exists to catch.
	const out = run.stdout.toString("utf8");
	assert.ok(new TextEncoder().encode(out).every((b) => b !== 0xef) || !out.includes("�"), "the answer is UTF-8, not a code-page guess");
	const value = /"value":"(.*?)"/s.exec(out)?.[1] ?? "";
	removeScratch(dir);
	return { status: run.status, raw: out, json: out.startsWith("{") ? JSON.parse(out) : undefined, value: JSON.parse(`"${value}"`) };
}

const PASSWORD = { kind: "password", title: "ai-vault · 测试窗口", label: "本地库主密码", mask: true, reveal: true, ok: "确定", cancel: "取消", show: "显示" };
const ENTRY = { ...PASSWORD, title: "ai-vault · 保存", label: "条目密码", reveal: false };
const CONFIRM = { kind: "confirm", title: "ai-vault · 读取", label: "条目: github", allow: "允许", deny: "拒绝" };
/** The text box of the window, found by the name the program gives it. */
const BOX = 'dialog.Controls.Find("value", true)[0]';
/** C# source for "set the box to this text and answer OK". Only the escapes a
 * password can contain are needed: a quote, or a backslash. */
function setText(text) {
	const escaped = text.split("\\").join("\\\\").split('"').join('\\"');
	return `${BOX}.Text = "${escaped}"; dialog.DialogResult = DialogResult.OK;`;
}

test("Windows: the password window answers in UTF-8, whatever the console's code page", onDesktop, () => {
	const value = "密码测试-Pässw0rd";
	const answer = askProgram(PASSWORD, { action: setText(value) });
	assert.equal(answer.json?.ok, true, answer.raw);
	assert.equal(answer.json?.on, "a screen");
	assert.equal(answer.value, value, "a non-ASCII password survives the round trip");
});

test("Windows: the program says when it has no screen, so the CLI can fall back", onDesktop, () => {
	const probe = spawnSync(DIALOG, ["--probe"], { encoding: "utf8", timeout: 30_000 });
	assert.equal(probe.stdout, "on");
	// and a request carries the same answer, so the CLI can tell "no screen" from "cancelled"
	const answer = askProgram(PASSWORD);
	assert.equal(answer.json?.on, "a screen");
	assert.equal(answer.json?.cancelled, true);
});

test("Windows: the link that shows what was typed is there for a master password, and not for an entry's", onDesktop, () => {
	const links = (request) => (askProgram(request).raw && readDump(request));
	const withLink = spawnSync(DIALOG, [], { input: JSON.stringify(PASSWORD), encoding: "utf8", timeout: 5_000 });
	void withLink; // (a real window would wait; the shape is checked through the testing copy below)
	const shape = (request) => {
		const dir = scratch();
		try {
			const source = readFileSync(join(ROOT, "crates", "ai-vault", "windows", "dialog.cs"), "utf8");
			const anchor = "            var dialog = new Dialog(theme, request);";
			const probe = `${anchor}
            var seen = new System.Text.StringBuilder();
            var t = new Timer(); t.Interval = 500;
            t.Tick += delegate {
                t.Stop();
                foreach (Control c in dialog.Controls) if (c is LinkLabel) seen.Append("link[").Append(c.Text).Append("] colour=").Append(c.ForeColor.ToArgb().ToString("X8"));
                File.WriteAllText(Environment.GetEnvironmentVariable("AV_DUMP"), seen.ToString());
                dialog.DialogResult = DialogResult.Cancel; dialog.Close();
            };
            t.Start();`;
			const file = join(dir, "shape.cs");
			writeFileSync(file, source.replace(anchor, probe));
			const exe = join(dir, "shape.exe");
			const build = spawnSync(CSC, ["/nologo", "/target:winexe", "/optimize+", `/out:${exe}`, "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll", file], { encoding: "utf8", timeout: 120_000 });
			assert.equal(build.status, 0, build.stderr || build.stdout);
			const dump = join(dir, "dump.txt");
			spawnSync(exe, [], { input: JSON.stringify(request), encoding: "utf8", timeout: 60_000, env: { ...process.env, AV_DUMP: dump } });
			return existsSync(dump) ? readFileSync(dump, "utf8") : "";
		} finally {
			removeScratch(dir);
		}
	};
	const master = shape(PASSWORD);
	assert.match(master, /link\[显示\]/, "a master password can be shown");
	assert.match(master, /colour=FF[0-9A-F]{6}/, "and the link is drawn in a colour of its own, not the window's text colour");
	assert.doesNotMatch(shape(ENTRY), /link\[/, "an entry's password cannot");
});

test("Windows: Deny is the default, and only Allow answers true", onDesktop, () => {
	const none = askProgram(CONFIRM, { action: "dialog.DialogResult = DialogResult.Cancel" });
	assert.equal(none.json?.ok, false, "a closed window is never a yes");
	const allow = askProgram(CONFIRM, { action: "dialog.DialogResult = DialogResult.OK" });
	assert.equal(allow.json?.ok, true, "Allow");
});

test("Windows: the window takes the front and the keyboard, whoever was in front", onDesktop, () => {
	// The CLI that opens the window is an agent's, several processes below whatever the user is looking
	// at (a terminal host, an IDE), and Windows gives the foreground only to the process in front, to a
	// process it started, or to the one the last keystroke went to. Left alone, the window opens on top
	// and inactive and waits for a click. The testing copy records what is true the moment the window is
	// shown and until the answer is due (the later attempts included), and exits 3 if the window was never
	// in front with its control focused.
	const watch = (focused) => `            bool front = false, keyboard = false;
            Action seen = delegate { if (Native.InFront(dialog.Handle)) { front = true; if (${focused}) keyboard = true; } };
            var watch = new Timer(); watch.Interval = 50;
            watch.Tick += delegate { seen(); };
            dialog.Shown += delegate { seen(); watch.Start(); };`;
	const verdict = "auto.Stop(); watch.Stop(); if (!(front && keyboard)) Environment.Exit(3); dialog.DialogResult = DialogResult.Cancel";
	const password = askProgram(PASSWORD, { ms: 1500, before: watch(`${BOX}.Focused`), action: verdict });
	assert.equal(password.status, 0, "the password window was never in front with the box focused");
	assert.equal(password.json?.cancelled, true, password.raw);
	const confirm = askProgram(CONFIRM, { ms: 1500, before: watch("((Control)dialog.AcceptButton).Focused"), action: verdict });
	assert.equal(confirm.status, 0, "the confirm window was never in front with Deny focused");
	assert.equal(confirm.json?.cancelled, true, confirm.raw);
});

test("Windows: a long confirm message grows the window; the buttons stay below the text", onDesktop, () => {
	// The text is added before the buttons, so it lies in front of them. With the buttons a fixed
	// distance from the bottom of the 200 px the window opens with, the message of a save (an entry
	// with its fields, a URI, notes) ran into them and covered them: nothing to answer with.
	const long = {
		...CONFIRM,
		title: "ai-vault · 保存到本地库",
		label: [
			"新建登录条目「fengdedental hostinger」。",
			"username kaysinyen",
			"URI: https://hpanel.hostinger.com/websites/fengdedental-com/dashboard",
			"备注: Hostinger 主机账号，域名第一年免费，之后 $19.99/年；验证邮件在 kaysinyen@gmail.com",
			"接下来每个隐藏字段弹一个窗口。密码不会进入对话。",
		].join("\n"),
	};
	const check = `            dialog.Shown += delegate {
                Label text = null; int top = int.MaxValue;
                foreach (Control c in dialog.Controls) { if (c is Label) text = (Label)c; if (c is Button) top = Math.Min(top, c.Top); }
                if (text.Bottom > top) Environment.Exit(3);
                if (dialog.ClientSize.Height <= theme.Px(200)) Environment.Exit(4);
            };`;
	const answer = askProgram(long, { ms: 600, before: check, action: "dialog.DialogResult = DialogResult.Cancel" });
	assert.equal(answer.status, 0, "exit 3: the text ran into the buttons; exit 4: the window did not grow");
	assert.equal(answer.json?.cancelled, true, answer.raw);
});

// ---------------------------------------------------------------- the extension's own windows

// What the extension asks for itself (Bitwarden's master password, an entry's name, a yes/no)
// goes through the same window on Windows: `resolveDialog()` names the CLI's dialog program, and
// the host's dialog is asked only when no window could open. A testing copy of the program
// answers from AV_MODE: `ok` types into the box and answers OK after a moment, `cancel` closes
// with Cancel, `noscreen` says it has no screen, `garbage` answers nothing readable, `wait` never
// answers. It writes the request it was given to the file AV_REQ names.
function dialogDouble() {
	const dir = scratch();
	const anchored = "            var dialog = new Dialog(theme, request);\n            var result = dialog.ShowDialog();";
	const text = readFileSync(join(ROOT, "crates", "ai-vault", "windows", "dialog.cs"), "utf8").replace(/\r\n/g, "\n");
	assert.equal(text.split(anchored).length - 1, 1, "dialog.cs still shows the dialog the same way");
	const script = text.replace(anchored, `            var dialog = new Dialog(theme, request);
            string mode = Environment.GetEnvironmentVariable("AV_MODE") ?? "ok";
            System.IO.File.WriteAllText(Environment.GetEnvironmentVariable("AV_REQ") ?? "nul", input ?? "");
            if (mode == "noscreen") { WriteUtf8("{\\"on\\":\\"\\"}"); return 0; }
            if (mode == "garbage") { WriteUtf8("not json"); return 0; }
            if (mode != "wait") {
                var auto = new Timer(); auto.Interval = 300;
                auto.Tick += delegate {
                    auto.Stop();
                    if (mode == "ok") {
                        Control[] box = dialog.Controls.Find("value", true);
                        if (box.Length > 0) box[0].Text = "from-window";
                        dialog.DialogResult = DialogResult.OK;
                    } else {
                        dialog.DialogResult = DialogResult.Cancel;
                    }
                    dialog.Close();
                };
                auto.Start();
            }
            var result = dialog.ShowDialog();`);
	const file = join(dir, "double.cs");
	writeFileSync(file, script);
	const exe = join(dir, "double.exe");
	const build = spawnSync(CSC, ["/nologo", "/target:winexe", "/optimize+", `/out:${exe}`, "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll", file], { encoding: "utf8", timeout: 120_000 });
	assert.equal(build.status, 0, build.stderr || build.stdout);
	return { exe, dir };
}

/** A host whose dialogs only record that they were asked. */
function tuiHost(calls) {
	return {
		hasUI: true,
		ui: {
			async input(title, placeholder) {
				calls.push(["input", title, placeholder]);
				return "from-tui";
			},
			async confirm(title) {
				calls.push(["confirm", title]);
				return true;
			},
		},
	};
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(predicate, ms = 8000) {
	const deadline = Date.now() + ms;
	while (!predicate()) {
		if (Date.now() > deadline) return false;
		await sleep(50);
	}
	return true;
}

test("Windows: the extension's own prompts open the CLI's dialog program; the host's dialog only without a screen", onDesktop, async (t) => {
	if (!WIN32) return t.skip();
	const double = dialogDouble();
	const names = ["DISPLAY", "WAYLAND_DISPLAY", "AI_VAULT_DIALOG", "AV_MODE", "AV_REQ"];
	const saved = Object.fromEntries(names.map((name) => [name, process.env[name]]));
	try {
		// No DISPLAY here: that would only send these prompts looking for zenity.
		delete process.env.DISPLAY;
		delete process.env.WAYLAND_DISPLAY;
		process.env.AI_VAULT_DIALOG = double.exe;
		const request = join(double.dir, "request.json");
		process.env.AV_REQ = request;
		const { confirmWindow, promptSecret, promptText } = await import("@xiaolikt/ai-vault-sdk/prompt");
		const asked = () => JSON.parse(readFileSync(request, "utf8"));
		const calls = [];

		process.env.AV_MODE = "ok";
		assert.equal(await promptSecret(tuiHost(calls), "Bitwarden · master password", "unlock the Bitwarden vault", undefined, undefined, { reveal: true }), "from-window");
		const password = asked();
		assert.equal(password.kind, "password");
		assert.equal(password.mask, true);
		assert.equal(password.reveal, true, "a master password can be shown");
		assert.equal(password.title, "Bitwarden · master password");
		assert.equal(password.label, "unlock the Bitwarden vault");
		assert.equal(password.parent, process.pid, "the window closes when this process is gone");
		assert.equal(await promptSecret(tuiHost(calls), "ai-vault · password", "github · password"), "from-window");
		assert.equal(asked().reveal, false, "an entry's own password cannot");
		assert.equal(await promptText(tuiHost(calls), "ai-vault · new entry", "name"), "from-window");
		assert.equal(asked().kind, "text");
		assert.equal(await confirmWindow(tuiHost(calls), "Bitwarden: run command with secret", "Item: github\nAllow?"), true);
		const confirm = asked();
		assert.equal(confirm.kind, "confirm");
		assert.equal(confirm.label, "Item: github\nAllow?");
		assert.equal(typeof confirm.allow, "string");
		assert.deepEqual(calls, [], "the host was not asked while a window answered");

		process.env.AV_MODE = "noscreen";
		assert.equal(await promptSecret(tuiHost(calls), "Bitwarden · master password", "unlock the Bitwarden vault"), "from-tui");
		assert.equal(await promptText(tuiHost(calls), "ai-vault · new entry", "name"), "from-tui");
		assert.equal(await confirmWindow(tuiHost(calls), "Bitwarden: run", "Allow?"), true);
		assert.deepEqual(calls.map((call) => call[0]), ["input", "input", "confirm"], "no screen: the host's dialogs, in order");

		process.env.AV_MODE = "garbage";
		calls.length = 0;
		assert.equal(await promptText(tuiHost(calls), "ai-vault · new entry", "name"), "from-tui");
		assert.deepEqual(calls.map((call) => call[0]), ["input"], "a program that answers nothing readable is no window");

		process.env.AV_MODE = "cancel";
		calls.length = 0;
		assert.equal(await promptSecret(tuiHost(calls), "Bitwarden · master password", "unlock the Bitwarden vault"), undefined);
		assert.equal(await confirmWindow(tuiHost(calls), "Bitwarden: run", "Allow?"), false);
		assert.deepEqual(calls, [], "a cancel, a deny, is an answer: never a second prompt");
	} finally {
		for (const name of names) {
			if (saved[name] === undefined) delete process.env[name];
			else process.env[name] = saved[name];
		}
		removeScratch(double.dir);
	}
});

test("Windows: a prompt cancelled while its window is open takes the window down with it", onDesktop, async (t) => {
	if (!WIN32) return t.skip();
	const double = dialogDouble();
	const names = ["AI_VAULT_DIALOG", "AV_MODE", "AV_REQ"];
	const saved = Object.fromEntries(names.map((name) => [name, process.env[name]]));
	const running = () => spawnSync(PS, [...PS_ARGS, "-Command", "(Get-Process -Name double -ErrorAction SilentlyContinue | Measure-Object).Count"], { encoding: "utf8", timeout: 20_000, windowsHide: true }).stdout.trim();
	const controller = new AbortController();
	try {
		process.env.AI_VAULT_DIALOG = double.exe;
		const request = join(double.dir, "request.json");
		process.env.AV_REQ = request;
		process.env.AV_MODE = "wait";
		const { promptSecret } = await import("@xiaolikt/ai-vault-sdk/prompt");
		const pending = promptSecret(tuiHost([]), "Bitwarden · master password", "unlock the Bitwarden vault", controller.signal);
		assert.ok(await until(() => existsSync(request)), "the window program was started and asked");
		await sleep(500); // the window is up by now
		assert.equal(running(), "1");
		controller.abort();
		assert.equal(await pending, undefined);
		assert.ok(await until(() => running() === "0"), "the window is gone, not left for a cancelled call");
	} finally {
		controller.abort();
		for (const name of names) {
			if (saved[name] === undefined) delete process.env[name];
			else process.env[name] = saved[name];
		}
		removeScratch(double.dir);
	}
});

test("Windows: the dialog program is the one beside the CLI, and AI_VAULT_DIALOG names another", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	const dir = scratch();
	const saved = { AI_VAULT_BIN: process.env.AI_VAULT_BIN, AI_VAULT_DIALOG: process.env.AI_VAULT_DIALOG };
	try {
		delete process.env.AI_VAULT_DIALOG;
		process.env.AI_VAULT_BIN = CLI_BINARY;
		const beside = join(dirname(CLI_BINARY), "dialog.exe");
		assert.equal(resolveDialog(), beside);
		assert.ok(existsSync(beside), "cargo build puts it there (build.rs)");

		// A CLI with no program beside it (a platform package built before there was
		// one): the package the extension itself brought, when that has one.
		const tree = fakeNpm(dir);
		const pkg = join(tree.nm, "@xiaolikt", `ai-vault-${process.platform}-${process.arch}`, "bin");
		process.env.AI_VAULT_BIN = join(pkg, "ai-vault.exe");
		const bundled = join(ROOT, "node_modules", "@xiaolikt", `ai-vault-${process.platform}-${process.arch}`, "bin", "dialog.exe");
		assert.equal(resolveDialog(), existsSync(bundled) ? bundled : undefined, "the package's own program, or no window");
		copyFileSync(beside, join(pkg, "dialog.exe"));
		assert.equal(resolveDialog(), join(pkg, "dialog.exe"), "the one beside the CLI comes first");

		const own = join(dir, "own.exe");
		writeFileSync(own, "");
		process.env.AI_VAULT_DIALOG = own;
		assert.equal(resolveDialog(), own);
		process.env.AI_VAULT_DIALOG = join(dir, "nowhere.exe");
		assert.equal(resolveDialog(), undefined, "a program that is not there is no window");
	} finally {
		for (const [name, value] of Object.entries(saved)) {
			if (value === undefined) delete process.env[name];
			else process.env[name] = value;
		}
		removeScratch(dir);
	}
});

test("Windows: a bw that exists but will not start is reported as such, not as missing", windowsOnly, async (t) => {
	if (!WIN32) return t.skip();
	// A bw.cmd whose target is not npm's format, first on PATH: it is found, and it cannot start.
	const dir = scratch();
	const saved = { PATH: process.env.PATH, APPDATA: process.env.APPDATA, USERPROFILE: process.env.USERPROFILE };
	try {
		writeFileSync(join(dir, "bw.cmd"), "@ECHO off\r\nsomething that is not npm's wrapper\r\n");
		process.env.PATH = dir;
		process.env.USERPROFILE = join(dir, "home"); // ~/.nvm is searched under it
		// resolveBw caches what it found once; reload the module for this one.
		const mod = await import(`${pathToFileURL(join(ROOT, "packages", "sdk", "src", "bw-core.ts")).href}?fresh=${Date.now()}`);
		const error = await mod.resolveBw().then(() => undefined, (e) => e);
		assert.ok(error, "it must not resolve");
		assert.match(error.message, /does not start|not found/);
	} finally {
		Object.assign(process.env, saved);
		removeScratch(dir);
	}
});

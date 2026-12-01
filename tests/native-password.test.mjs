import assert from "node:assert/strict";
import { execFile, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { cliBinary } from "./helpers.mjs";

const run = promisify(execFile);
const mac = process.platform === "darwin";
const windows = process.platform === "win32";
const observeTimeout = 20_000;

async function macDialogPid(owner, probe, prompt) {
	const deadline = Date.now() + observeTimeout;
	while (Date.now() < deadline && prompt.exitCode === null) {
		const children = await run("/usr/bin/pgrep", ["-x", "-P", String(owner), "osascript"], { timeout: 3000 })
			.then(({ stdout }) => stdout.trim().split(/\s+/).map(Number), (error) => {
				if (error.code === 1) return [];
				throw error;
			});
		if (children.length) {
			const { stdout } = await run(probe, [], { timeout: 3000 });
			const visible = stdout.trim().split(/\s+/).map(Number);
			const pid = children.find((id) => visible.includes(id));
			if (pid) return pid;
		}
		await delay(100);
	}
}

async function windowsDialogPid(owner) {
	// Only this CLI's own WinForms process counts. Its main window handle
	// appears once the real window is visible, even without foreground focus.
	const script = `
		$ErrorActionPreference = 'Stop'
		$deadline = [DateTime]::UtcNow.AddMilliseconds(${observeTimeout})
		while ([DateTime]::UtcNow -lt $deadline -and (Get-Process -Id ${owner} -ErrorAction SilentlyContinue)) {
			$children = Get-CimInstance Win32_Process -Filter "ParentProcessId = ${owner} AND Name = 'dialog.exe'"
			foreach ($child in $children) {
				$dialog = Get-Process -Id $child.ProcessId -ErrorAction SilentlyContinue
				if ($dialog -and $dialog.MainWindowHandle -ne [IntPtr]::Zero) {
					Write-Output $dialog.Id
					exit 0
				}
			}
			Start-Sleep -Milliseconds 100
		}
	`;
	const powershell = join(process.env.SystemRoot ?? "C:/Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
	const { stdout } = await run(powershell, [
		"-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64"),
	], { timeout: observeTimeout + 5000, windowsHide: true });
	return Number(stdout.trim()) || undefined;
}

function bounded(pending, ms, message) {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(message)), ms);
		pending.then(resolve, reject).finally(() => clearTimeout(timer));
	});
}

test("closing the host pipe dismisses the native password window and releases the prompt lock", {
	skip: !(mac || windows) && "requires a macOS or Windows desktop",
	timeout: 160_000,
}, async () => {
	const bin = resolve(cliBinary());
	const temp = mkdtempSync(join(tmpdir(), "ai-vault-native-"));
	const dir = join(temp, "vault");
	// An explicit non-default store puts its session files under the test dir.
	const env = {
		...process.env, AI_VAULT_DIR: join(temp, "unused"),
		AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: "native-password-test", AI_VAULT_LANG: "en",
	};
	const args = ["--dir", dir, "--json"];
	const probe = join(temp, "visible-windows");
	const tryLock = () => spawnSync(bin, [...args, "prompt-lock"], {
		env, input: "", encoding: "utf8", timeout: 5000, windowsHide: true,
	});
	try {
		if (mac) {
			const source = fileURLToPath(new URL("./native/visible-windows.swift", import.meta.url));
			await run("/usr/bin/swiftc", [source, "-o", probe], { timeout: 60_000 });
		}
		for (const options of [[], ["--init"]]) {
			let dialogPid;
			let stdout = "";
			let stderr = "";
			const child = spawn(bin, [...args, "prompt-password", ...options], { env, windowsHide: true });
			const result = new Promise((resolve) => {
				child.once("error", (error) => resolve({ error }));
				child.once("close", (code, signal) => resolve({ code, signal }));
			});
			child.stdin.on("error", () => {}); // The CLI may exit before stdin closes.
			child.stdout.setEncoding("utf8").on("data", (chunk) => { stdout += chunk; });
			child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
			try {
				assert.ok(child.pid, "the real ai-vault CLI starts");
				const observed = mac ? macDialogPid(child.pid, probe, child) : windowsDialogPid(child.pid);
				dialogPid = await Promise.race([observed, result.then(({ error }) => {
					if (error) throw error;
				})]);
				assert.ok(dialogPid, `no visible native password window (requires an interactive desktop): ${stderr}`);
				const busy = tryLock();
				assert.ifError(busy.error);
				assert.equal(busy.status, 1, busy.stderr);
				assert.match(busy.stderr, /another password window is already open/);
				child.stdin.end();
				assert.deepEqual(await bounded(result, 5000, "native password prompt did not exit on EOF"), { code: 4, signal: null });
				assert.match(stderr, /cancelled/);
				assert.equal(stdout, "", "a cancelled prompt returns no password");
				assert.throws(() => process.kill(dialogPid, 0), { code: "ESRCH" }, "the window owner was reaped before the CLI exited");
				dialogPid = undefined;
				assert.equal(existsSync(join(dir, "store.json")), false, "a cancelled password prompt does not initialize the store");
				const sessions = join(dir, "sessions");
				assert.deepEqual(existsSync(sessions) ? readdirSync(sessions) : [], [], "a cancelled prompt creates no session");
			} finally {
				child.stdin.end();
				try {
					await bounded(result, 5000, "native password prompt cleanup timed out");
				} catch {
					child.kill();
					await bounded(result, 3000, "failed to reap the test CLI");
				} finally {
					if (dialogPid) {
						try { process.kill(dialogPid); } catch (error) {
							if (error.code !== "ESRCH") throw error;
						}
					}
				}
			}
		}
		// The second prompt opening proves the first released the lock. Check it
		// is also reusable after the init prompt without opening another window.
		const lock = tryLock();
		assert.ifError(lock.error);
		assert.equal(lock.status, 0, lock.stderr);
		assert.deepEqual(JSON.parse(lock.stdout), { ok: true });
	} finally {
		rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
	}
});

import { spawn, spawnSync } from "node:child_process";
import { constants as fsConstants, accessSync } from "node:fs";
import path from "node:path";
import { childEnv, COPY_TIMEOUT_MS, exec, extensionConfig, systemFile, tail, WIN32 } from "./bw-core.js";

process.once("exit", clearClipboardSync);

export async function dropClipboard(): Promise<void> {
	// A pending copy must clear itself if it completes after this lock.
	clipboardDrops++;
	await clearClipboardIfOwner();
}

// ---------------------------------------------------------------------------
// Clipboard
// ---------------------------------------------------------------------------
type ClipboardBackend = {
	copy: [string, string[]];
	clear: [string, string[]];
	read: [string, string[]];
	/** wl-copy and xclip keep running to own the selection; the others set it and exit. */
	lingers: boolean;
};

/**
 * Windows: Windows PowerShell with WinForms. The value travels as UTF-8
 * bytes on stdin and stdout: never on a command line, and never through the
 * console's code page, which is not UTF-8 on a Chinese Windows.
 */
const PS_CLIP_ARGS = ["-NoProfile", "-NonInteractive", "-STA", "-Command"];
const PS_SET_CLIP =
	"Add-Type -AssemblyName System.Windows.Forms; $stdin = [Console]::OpenStandardInput(); $buffer = New-Object System.IO.MemoryStream; " +
	"$stdin.CopyTo($buffer); $text = [System.Text.Encoding]::UTF8.GetString($buffer.ToArray()); " +
	"if ($text.Length -eq 0) { exit 1 }; [System.Windows.Forms.Clipboard]::SetText($text); exit 0";
const PS_GET_CLIP =
	"Add-Type -AssemblyName System.Windows.Forms; $bytes = [System.Text.Encoding]::UTF8.GetBytes([System.Windows.Forms.Clipboard]::GetText()); " +
	"$stdout = [Console]::OpenStandardOutput(); $stdout.Write($bytes, 0, $bytes.Length); $stdout.Flush(); exit 0";
const PS_CLEAR_CLIP =
	"Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear(); exit 0";

/** Whether an executable is on PATH, so a Wayland session can fall back to X11. */
function commandExists(command: string): boolean {
	for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
		if (!dir) continue;
		for (const name of WIN32 ? [command, `${command}.exe`] : [command]) {
			try {
				accessSync(path.join(dir, name), fsConstants.X_OK);
				return true;
			} catch {
				/* not in this directory */
			}
		}
	}
	return false;
}

export function clipboardBackend(): ClipboardBackend | undefined {
	// An explicit Wayland/X11 display wins on every platform: WSLg and remote
	// sessions can provide wl-clipboard/xclip on Windows too, and the tests use
	// the same selection to exercise the lingering-copy path without a desktop.
	if (process.env.WAYLAND_DISPLAY && commandExists("wl-copy") && commandExists("wl-paste")) {
		return {
			copy: ["wl-copy", []],
			clear: ["wl-copy", ["-c"]],
			read: ["wl-paste", ["--no-newline"]],
			lingers: true,
		};
	}
	if (process.env.DISPLAY && commandExists("xclip")) {
		return {
			copy: ["xclip", ["-selection", "clipboard"]],
			clear: ["xclip", ["-selection", "clipboard", "/dev/null"]],
			read: ["xclip", ["-selection", "clipboard", "-o"]],
			lingers: true,
		};
	}
	if (WIN32) {
		const powershell = systemFile("System32", "WindowsPowerShell", "v1.0", "powershell.exe");
		return {
			copy: [powershell, [...PS_CLIP_ARGS, PS_SET_CLIP]],
			clear: [powershell, [...PS_CLIP_ARGS, PS_CLEAR_CLIP]],
			read: [powershell, [...PS_CLIP_ARGS, PS_GET_CLIP]],
			lingers: false,
		};
	}
	if (process.platform === "darwin") {
		return { copy: ["pbcopy", []], clear: ["pbcopy", []], read: ["pbpaste", []], lingers: false };
	}
	return undefined;
}

let clipboardValue: string | undefined;
/** Set while a copy is in flight, so exit cleanup can still clear it. */
let clipboardPending: string | undefined;
let clipboardTimer: NodeJS.Timeout | undefined;
/**
 * Bumped whenever the clipboard is dropped for good (a lock or an exit), not by
 * the auto-clear timer. A copy that was in flight across a drop puts its value
 * back afterwards, so it compares this and clears again instead of only
 * arming its own timer.
 */
let clipboardDrops = 0;

function clipboardMatches(current: string, value: string): boolean {
	return current === value || current.replace(/[\r\n]+$/, "") === value.replace(/[\r\n]+$/, "");
}

export async function copyToClipboard(value: string): Promise<void> {
	const backend = clipboardBackend();
	if (!backend) throw new Error("No clipboard available (need Wayland, X11, macOS, or Windows PowerShell).");
	const drops = clipboardDrops;
	const [cmd, args] = backend.copy;
	const { promise, resolve, reject } = Promise.withResolvers<void>();
	// A backend that owns the selection stays alive, detached from this process.
	const child = spawn(cmd, args, { stdio: ["pipe", "ignore", "pipe"], detached: backend.lingers, env: childEnv(), windowsHide: true });
	let settled = false;
	let stderr = "";
	const watchdog = setTimeout(() => finish(new Error(`${cmd} did not finish`)), COPY_TIMEOUT_MS);
	const finish = (err?: Error) => {
		if (settled) return;
		settled = true;
		clearTimeout(watchdog);
		if (err) reject(err);
		else {
			child.unref();
			resolve();
		}
	};
	child.stderr?.on("data", (d) => (stderr += d));
	child.on("error", finish);
	child.on("exit", (code) => {
		if (code === 0) finish();
		else finish(new Error(`${cmd} exited with ${code}${stderr ? `: ${tail(stderr, 120)}` : ""}`));
	});
	child.stdin?.on("error", (e) => finish(e instanceof Error ? e : new Error(String(e))));
	child.stdin?.write(value, (err) => {
		if (err) {
			finish(err);
			return;
		}
		child.stdin?.end();
		// A backend that owns the selection never exits: after a moment without an
		// error, the value is in place. Every other backend is waited for, so that
		// a copy that failed is reported and never looks like success.
		if (backend.lingers) setTimeout(() => finish(), 500);
	});
	clipboardPending = value;
	try {
		await promise;
	} catch (e) {
		if (clipboardPending === value) clipboardPending = undefined;
		throw e;
	}
	if (clipboardPending === value) clipboardPending = undefined;
	clearTimeout(clipboardTimer);
	clipboardValue = value;
	clipboardTimer = undefined;
	// A lock or an exit ran while this copy was in flight: the value is back in
	// the clipboard, so it goes again, now and once more in case the copy
	// command has not taken the selection yet.
	if (drops !== clipboardDrops) {
		await clearClipboardIfOwner();
		clipboardValue = value;
		clipboardTimer = setTimeout(() => void clearClipboardIfOwner(), 1000);
		clipboardTimer.unref?.();
		throw new Error("Bitwarden was locked while copying; the clipboard is being cleared.");
	}
	const { clipboardClearSeconds } = await extensionConfig();
	if (clipboardClearSeconds > 0) {
		clipboardTimer = setTimeout(() => void clearClipboardIfOwner(), clipboardClearSeconds * 1000);
		clipboardTimer.unref?.();
	}
}

/** Clear only if the clipboard still holds our value (never wipe a newer user copy). */
async function clearClipboardIfOwner(): Promise<boolean> {
	const value = clipboardValue ?? clipboardPending;
	const backend = clipboardBackend();
	clipboardValue = undefined;
	clipboardPending = undefined;
	if (clipboardTimer) {
		clearTimeout(clipboardTimer);
		clipboardTimer = undefined;
	}
	if (!value || !backend) return false;
	try {
		const r = await exec(backend.read[0], backend.read[1], { timeout: 3000 });
		if (r.code === 0 && r.stdout.length > 0 && !clipboardMatches(r.stdout, value)) return false;
	} catch {
		/* unreadable clipboard: clear anyway (fail-safe) */
	}
	try {
		await exec(backend.clear[0], backend.clear[1], { timeout: 5000, input: "" });
	} catch {
		/* best-effort */
	}
	return true;
}

/** Exit-path cleanup: timers never run after the process exits. */
function clearClipboardSync(): void {
	clipboardDrops++;
	const value = clipboardValue ?? clipboardPending;
	const backend = clipboardBackend();
	clipboardValue = undefined;
	clipboardPending = undefined;
	if (!value || !backend) return;
	try {
		const r = spawnSync(backend.read[0], backend.read[1], { encoding: "utf8", timeout: WIN32 ? 3000 : 1000, env: childEnv(), windowsHide: true });
		if (r.status === 0 && typeof r.stdout === "string" && r.stdout.length > 0 && !clipboardMatches(r.stdout, value)) return;
	} catch {
		/* clear anyway */
	}
	try {
		spawnSync(backend.clear[0], backend.clear[1], { input: "", timeout: WIN32 ? 3000 : 2000, env: childEnv(), windowsHide: true });
	} catch {
		/* best-effort */
	}
}

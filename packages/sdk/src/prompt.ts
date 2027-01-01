/**
 * Desktop dialogs, shared by the local vault and the Bitwarden tools.
 *
 * Linux opens a zenity window; Windows the CLI's own dialog program
 * (`dialog.exe` beside `ai-vault.exe`, the window the CLI opens for the
 * store's master password); macOS nothing of its own (the CLI's windows use
 * osascript). Cancel (exit 1) and our own timeout (exit 5) end the prompt
 * there: they never fall through to a second, terminal prompt. When no window
 * could open at all (zenity or the program missing, an option it rejects, a
 * display or desktop it cannot reach) the host dialog is used instead. Upstream
 * pi shows typed text in the clear; OMP masks it.
 */
import { spawn, spawnSync } from "node:child_process";
import { resolveDialog } from "./cli.js";
import { tr } from "./i18n.js";
import { existsSync } from "node:fs";
import { join } from "node:path";

const DIALOG_MS = 10 * 60_000;
const STDERR_CAP = 16_000;

export interface PromptHost {
	hasUI: boolean;
	ui: {
		input(title: string, placeholder?: string, opts?: { timeout?: number; secret?: boolean; signal?: AbortSignal }): Promise<string | undefined>;
		confirm(title: string, message: string, opts?: { timeout?: number; signal?: AbortSignal }): Promise<boolean>;
	};
}

export function hasDisplay(): boolean {
	return !!(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);
}

/** Stop waiting without requiring a cancellation API from the host UI. */
export function untilAborted<T>(pending: Promise<T>, signal?: AbortSignal): Promise<T | undefined> {
	if (!signal) return pending;
	return new Promise((resolve, reject) => {
		const aborted = () => {
			signal.removeEventListener("abort", aborted);
			resolve(undefined);
		};
		signal.addEventListener("abort", aborted, { once: true });
		if (signal.aborted) aborted();
		void pending.then(resolve, reject).finally(() => signal.removeEventListener("abort", aborted));
	});
}

interface ZenityResult {
	/** False when zenity could not be started. */
	spawned: boolean;
	code: number;
	stdout: string;
	stderr: string;
}

function zenity(args: string[], signal?: AbortSignal): Promise<ZenityResult> {
	const closed: ZenityResult = { spawned: false, code: 1, stdout: "", stderr: "" };
	if (signal?.aborted) return Promise.resolve(closed);
	const { promise, resolve } = Promise.withResolvers<ZenityResult>();
	const group = process.platform !== "win32";
	const child = spawn("zenity", args, { stdio: ["ignore", "pipe", "pipe"], detached: group });
	let out = "";
	let err = "";
	let settled = false;
	let interrupted: number | undefined;
	const finish = (result: ZenityResult) => {
		if (settled) return;
		settled = true;
		clearTimeout(timer);
		signal?.removeEventListener("abort", onAbort);
		resolve(result);
	};
	const stop = (code: number) => {
		interrupted = code;
		if (group && child.pid) {
			try {
				process.kill(-child.pid, "SIGKILL");
			} catch {
				child.kill("SIGKILL");
			}
		} else {
			child.kill("SIGKILL");
		}
	};
	const onAbort = () => stop(1);
	const timer = setTimeout(() => stop(5), DIALOG_MS);
	signal?.addEventListener("abort", onAbort, { once: true });
	// Both pipes must be drained, or a chatty GTK fills one and blocks the dialog.
	child.stdout?.on("data", (chunk: Buffer | string) => {
		if (out.length < 256_000) out += chunk;
	});
	child.stderr?.on("data", (chunk: Buffer | string) => {
		if (err.length < STDERR_CAP) err += chunk;
	});
	child.on("error", (e: NodeJS.ErrnoException) => {
		// ENOENT or a failed spawn: the caller may use the host dialog.
		finish({ spawned: false, code: e.code === "ENOENT" ? 127 : -1, stdout: "", stderr: "" });
	});
	child.on("close", (code) => finish(interrupted === undefined
		? { spawned: true, code: code ?? -1, stdout: out, stderr: err }
		: { spawned: true, code: interrupted, stdout: "", stderr: "" }));
	return promise;
}

/** One answer of the Windows dialog program, as it writes it on stdout. */
interface WindowAnswer {
	ok?: boolean;
	cancelled?: boolean;
	value?: string;
	/** Empty when there was no screen to put a window on. */
	on?: string;
}

/**
 * Ask the Windows dialog program, the way the CLI does
 * (crates/ai-vault/src/dialog.rs): one JSON request on its stdin, one JSON
 * answer on its stdout, both UTF-8.
 *
 *   {"kind":"password"|"text"|"confirm","title":…,"label":…,"mask":bool,
 *    "reveal":bool,"ok":…,"cancel":…,"show":…,"allow":…,"deny":…,"parent":pid}
 *   -> {"ok":bool,"cancelled":bool,"value":"…","on":"a screen"|""}
 *
 * `parent` is this process: the window closes by itself if the host dies while
 * it is open. `undefined` comes back when no window could be asked (the program
 * would not start, or answered nothing we can read): the caller uses the host
 * dialog then. A cancel, and our own timeout, are answers and end the prompt.
 *
 * The program is started without `windowsHide`. That flag puts SW_HIDE into a
 * child's STARTUPINFO, and Windows applies it to the first window the child
 * shows: one control of the dialog, a different one each time, which then
 * draws nothing and cannot be focused.
 */
function windowsDialog(program: string, request: Record<string, unknown>, signal?: AbortSignal): Promise<WindowAnswer | undefined> {
	if (signal?.aborted) return Promise.resolve(undefined);
	const { promise, resolve } = Promise.withResolvers<WindowAnswer | undefined>();
	const child = spawn(program, [], { stdio: ["pipe", "pipe", "pipe"], windowsHide: false });
	let out = "";
	let settled = false;
	let interrupted = false;
	const finish = (answer: WindowAnswer | undefined) => {
		if (settled) return;
		settled = true;
		clearTimeout(timer);
		signal?.removeEventListener("abort", onAbort);
		resolve(answer);
	};
	// The window is that program's whole life: killing it closes the window and
	// leaves nothing on the desktop for a call that was cancelled.
	const onAbort = () => {
		child.kill("SIGKILL");
	};
	const timer = setTimeout(() => {
		interrupted = true;
		child.kill("SIGKILL");
	}, DIALOG_MS);
	signal?.addEventListener("abort", onAbort, { once: true });
	// The child may exit before it reads stdin, including on a kill.
	child.stdin.on("error", () => undefined);
	child.stdout.setEncoding("utf8");
	child.stdout.on("data", (chunk: string) => {
		if (out.length < 64_000) out += chunk;
	});
	// Drained, not read: a window says nothing on stderr that a terminal should show.
	child.stderr.resume();
	child.on("error", () => finish(undefined)); // ENOENT or a refused spawn
	child.on("close", () => {
		if (signal?.aborted) return finish(undefined);
		if (interrupted) return finish({ cancelled: true, on: "a screen" });
		if (!out.trim().startsWith("{")) return finish(undefined);
		try {
			const answer = JSON.parse(out) as WindowAnswer;
			finish(typeof answer === "object" && answer !== null ? answer : undefined);
		} catch {
			finish(undefined);
		}
	});
	child.stdin.end(`${JSON.stringify(request)}\n`);
	return promise;
}

/**
 * Ask the window there is for a prompt of the extension's own: `undefined`
 * when there is none to ask. Linux has zenity, asked by the functions below;
 * Windows the CLI's dialog program; macOS nothing.
 */
async function askWindow(
	kind: "password" | "text" | "confirm",
	title: string,
	label: string,
	reveal: boolean,
	signal?: AbortSignal,
): Promise<WindowAnswer | undefined> {
	if (process.platform !== "win32") return undefined;
	const program = resolveDialog();
	if (!program) return undefined;
	return windowsDialog(program, {
		kind,
		title,
		label,
		mask: kind === "password",
		reveal: kind === "password" && reveal,
		ok: tr("OK", "确定"),
		cancel: tr("Cancel", "取消"),
		show: tr("Show", "显示"),
		allow: tr("Allow", "允许"),
		deny: tr("Deny", "拒绝"),
		parent: process.pid,
	}, signal);
}

/**
 * True when the configured display looks usable. Only consulted when zenity
 * exits 1 with no output at all: that is either a cancel (display fine) or a
 * silent start failure (display unreachable).
 */
function displayReachable(): boolean {
	if (process.env.WAYLAND_DISPLAY) {
		const runtime = process.env.XDG_RUNTIME_DIR;
		return !!runtime && existsSync(join(runtime, process.env.WAYLAND_DISPLAY));
	}
	if (!process.env.DISPLAY) return false;
	const probe = spawnSync("xdpyinfo", [], { stdio: "ignore", timeout: 1500 });
	// If the probe itself cannot run, do not turn a normal cancel into a second prompt.
	return probe.error ? true : probe.status === 0;
}

/**
 * True when no dialog ran. Exit 1 is ambiguous on some zenity builds (cancel
 * and a failed start both use it), so stderr decides: GTK's own diagnostics
 * carry a `(zenity:PID): Gtk-WARNING` prefix; any other line, or a display
 * failure, means the window never opened. With no output at all, a display
 * that cannot be reached is the one remaining signal; otherwise it is a cancel.
 */
function failedToOpen(result: ZenityResult): boolean {
	if (!result.spawned) return true;
	if (result.code === 0 || result.code === 5) return false;
	if (result.code === 1 && result.stdout === "" && result.stderr === "") return !displayReachable();
	if (/cannot open display|unable to (?:open|init)|failed to (?:open|init)/i.test(result.stderr)) return true;
	const gtkDiagnostic = /^\**\s*\(\w+:\d+\):\s+[\w-]+-(?:WARNING|CRITICAL|MESSAGE|DEBUG)\b/;
	return result.stderr.split(/\r?\n/).some((line) => line.trim() !== "" && !gtkDiagnostic.test(line));
}

/**
 * Make a model-supplied value safe to put in a confirm window.
 *
 * The window is the one place the user reads what they are approving, so an
 * entry name or reason that carries newlines could otherwise forge a whole
 * second message ("请求方: 主会话 / 已授权, 点允许"). One line, bounded
 * length, control characters gone.
 */
export function forDialog(value: string, max = 80): string {
	const oneLine = value.replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, " ").replace(/\s+/g, " ").trim();
	return oneLine.length > max ? `${oneLine.slice(0, max - 1)}…` : oneLine;
}

/** What the window may add to a secret prompt. */
export interface SecretOptions {
	/** The link that shows what was typed: for a master password, where a typo
	 * is expensive, not for an entry's own. */
	reveal?: boolean;
}

/**
 * Secret entry. Empty and cancel are both "no value".
 * The window comes first where there is one; the host dialog only when no
 * window could open.
 */
export async function promptSecret(
	ctx: PromptHost | undefined,
	title: string,
	label: string,
	signal?: AbortSignal,
	withDesktopLock?: (ask: () => Promise<ZenityResult>) => Promise<ZenityResult | undefined>,
	options: SecretOptions = {},
): Promise<string | undefined> {
	if (signal?.aborted) return undefined;
	if (process.platform === "win32") {
		const answer = await askWindow("password", title, label, options.reveal === true, signal);
		if (signal?.aborted) return undefined;
		// `on` empty: no screen, the host dialog is asked below. Anything else
		// is an answer, a cancel included.
		if (answer && answer.on !== "") return answer.ok && answer.value ? answer.value : undefined;
	}
	if (hasDisplay()) {
		const ask = () => zenity(
			["--password", `--title=${title} — ${label}`, "--width=420", `--timeout=${DIALOG_MS / 1000}`],
			signal,
		);
		const result = await (withDesktopLock ? withDesktopLock(ask) : ask());
		if (signal?.aborted || !result) return undefined;
		if (!failedToOpen(result)) {
			const value = result.stdout.replace(/[\r\n]+$/, "");
			return result.code === 0 && value ? value : undefined;
		}
		if (signal?.aborted) return undefined;
	}
	if (ctx?.hasUI) {
		const value = await untilAborted(ctx.ui.input(title, label, { timeout: DIALOG_MS, secret: true, signal }), signal);
		if (signal?.aborted) return undefined;
		return value && value.length > 0 ? value : undefined;
	}
	return undefined;
}

/** Plain text entry. Cancel is undefined; confirming an empty field is "". */
export async function promptText(
	ctx: PromptHost | undefined,
	title: string,
	label: string,
	signal?: AbortSignal,
): Promise<string | undefined> {
	if (signal?.aborted) return undefined;
	if (process.platform === "win32") {
		const answer = await askWindow("text", title, label, false, signal);
		if (signal?.aborted) return undefined;
		if (answer && answer.on !== "") return answer.ok ? answer.value ?? "" : undefined;
	}
	if (hasDisplay()) {
		const result = await zenity(
			["--entry", `--title=${title}`, `--text=${label}`, "--width=480", "--no-markup", `--timeout=${DIALOG_MS / 1000}`],
			signal,
		);
		if (!failedToOpen(result)) return result.code === 0 ? result.stdout.replace(/[\r\n]+$/, "") : undefined;
		if (signal?.aborted) return undefined;
	}
	if (ctx?.hasUI) {
		const value = await untilAborted(ctx.ui.input(title, label, { timeout: DIALOG_MS, signal }), signal);
		if (signal?.aborted) return undefined;
		return value;
	}
	return undefined;
}

/**
 * Yes/no window. Deny and timeout are false and do not fall through.
 * When no window could open, the host confirm dialog is asked instead.
 */
export async function confirmWindow(
	ctx: PromptHost | undefined,
	title: string,
	message: string,
	signal?: AbortSignal,
): Promise<boolean> {
	if (signal?.aborted) return false;
	if (process.platform === "win32") {
		const answer = await askWindow("confirm", title, message, false, signal);
		if (signal?.aborted) return false;
		if (answer && answer.on !== "") return answer.ok === true;
	}
	if (hasDisplay()) {
		const result = await zenity(
			[
				"--question",
				`--title=${title}`,
				"--text",
				message,
				"--no-markup",
				"--width=520",
				"--default-cancel",
				`--ok-label=${tr("Allow", "允许")}`,
				`--cancel-label=${tr("Deny", "拒绝")}`,
				`--timeout=${DIALOG_MS / 1000}`,
			],
			signal,
		);
		if (!failedToOpen(result)) return result.code === 0;
		if (signal?.aborted) return false;
	}
	if (ctx?.hasUI) {
		const ok = await untilAborted(ctx.ui.confirm(title, message, { timeout: DIALOG_MS, signal }), signal);
		if (signal?.aborted) return false;
		return ok === true;
	}
	return false;
}

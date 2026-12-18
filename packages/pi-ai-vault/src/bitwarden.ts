/**
 * Bitwarden half of ai-vault — deliver vault secrets to processes, not to the LLM.
 *
 * Security model
 * ==============
 * - Master password: asked in a desktop window, or the host's input dialog
 *   when no window can open (prompt.ts). Lives in memory only for the duration
 *   of one `bw unlock` call, passed via env var (never argv). The session key
 *   (BW_SESSION) stays in this process's memory: never on disk, never in the
 *   bash environment, never in logs or results.
 * - One unlock per session or subagent: omp rebinds the extension for each, and
 *   every binding owns its session key. A subagent or a second session cannot
 *   use an unlock that is not its own.
 * - bw_inject (pi only): fetches a secret and injects it as an env var into
 *   this binding's bash tool (createBashTool's spawnHook). The model never
 *   sees the value. A tool_result scrubber replaces every active secret
 *   (raw/base64/base64url/URL/hex, plus details/structuredContent) in ALL tool
 *   results before they reach the model (catches `echo $VAR`).
 * - bw_run: runs one command with the secret in its environment. This is the
 *   OMP path (OMP discards spawnHook env), and also works on pi. Output is
 *   scrubbed; nothing is persisted after the command exits.
 * - Every confirmation names the entry that was really matched, not the
 *   model's reference. Only the listing's metadata is used to build it; the
 *   entry's fields are fetched by id after the user has agreed.
 * - bw_clipboard: copies a secret to the system clipboard, auto-cleared after
 *   the configured delay and on lock/exit (only if it still holds our value).
 *   The copied value also joins the scrub list, so reading it back with
 *   pbpaste/xclip/wl-paste in a later tool result does not leak it.
 * - bw_reveal (off by default, per-call confirmation): returns a secret in
 *   plain text. The value then transits the LLM provider and the session file —
 *   that is inherent, hence every reveal needs explicit approval.
 * - Auto-lock: configurable idle timeout (config.json, default: session-lifetime,
 *   i.e. unlock once per session); always on /bw lock and when the session is
 *   left (/new, /fork, exit; a /resume keeps it when keepOnResume is set).
 *   `bw lock` is global, so it runs only when the last binding releases its
 *   key; one session's lock cannot invalidate another session's unlock.
 * - Audit log: ~/.bw/pi-extension/audit.log (timestamps, session/subagent
 *   labels, item names, env var names, allow/deny — never secret values;
 *   rotated at 1 MiB).
 * - Config: ~/.bw/pi-extension/config.json (autoLockMinutes, keepOnResume,
 *   clipboardClearSeconds, allowReveal, maxInjectedEnv).
 *
 * Requires: bitwarden CLI (`bw`), logged in (`bw login`).
 * Browser filling works via agent-browser: agent-browser fill @ref "$VAR"
 *   (the value never enters the conversation).
 */

import { spawn, spawnSync } from "node:child_process";
import { constants as fsConstants, accessSync, existsSync, promises as fs } from "node:fs";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
import type { ExtensionAPI, ExtensionContext, ToolDefinition, ToolResultEventResult } from "@earendil-works/pi-coding-agent";
import { createBashTool } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { bitwardenItems, filterItems, isSecretField, ITEM_TYPES, localItemToBitwarden } from "./import-map.js";
import {
	approveItem,
	auditEvent,
	bwStatus,
	childEnv,
	COPY_TIMEOUT_MS,
	createBitwardenItem,
	deleteBitwardenItem,
	ensureUnlocked,
	exec,
	FIELD_RE,
	findBitwardenFolder,
	getItemById,
	killTree,
	listItems,
	lock as lockBitwardenCore,
	lookupBitwardenItem,
	newBwState,
	normalizeEnvName,
	OUTPUT_CAP,
	planCustomFields,
	pullBitwardenItems,
	queryBitwarden,
	rememberScrubValue,
	resolveBw,
	saveLocalItemToBitwarden,
	scrubValues,
	secretsToAsk,
	secretOf,
	systemFile,
	tail,
	touchActivity,
	WIN32,
	type BitwardenDeleteResult,
	type BwHost,
	type BwState,
} from "./bw-core.js";
// What the rest of the extension (index.ts) takes from the Bitwarden side.
export {
	auditEvent,
	createBitwardenItem,
	deleteBitwardenItem,
	findBitwardenFolder,
	lookupBitwardenItem,
	newBwState,
	normalizeEnvName,
	OUTPUT_CAP,
	planCustomFields,
	pullBitwardenItems,
	queryBitwarden,
	saveLocalItemToBitwarden,
	secretsToAsk,
	type BitwardenCreateRequest,
	type BitwardenDeleteResult,
	type BitwardenFolder,
	type BitwardenHit,
	type BitwardenMeta,
	type BitwardenSaveOptions,
	type BitwardenSaveResult,
	type BwState,
} from "./bw-core.js";
import type { Draft, Field, ItemType, VaultItem } from "./types.js";
import { onSessionLeave, sessionLabel, withTier } from "./host.js";
import { confirmWindow, hasDisplay, promptSecret } from "./prompt.js";
import { npmShimLaunch, type CliLaunch } from "./cli.js";
import { getSettingsSafe, settingsCli, type Settings, type SettingsAuth } from "./settings.js";
import { tr } from "./i18n.js";
import { scrubDeep, scrubText } from "./scrub.js";

/**
 * The extension's own knobs (idle lock, clipboard, injected variables,
 * reveal) are settings in the store now, like every other switch: one machine,
 * one answer, inside the ciphertext. A locked store means the defaults.
 */
async function extensionConfig(): Promise<Settings["extension"]> {
	return (await getSettingsSafe()).extension;
}

/** Env names the model may never claim (shell/loader injection vectors + Bitwarden internals). */
process.once("exit", () => {
	clearClipboardSync();
});

// ---------------------------------------------------------------------------
// The host: pi's windows, its session label, its timer
// ---------------------------------------------------------------------------
/**
 * The Bitwarden core's view of pi. Built per call: the context it reads the
 * session label from is the context of that call.
 */
export function bitwardenHost(ctx: ExtensionContext | undefined): BwHost {
	return {
		askMasterPassword: (signal) => askMasterPassword(ctx, signal),
		confirm: (title, message, signal) => confirmWindow(ctx, title, message, signal),
		sessionLabel: sessionLabel(ctx),
		setInterval: (tick, ms) => {
			// A timer made through omp's context is cleared for us on session_shutdown.
			const host = ctx as { setInterval?: (callback: () => void, ms?: number) => NodeJS.Timeout } | undefined;
			return (host?.setInterval ? host.setInterval(tick, ms) : setInterval(tick, ms)) as unknown as ReturnType<BwHost["setInterval"]>;
		},
		onLock: async () => {
			// From here on the clipboard is not ours to keep: a copy still in
			// flight must clear again when it lands (see copyToClipboard).
			clipboardDrops++;
			await clearClipboardIfOwner();
		},
	};
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
function safeStatus(ctx: ExtensionContext | undefined, text: string | undefined): void {
	try {
		ctx?.ui.setStatus("bitwarden", text);
	} catch {
		/* runner may be inactive */
	}
}

let bashLaunch: CliLaunch | undefined;

/**
 * The shell `bw_run` runs a command in. Git for Windows keeps `bash.exe` in
 * `<install>\bin` and does not put that on PATH (`git.exe` is what is found
 * there), so the installation git.exe came from is searched as well.
 * Exported for tests.
 */
export function resolveBash(): CliLaunch {
	if (bashLaunch) return bashLaunch;
	bashLaunch = { program: "bash", pre: [] };
	if (WIN32) {
		const onPath = (exe: string): string | undefined => {
			for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
				if (dir && existsSync(path.join(dir, exe))) return path.join(dir, exe);
			}
			return undefined;
		};
		const roots = [process.env.ProgramFiles, process.env["ProgramFiles(x86)"], process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, "Programs")];
		bashLaunch.program =
			onPath("bash.exe") ??
			bashBeside(onPath("git.exe")) ??
			roots.filter((base): base is string => !!base).map((base) => path.join(base, "Git", "bin", "bash.exe")).find((candidate) => existsSync(candidate)) ??
			"bash";
	}
	return bashLaunch;
}

/** `<install>\bin\bash.exe`, from whichever directory of a Git for Windows installation one starts. */
function bashBeside(gitExe: string | undefined): string | undefined {
	for (let dir = gitExe && path.dirname(gitExe); dir; dir = path.dirname(dir)) {
		const candidate = path.join(dir, "bin", "bash.exe");
		if (existsSync(candidate)) return candidate;
		if (path.dirname(dir) === dir) break;
	}
	return undefined;
}

/**
 * Run one shell command with a secret in its environment and scrub the value
 * (and its common encodings) from what the command prints. The value itself
 * never enters the returned result. Shared by `bw_run` and `vault_run`.
 */
export async function runWithSecret(opts: {
	envName: string;
	value: string;
	command: string;
	cwd: string;
	timeoutMs: number;
	signal?: AbortSignal;
}): Promise<{ code: number; output: string; truncated: boolean }> {
	rememberScrubValue(opts.envName, opts.value);
	const bash = resolveBash();
	const r = await exec(bash.program, [...bash.pre, "-c", opts.command], {
		env: { [opts.envName]: opts.value },
		cwd: opts.cwd,
		timeout: opts.timeoutMs,
		signal: opts.signal,
		group: true,
	});
	const raw = [r.stdout, r.stderr].filter((s) => s.length > 0).join("\n");
	const scrubbed = scrubText(raw, scrubValues.values()).text;
	const output =
		scrubbed.length > 32_000
			? `... (truncated to the last 32000 chars)\n${scrubbed.slice(-32_000)}`
			: scrubbed;
	return { code: r.code, output, truncated: r.truncated };
}

/** The Bitwarden master password, in a window or the host's input dialog. */
async function askMasterPassword(ctx: ExtensionContext | undefined, signal?: AbortSignal): Promise<string> {
	const pw = await promptSecret(
		ctx,
		tr("Bitwarden · master password", "Bitwarden · 主密码"),
		tr("unlock the Bitwarden vault", "解锁 Bitwarden 保险库"),
		signal,
		undefined,
		{ reveal: true },
	);
	if (pw) return pw;
	if (signal?.aborted) throw new Error("Cancelled.");
	if (!hasDisplay() && !ctx?.hasUI) {
		throw new Error(
			"No way to prompt for the master password (no desktop, no interactive UI). Run /bw unlock in an interactive session.",
		);
	}
	throw new Error("Master password prompt cancelled.");
}

function injectedListText(st: BwState): string {
	if (st.injected.size === 0) return "(none)";
	return [...st.injected.entries()].map(([env, r]) => `$${env} ← "${r.item}" (${r.field})`).join(", ");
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

async function copyToClipboard(value: string): Promise<void> {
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

/** The exact file shape pi's bash tool writes for truncated output. */
const ARTIFACT_RE = /^pi-bash-[0-9a-f]{16}\.log$/;

/** A path is only an output artifact if it is one of bash's files in the OS temp dir. */
function artifactPath(details: unknown): string | undefined {
	if (!details || typeof details !== "object" || !("fullOutputPath" in details)) return undefined;
	const file = (details as { fullOutputPath?: unknown }).fullOutputPath;
	if (typeof file !== "string" || !file) return undefined;
	const resolved = path.resolve(file);
	if (path.dirname(resolved) !== path.resolve(tmpdir())) return undefined;
	if (!ARTIFACT_RE.test(path.basename(resolved))) return undefined;
	return resolved;
}

/**
 * Bash truncation can leave the full output in a file; scrub that copy too.
 * Only bash's own temp artifact is touched: a tool cannot use `fullOutputPath`
 * to make the extension delete or rewrite an arbitrary file.
 */
async function scrubArtifact(toolName: string, details: unknown): Promise<void> {
	if (toolName !== "bash") return;
	const file = artifactPath(details);
	if (!file) return;
	let handle: Awaited<ReturnType<typeof fs.open>> | undefined;
	try {
		// O_NOFOLLOW: never read or rewrite through a symlink placed in the temp dir.
		handle = await fs.open(file, fsConstants.O_RDWR | fsConstants.O_NOFOLLOW);
		const stat = await handle.stat();
		if (!stat.isFile()) return;
		if (stat.size > OUTPUT_CAP) {
			await fs.rm(file, { force: true });
			return;
		}
		const raw = await handle.readFile({ encoding: "utf-8" });
		const { text, changed } = scrubText(raw, scrubValues.values());
		if (changed) {
			await handle.truncate(0);
			await handle.write(text, 0, "utf-8");
		}
	} catch {
		/* artifact already gone, unreadable, or not a regular file */
	} finally {
		if (handle) await handle.close().catch(() => {});
	}
}

// ---------------------------------------------------------------------------
// Extension
// ---------------------------------------------------------------------------
const itemField = {
	item: Type.String({ description: "Item name or id (see bw_list)" }),
	field: Type.Optional(
		Type.String({
			description:
				"password | totp (seed) | code (rotating TOTP code) | notes | field:<customFieldName> (default: password)",
		}),
	),
};
const bwListParams = Type.Object({
	search: Type.Optional(Type.String({ description: "Substring filter on name, username, or URI" })),
	offset: Type.Optional(Type.Number({ description: "Rows to skip (default 0)" })),
	limit: Type.Optional(Type.Number({ description: "Rows to return (default 60, max 200)" })),
});
const bwInjectParams = Type.Object({
	...itemField,
	env: Type.String({ description: "Env var name for bash commands, e.g. MYAPP_TOKEN" }),
});
const bwRunParams = Type.Object({
	...itemField,
	env: Type.Optional(Type.String({ description: "Env var name available to the command (default VAULT_SECRET)" })),
	command: Type.String({ description: "Shell command; use $VAULT_SECRET for the value" }),
	cwd: Type.Optional(Type.String({ description: "Working directory (default: current session cwd)" })),
	timeout: Type.Optional(Type.Number({ description: "Seconds (default 120, max 600)" })),
});
const bwSecretParams = Type.Object(itemField);
const bwRevealParams = Type.Object({
	...itemField,
	reason: Type.String({ description: "Why the plain-text value is needed (shown to the user)" }),
});
const bwDeleteParams = Type.Object({
	item: Type.String({ description: "Item name or id (see bw_list); must match exactly one item" }),
	permanent: Type.Optional(
		Type.Boolean({
			description:
				"false (default): the item goes to Bitwarden's trash, where it can be restored for 30 days. true: gone for good.",
		}),
	),
});

/**
 * Register the Bitwarden tools for one binding. `st` is that binding's own
 * state (see BwState), so nothing here can reach another session's unlock.
 */
export function registerBitwarden(pi: ExtensionAPI, st: BwState, ompHost: boolean): void {
	// pi honors createBashTool's spawnHook. OMP already has its own bash tool and
	// discards that env, so registering another bash would only shadow it.
	if (!ompHost) {
		const bashTool = createBashTool(process.cwd(), {
			spawnHook: ({ command, cwd, env }) => {
				// A BW_SESSION exported in the user's shell must not reach bash.
				for (const name of Object.keys(env)) if (name.startsWith("BW_")) delete env[name];
				// Same for Ente's unattended vault key / export password: the model's
				// shell must not be able to open Ente Auth with what the user exported.
				for (const name of ["ENTE_CLI_VAULT_KEY", "ENTE_CLI_PASSWORD"]) delete env[name];
				for (const [name, rec] of st.injected) env[name] = rec.value;
				return { command, cwd, env };
			},
		});
		pi.registerTool({ ...bashTool } as any);
	}

	// Bash activity counts toward the idle auto-lock.
	pi.on("tool_call", async (event) => {
		if (event.toolName === "bash") touchActivity(st);
		return undefined;
	});

	// --- bw_list: vault map without secrets ---
	const delivery = ompHost ? "bw_run" : "bw_inject";
	const bwList: ToolDefinition<typeof bwListParams> = {
		name: "bw_list",
		label: "Bitwarden list",
		description:
			"List Bitwarden vault items: name, username, URI, id. NEVER returns passwords, TOTP, notes or field values. " +
			"Search matches item name, username, or URI. Paginated with offset/limit. " +
			`First use in a session prompts for the Bitwarden master password (unlock). Use it to find item names/ids before ${delivery} or vault_import. ` +
			"This reads Bitwarden live; vault_list is the separate local ai-vault store.",
		promptSnippet: "List Bitwarden items (no secrets)",
		promptGuidelines: [
			`Use bw_list to find Bitwarden item names/ids, then ${delivery} to pass a credential to a command.`,
		],
		parameters: bwListParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const session = await ensureUnlocked(st, bitwardenHost(ctx), signal);
			const offsetInput = params.offset;
			const limitInput = params.limit;
			const offset =
				typeof offsetInput === "number" && Number.isFinite(offsetInput)
					? Math.max(0, Math.trunc(offsetInput))
					: 0;
			const limit =
				typeof limitInput === "number" && Number.isFinite(limitInput)
					? Math.min(200, Math.max(1, Math.trunc(limitInput)))
					: 60;
			let items = [...(await listItems(st, session, signal))].sort((a, b) => a.name.localeCompare(b.name));
			const query = (params.search ?? "").trim().toLowerCase();
			if (query) {
				items = items.filter((i) => `${i.name}\n${i.username}\n${i.uri}`.toLowerCase().includes(query));
			}
			const page = items.slice(offset, offset + limit);
			const lines = page.map(
				(i) => `${i.name || "?"} | user: ${i.username || "-"} | uri: ${i.uri || "-"} | id: ${i.id}`,
			);
			const range = page.length > 0 ? `${offset + 1}-${offset + page.length} of ` : "0 of ";
			const more =
				offset + page.length < items.length
					? `\n... ${items.length - offset - page.length} more (use offset=${offset + page.length})`
					: "";
			const text =
				`${range}${items.length} item(s)${query ? ` matching "${params.search}"` : ""}:\n` +
				lines.join("\n") +
				more;
			return { content: [{ type: "text", text }], details: { count: items.length, offset, limit } };
		},
	};
	pi.registerTool(withTier(bwList, "read"));

	// --- bw_delete: removes an item; always asks, naming what it resolved to ---
	const bwDelete: ToolDefinition<typeof bwDeleteParams, BitwardenDeleteResult> = {
		name: "bw_delete",
		label: "Bitwarden: delete an item",
		description:
			"Delete one item from Bitwarden (bw delete item). Asks for confirmation on every call, naming the item that was really matched; a denial is final, do not retry. " +
			"By default the item goes to Bitwarden's trash, where it can be restored for 30 days; permanent: true deletes it for good. " +
			"An entry in the local ai-vault store that came from this item keeps its (now dangling) copy: it is not deleted here. " +
			"Never returns secret values.",
		promptSnippet: "Delete a Bitwarden item after the user confirms; trash by default, permanent only when asked.",
		promptGuidelines: [
			"Only call bw_delete when the user asked for that item to be deleted; say whether it will be trashed or permanently deleted.",
			"A local ai-vault entry that was imported from the item is a separate copy; ask before removing that too (vault remove).",
		],
		parameters: bwDeleteParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const gone = await deleteBitwardenItem(st, bitwardenHost(ctx), params.item, { permanent: params.permanent }, signal);
			const where = gone.permanent ? "permanently deleted from Bitwarden" : "moved to Bitwarden's trash (restorable there for 30 days)";
			const who = gone.username ? ` (user: ${gone.username})` : "";
			return {
				content: [{ type: "text", text: `${gone.name}${who} ${where}. (${gone.id})` }],
				details: gone,
			};
		},
	};
	pi.registerTool(withTier(bwDelete, "write"));

	// --- bw_inject: secret -> bash env, model never sees the value ---
	// OMP drops the bash spawnHook env, so there the tool is not offered at all.
	if (!ompHost) {
		const bwInject: ToolDefinition<typeof bwInjectParams> = {
			name: "bw_inject",
			label: "Bitwarden inject",
			description:
				"Fetch a Bitwarden secret and inject it as an environment variable into bash tool commands. " +
				"The VALUE IS NEVER SHOWN to you nor stored in the conversation; reference it as $VAR in later bash commands. " +
				"Requires user confirmation per injection when bitwarden.confirm is on (the default). Use when a command needs a credential (API token, docker login, git push, ...). " +
				"Browser filling: agent-browser fill @ref \"$VAR\" types it into a form without the value entering the conversation. " +
				"Prefer this over bw_reveal. field: 'password' (default) | 'totp' (seed) | 'code' (rotating TOTP code) | 'notes' | 'field:<customFieldName>'.",
			promptSnippet: "Pass a Bitwarden secret to bash via env var (value hidden from model)",
			promptGuidelines: [
				"Use bw_inject when a bash command needs a Bitwarden credential; never ask the user to paste secrets into chat.",
				"To fill a browser login with agent-browser: bw_inject the secret, then run agent-browser fill @ref \"$VAR\" — the value stays out of the conversation.",
				"For repeated browser logins, import once with: printenv $VAR | agent-browser auth save <name> --username <user> --password-stdin — afterwards agent-browser auth login <name> needs no secret.",
			],
			parameters: bwInjectParams,
			async execute(_id, params, signal, _onUpdate, ctx) {
				const field = (params.field ?? "password").trim();
				if (!FIELD_RE.test(field)) {
					throw new Error(`Invalid field "${field}". Use password | totp | code | notes | field:<name>.`);
				}
				const envName = normalizeEnvName(params.env);
				const cfg = await extensionConfig();
				if (!st.injected.has(envName) && st.injected.size >= cfg.maxInjectedEnv) {
					throw new Error(`Too many injected vars (max ${cfg.maxInjectedEnv}). Run /bw clear to drop some.`);
				}

				const replaced = st.injected.get(envName);
				const approved = await approveItem(
					st,
					bitwardenHost(ctx),
					"inject",
					"Bitwarden: inject secret into AI bash environment",
					params.item,
					field,
					`Env:     $${envName}` +
						(replaced ? `\nReplaces: "${replaced.item}" (${replaced.field})` : "") +
						`\n\nCommands run by the AI in this session will see $${envName}.` +
						`\nThe value itself is never shown to the AI nor stored in the chat.` +
						`\nDropped on ` +
						(cfg.autoLockMinutes > 0
							? `idle lock (${cfg.autoLockMinutes} min) or /bw lock`
							: `/bw lock or session end`) +
						`.`,
					signal,
				);
				if (!approved) throw new Error("User declined the injection.");

				const { value, itemId, itemName } = await secretOf(approved.session, approved.item, field, signal);
				st.injected.set(envName, { value, item: itemName, field, at: Date.now() });
				rememberScrubValue(envName, value);
				await auditEvent("inject", `allow env=${envName} item="${itemName}" (${itemId}) field=${field}`, st.sessionLabel);
				safeStatus(ctx, `🔓 bw: ${st.injected.size} env var(s)`);
				const weak =
					value.length < 6
						? " WARNING: this value is shorter than 6 characters, so tool output cannot be reliably scrubbed."
						: "";

				return {
					content: [
						{
							type: "text",
							text:
								`Injected $${envName} (item "${itemName}", field ${field}) into the bash environment. ` +
								`Use $${envName} in bash commands. Do NOT try to print, echo, or exfiltrate it — output is scrubbed.${weak} ` +
								`Active injected vars: ${injectedListText(st)}`,
						},
					],
					details: { env: envName, item: itemName, field },
				};
			},
		};
		pi.registerTool(bwInject);
	}

	// --- bw_run: one command with the secret in its env (works on OMP) ---
	const bwRun: ToolDefinition<typeof bwRunParams> = {
		name: "bw_run",
		label: "Bitwarden run",
		description:
			"Run a shell command with a Bitwarden secret in its environment as $VAULT_SECRET (or a chosen env name). " +
			"The value never enters the conversation; stdout/stderr are scrubbed. Confirmation follows bitwarden.confirm (default on). " +
			"Use this on OMP (where bw_inject is unavailable) or when the secret should live for exactly one command. " +
			"field: 'password' (default) | 'totp' (seed) | 'code' (rotating TOTP) | 'notes' | 'field:<customFieldName>'.",
		promptSnippet: "Run one command with a Bitwarden secret in its env (value hidden)",
		promptGuidelines: [
			"Use bw_run for a command that needs a Bitwarden credential; reference it as $VAULT_SECRET.",
			"Never print or echo the value; prefer piping it into the consumer (e.g. --password-stdin).",
		],
		parameters: bwRunParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const field = (params.field ?? "password").trim();
			if (!FIELD_RE.test(field)) {
				throw new Error(`Invalid field "${field}". Use password | totp | code | notes | field:<name>.`);
			}
			if (!params.command.trim()) throw new Error("Command is empty.");
			const envName = normalizeEnvName(params.env ?? "VAULT_SECRET");
			const timeoutInput = params.timeout;
			const seconds =
				typeof timeoutInput === "number" && Number.isFinite(timeoutInput)
					? Math.min(600, Math.max(1, Math.trunc(timeoutInput)))
					: 120;
			const cwd = params.cwd?.trim() || ctx.cwd || process.cwd();
			const approved = await approveItem(
				st,
				bitwardenHost(ctx),
				"run",
				"Bitwarden: run command with secret",
				params.item,
				field,
				`Env:     $${envName}\nCwd:     ${cwd}\nCommand:\n${params.command}\n\n` +
					`The command runs once with $${envName} set. The value never enters the chat; output is scrubbed.`,
				signal,
			);
			if (!approved) throw new Error("User declined the command.");
			const { value, itemName } = await secretOf(approved.session, approved.item, field, signal);
			const r = await runWithSecret({ envName, value, command: params.command, cwd, timeoutMs: seconds * 1000, signal });
			await auditEvent("run", `allow env=${envName} item="${itemName}" field=${field} exit=${r.code}`, st.sessionLabel);
			const dropped = r.truncated ? "(command output past 8 MiB was dropped)\n" : "";
			return {
				content: [
					{
						type: "text",
						text:
							`Ran with $${envName} (item "${itemName}", field ${field}); exit ${r.code}.\n${dropped}` +
							(r.output ? `--- output ---\n${r.output}` : "(no output)"),
					},
				],
				details: { item: itemName, field, env: envName, exit: r.code, truncated: r.truncated },
			};
		},
	};
	pi.registerTool(withTier(bwRun, "exec"));

	// --- bw_clipboard: secret -> clipboard, auto-cleared ---
	const bwClipboard: ToolDefinition<typeof bwSecretParams> = {
		name: "bw_clipboard",
		label: "Bitwarden clipboard",
		description:
			"Copy a Bitwarden secret to the system clipboard; it is cleared after extension.clipboardClearSeconds (0 = never). " +
			"The value never enters the conversation. Confirmation follows bitwarden.confirm (default on). " +
			"field: 'password' (default) | 'totp' (seed) | 'code' (rotating TOTP code) | 'notes' | 'field:<customFieldName>'.",
		promptSnippet: "Copy a Bitwarden secret to clipboard (auto-clear)",
		parameters: bwSecretParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const field = (params.field ?? "password").trim();
			if (!FIELD_RE.test(field)) throw new Error(`Invalid field "${field}".`);
			const approved = await approveItem(
				st,
				bitwardenHost(ctx),
				"clipboard",
				"Bitwarden: copy secret to clipboard",
				params.item,
				field,
				`The value is copied to the system clipboard; it is cleared after extension.clipboardClearSeconds. It never enters the chat.`,
				signal,
			);
			if (!approved) throw new Error("User declined.");
			const { value, itemName } = await secretOf(approved.session, approved.item, field, signal);
			// The value is now in a place bash can read back (pbpaste/xclip -o),
			// so tool output carrying it must be scrubbed like an injected var.
			rememberScrubValue("CLIPBOARD", value);
			await copyToClipboard(value);
			await auditEvent("clipboard", `allow item="${itemName}" field=${field}`, st.sessionLabel);
			const { clipboardClearSeconds } = await extensionConfig();
			const clears = clipboardClearSeconds > 0 ? `Clears in ${clipboardClearSeconds}s.` : "Auto-clear disabled.";
			return {
				content: [{ type: "text", text: `Copied "${itemName}" (${field}) to clipboard. ${clears}` }],
				details: { item: itemName, field },
			};
		},
	};
	pi.registerTool(withTier(bwClipboard, "write"));

	// --- bw_reveal: plain text to the model, per-call confirmation ---
	const bwReveal: ToolDefinition<typeof bwRevealParams> = {
		name: "bw_reveal",
		label: "Bitwarden reveal (danger)",
		description:
			"Return a Bitwarden secret in PLAIN TEXT. DANGEROUS: the value will be sent to the LLM provider and stored in the session file. " +
			"Requires explicit user confirmation every single call, and is disabled unless extension.allowReveal is set. " +
			"Only use when bw_inject / bw_clipboard genuinely cannot do the job. " +
			"field: 'password' (default) | 'totp' (seed) | 'code' (rotating TOTP code) | 'notes' | 'field:<customFieldName>'.",
		promptSnippet: "Reveal a Bitwarden secret in plain text (per-call approval)",
		promptGuidelines: [
			"Use bw_reveal only as a last resort; prefer bw_inject (bash env) or bw_clipboard which keep the value out of the conversation.",
		],
		parameters: bwRevealParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			if (!(await extensionConfig()).allowReveal) {
				throw new Error("bw_reveal is disabled: enable it with `ai-vault settings extension.allowReveal true` (costs the master password).");
			}
			const field = (params.field ?? "password").trim();
			if (!FIELD_RE.test(field)) throw new Error(`Invalid field "${field}".`);
			const provider = ctx?.model?.provider ?? "the LLM provider";
			const approved = await approveItem(
				st,
				bitwardenHost(ctx),
				"reveal",
				"⚠️ Bitwarden: reveal secret IN PLAIN TEXT",
				params.item,
				field,
				`Reason: ${params.reason}\n\n` +
					`The value will be shown to the AI, sent to ${provider}, and stored in the session file.`,
				signal,
			);
			if (!approved) throw new Error("User declined the reveal.");
			const { value, itemName } = await secretOf(approved.session, approved.item, field, signal);
			await auditEvent("reveal", `allow item="${itemName}" field=${field}`, st.sessionLabel);
			return {
				content: [{ type: "text", text: `${itemName} (${field}):\n<secret>${value}</secret>` }],
				details: { item: itemName, field },
			};
		},
	};
	pi.registerTool(bwReveal);

	// --- Scrubber: active secrets never reach the model via tool results ---
	pi.on("tool_result", async (event) => {
		// bw_reveal is the only intentional plain-text reveal (user-approved per
		// call); scrubbing it would corrupt the value the user asked for.
		if (event.toolName === "bw_reveal") return undefined;
		if (scrubValues.size === 0) return undefined;
		let changed = false;
		const content = event.content.map((block: any) => {
			if (block?.type !== "text" || typeof block.text !== "string") return block;
			const result = scrubText(block.text, scrubValues.values());
			if (result.changed) changed = true;
			return result.changed ? { ...block, text: result.text } : block;
		});
		// Host tool details can carry expanded command/env data; scrub them too.
		const details = scrubDeep(event.details, scrubValues.values());
		const structured = scrubDeep(event.structuredContent, scrubValues.values());
		if (details.changed || structured.changed) changed = true;
		await scrubArtifact(event.toolName, event.details);
		if (!changed) return undefined;
		const result: ToolResultEventResult = { content };
		if (details.changed) result.details = details.value;
		// The scrubbed tree is still JSON-shaped (strings, arrays, plain objects).
		if (structured.changed) result.structuredContent = structured.value as ToolResultEventResult["structuredContent"];
		return result;
	});

	// --- /bw command ---
	pi.registerCommand("bw", {
		description: "Bitwarden: status | unlock | lock | clear [ENV]",
		handler: async (args: string, ctx) => {
			const parts = (args ?? "status").trim().split(/\s+/);
			const sub = (parts[0] || "status").toLowerCase();
			if (sub === "lock") {
				await lockBitwardenCore(st, "user", bitwardenHost(ctx));
				safeStatus(ctx, undefined);
				ctx.ui.notify("Bitwarden: locked (session key + injected env dropped)", "info");
				return;
			}
			if (sub === "clear") {
				const target = parts[1];
				if (target) {
					let envName: string;
					try {
						envName = normalizeEnvName(target);
					} catch (e) {
						ctx.ui.notify(e instanceof Error ? e.message : String(e), "error");
						return;
					}
					const removed = st.injected.delete(envName);
					safeStatus(ctx, st.key ? `🔓 bw: ${st.injected.size} env var(s)` : undefined);
					ctx.ui.notify(
						removed ? `Bitwarden: dropped $${envName}` : `Bitwarden: $${envName} was not injected`,
						removed ? "info" : "warning",
					);
					return;
				}
				st.injected.clear();
				safeStatus(ctx, st.key ? `🔓 bw: 0 env var(s)` : undefined);
				ctx.ui.notify("Bitwarden: injected env vars cleared", "info");
				return;
			}
			if (sub === "unlock") {
				try {
					await ensureUnlocked(st, bitwardenHost(ctx));
					safeStatus(ctx, `🔓 bw: ${st.injected.size} env var(s)`);
					ctx.ui.notify("Bitwarden: unlocked", "info");
				} catch (e: unknown) {
					ctx.ui.notify(`Bitwarden unlock failed: ${e instanceof Error ? e.message : String(e)}`, "error");
				}
				return;
			}
			// status
			let cli = "unknown";
			try {
				const cliState = await bwStatus();
				cli = cliState?.status ?? "unknown";
			} catch (e: unknown) {
				cli = `error: ${tail(e instanceof Error ? e.message : String(e), 80)}`;
			}
			const cfg = await extensionConfig();
			const autoLockMs = cfg.autoLockMinutes > 0 ? cfg.autoLockMinutes * 60_000 : 0;
			const ttl = st.key && autoLockMs ? Math.max(0, Math.round((autoLockMs - (Date.now() - st.lastActivity)) / 60000)) : 0;
			ctx.ui.notify(
				`bw CLI: ${cli}\n` +
					`extension: ${st.key ? (autoLockMs ? `unlocked (auto-lock in ${ttl} min)` : "unlocked (session-lifetime)") : "locked"}\n` +
					`injected env: ${injectedListText(st)}\n` +
					`bw_reveal: ${cfg.allowReveal ? "enabled" : "disabled"}`,
				"info",
			);
		},
	});

	// --- Lifecycle ---
	// /new and /fork must not carry this unlock into the next transcript; a
	// /resume keeps it when keepOnResume is set. Which event reports that is
	// the host's business (see host.ts).
	onSessionLeave(pi, ompHost, async (reason, ctx) => {
		if (reason === "resume" && (await extensionConfig()).keepOnResume) return;
		await lockBitwardenCore(st, `session-${reason}`, bitwardenHost(undefined));
		safeStatus(ctx, undefined);
	});
}

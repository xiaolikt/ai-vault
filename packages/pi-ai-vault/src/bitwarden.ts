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
import type { Draft, Field, ItemType, VaultItem } from "./types.js";
import { onSessionLeave, sessionLabel, withTier } from "./host.js";
import { confirmWindow, hasDisplay, promptSecret } from "./prompt.js";
import { npmShimLaunch, type CliLaunch } from "./cli.js";
import { getSettingsSafe, settingsCli, type Settings, type SettingsAuth } from "./settings.js";
import { tr } from "./i18n.js";
import { scrubDeep, scrubText } from "./scrub.js";

// ---------------------------------------------------------------------------
// Configuration: the extension's knobs are settings in the store
// ---------------------------------------------------------------------------
const STATE_DIR = process.env.OMP_VAULT_BW_DIR ?? path.join(homedir(), ".bw", "pi-extension");

/**
 * The extension's own knobs (idle lock, clipboard, injected variables,
 * reveal) are settings in the store now, like every other switch: one machine,
 * one answer, inside the ciphertext. A locked store means the defaults.
 */
async function extensionConfig(): Promise<Settings["extension"]> {
	return (await getSettingsSafe()).extension;
}

const BW_TIMEOUT_MS = 120_000;

/** Env names the model may never claim (shell/loader injection vectors + Bitwarden internals). */
const ENV_BLOCKLIST =
	/^(PATH|HOME|SHELL|USER|LOGNAME|PWD|OLDPWD|IFS|PS1|PS2|PROMPT_COMMAND|BASH_ENV|BASH_FUNC_.+|BASH_LOADABLES_PATH|ENV|SHELLOPTS|BASHOPTS|LD_.+|DYLD_.+|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|RUBYOPT|NODE_OPTIONS|NODE_PATH|GIT_CONFIG|GIT_CONFIG_GLOBAL|GIT_CONFIG_SYSTEM|GIT_SSH|GIT_SSH_COMMAND|GIT_ASKPASS|GIT_EDITOR|GIT_PAGER|GIT_EXTERNAL_DIFF|SSH_AUTH_SOCK|SSH_ASKPASS|SUDO_ASKPASS|LESSOPEN|LESSCLOSE|PAGER|MANPAGER|EDITOR|VISUAL|BROWSER|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|CURL_HOME|CURL_CA_BUNDLE|http_proxy|https_proxy|all_proxy|no_proxy|PI_.+|BW_.+)$/i;

const FIELD_RE = /^(password|totp|code|notes|field:[\w.\- ]{1,64})$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const BW_LOGIN_HINT =
	"Bitwarden CLI is not logged in. Run `bw login` in a terminal first " +
	"(and `bw config --server <url>` if self-hosted), then retry. " +
	"You can check with /bw status.";

// ---------------------------------------------------------------------------
// State (memory only)
// ---------------------------------------------------------------------------
type BwItem = {
	id?: string;
	name?: string;
	type?: number;
	notes?: string;
	login?: { username?: string; password?: string; totp?: string; uris?: { uri?: string }[] };
	card?: { cardholderName?: string; brand?: string; number?: string; code?: string };
	identity?: { title?: string; firstName?: string; lastName?: string; email?: string; phone?: string };
	sshKey?: { publicKey?: string; keyFingerprint?: string };
	fields?: { name?: string; value?: string; type?: number }[];
};
/** Only metadata is cached; secrets stay in the vault process until needed. */
type LiteItem = { id: string; name: string; username: string; uri: string; type: string };
type InjectedSecret = { value: string; item: string; field: string; at: number };

/**
 * One session or subagent. omp rebinds the extension factory for each, so the
 * session key, the injected variables, and the item cache belong to the binding
 * that unlocked them and are never shared with another.
 */
export interface BwState {
	key?: string;
	verifiedAt: number;
	lastActivity: number;
	inFlight?: Promise<string>;
	/** Bumped by lock(): an unlock that started earlier is discarded. */
	epoch: number;
	/** Metadata only; an entry's fields are fetched by id, for an approved request. */
	cache?: { at: number; items: LiteItem[] };
	/** Audit label of the session or subagent this binding serves (set when it unlocks). */
	sessionLabel?: string;
	/** pi only: ENV -> injected secret, read by this binding's bash tool. */
	injected: Map<string, InjectedSecret>;
	lockTimer?: NodeJS.Timeout;
}

export function newBwState(): BwState {
	return { verifiedAt: 0, lastActivity: Date.now(), epoch: 0, injected: new Map() };
}

/**
 * Values the output scrubber must keep hiding, even after /bw clear or lock:
 * a command may already have copied $VAR to a file, and a later `cat` would
 * otherwise leak it. Keyed by ENV + value so replacements keep both.
 *
 * The list is bounded so a session that asks for many different values (every
 * TOTP code is a new one) cannot grow it without end. It is kept large enough
 * that an ordinary session never evicts a value that may still be on disk;
 * past the bound, the least recently used value loses its protection.
 */
const scrubValues = new Map<string, { env: string; value: string }>();
const MAX_SCRUB_VALUES = 512;

/**
 * Bindings in this process that still hold a Bitwarden session key.
 *
 * `bw lock` destroys every active session key, not just ours, so it must run
 * only when the last binding lets go. A /new, /fork, idle lock or subagent
 * shutdown in one session must not invalidate another session's unlock.
 */
let liveSessionKeys = 0;

function acquireSessionKey(): void {
	liveSessionKeys++;
}

/** Returns true when this was the last key, i.e. a global `bw lock` is now safe. */
function releaseSessionKey(): boolean {
	if (liveSessionKeys > 0) liveSessionKeys--;
	return liveSessionKeys === 0;
}

function rememberScrubValue(env: string, value: string): void {
	const key = `${env}\u0000${value}`;
	// Re-insert so a value that is still in use moves to the back: the oldest
	// entry to drop is the one that has gone unused the longest.
	scrubValues.delete(key);
	scrubValues.set(key, { env, value });
	while (scrubValues.size > MAX_SCRUB_VALUES) {
		const oldest = scrubValues.keys().next();
		if (oldest.done) break;
		scrubValues.delete(oldest.value);
	}
}

process.once("exit", () => {
	clearClipboardSync();
});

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

function tail(s: string, n = 200): string {
	const t = s.trim();
	if (!t) return "";
	return t.length > n ? t.slice(-n) : t;
}

/** Most output kept per stream; a runaway command must not exhaust memory. */
const OUTPUT_CAP = 8 * 1024 * 1024;

interface ExecOptions {
	env?: Record<string, string>;
	timeout?: number;
	input?: string;
	signal?: AbortSignal;
	cwd?: string;
	/** Run in its own process group, so a timeout also kills what it spawned. */
	group?: boolean;
}

interface ExecResult {
	stdout: string;
	stderr: string;
	code: number;
	/** True when output past OUTPUT_CAP was dropped. */
	truncated: boolean;
}

/**
 * Environment for a child process: the host's environment without any BW_*
 * variables. The session key is passed explicitly per call (BW_SESSION for
 * `bw`, BW_MASTER_PASSWORD for one unlock), so a key exported in the user's
 * shell can never leak into bash or a bw_run command.
 */
function childEnv(extra?: Record<string, string>): NodeJS.ProcessEnv {
	const env: NodeJS.ProcessEnv = {};
	for (const [key, value] of Object.entries(process.env)) {
		if (!key.startsWith("BW_")) env[key] = value;
	}
	if (extra) Object.assign(env, extra);
	return env;
}

const WIN32 = process.platform === "win32";

/** A file under the Windows directory: `%SystemRoot%` already is `C:\Windows`. */
const systemFile = (...parts: string[]): string => path.join(process.env.SystemRoot ?? "C:/Windows", ...parts);

/**
 * `taskkill /T /F`: the process and everything it started. Windows has no
 * process groups. Exported for tests.
 *
 * Asynchronous on purpose: this runs when a command times out or the user
 * cancels, which is a moment the host's UI must stay live.
 */
export function killTree(pid: number): Promise<void> {
	if (!WIN32) {
		try {
			process.kill(-pid, "SIGKILL");
		} catch {
			/* already gone */
		}
		return Promise.resolve();
	}
	return new Promise<void>((resolve) => {
		try {
			// taskkill /T follows the Windows parent chain, but MSYS processes can
			// be reparented while the tree is being walked and a grandchild is
			// left behind. Snapshot the descendants first, then stop each one.
			const script = `
$all = Get-CimInstance Win32_Process
$children = @{}
foreach ($p in $all) {
  if (-not $children.ContainsKey([int]$p.ParentProcessId)) { $children[[int]$p.ParentProcessId] = @() }
  $children[[int]$p.ParentProcessId] += [int]$p.ProcessId
}
$queue = New-Object System.Collections.Queue
$queue.Enqueue(${pid})
$ids = @()
while ($queue.Count -gt 0) {
  $id = [int]$queue.Dequeue()
  if ($ids -contains $id) { continue }
  $ids += $id
  if ($children.ContainsKey($id)) { foreach ($child in $children[$id]) { $queue.Enqueue($child) } }
}
for ($i = $ids.Count - 1; $i -ge 0; $i--) { Stop-Process -Id $ids[$i] -Force -ErrorAction SilentlyContinue }
`;
			const powershell = systemFile("System32", "WindowsPowerShell", "v1.0", "powershell.exe");
			const child = spawn(powershell, ["-NoProfile", "-NonInteractive", "-Command", script], { stdio: "ignore", windowsHide: true });
			child.on("error", () => resolve());
			child.on("close", () => resolve());
		} catch {
			resolve();
		}
	});
}

/** How long a copy command may take to set the clipboard and exit. */
const COPY_TIMEOUT_MS = 15_000;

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

function exec(cmd: string, args: string[], opts: ExecOptions = {}): Promise<ExecResult> {
	if (opts.signal?.aborted) return Promise.reject(new Error(`${cmd} cancelled`));
	const { promise, resolve, reject } = Promise.withResolvers<ExecResult>();
	const child = spawn(cmd, args, {
		env: childEnv(opts.env),
		cwd: opts.cwd,
		stdio: ["pipe", "pipe", "pipe"],
		detached: opts.group === true,
		windowsHide: true,
	});
	let out = "";
	let err = "";
	let truncated = false;
	let settled = false;
	const kill = () => {
		if (WIN32) {
			// No process groups on Windows: take the whole tree down, or a command
			// that timed out leaves what it started running with the secret in its
			// environment. The tree must be enumerated while the parent is still
			// alive; killing the parent first can orphan its children.
			if (child.pid) void killTree(child.pid);
			else child.kill("SIGKILL");
			return;
		}
		if (opts.group && child.pid) {
			try {
				process.kill(-child.pid, "SIGKILL");
			} catch {
				/* the group is already gone */
			}
		}
		child.kill("SIGKILL");
	};
	const cleanup = () => {
		clearTimeout(timer);
		opts.signal?.removeEventListener("abort", onAbort);
	};
	const finish = (fn: () => void) => {
		if (settled) return;
		settled = true;
		cleanup();
		fn();
	};
	const onAbort = () =>
		finish(() => {
			kill();
			reject(new Error(`${cmd} cancelled`));
		});
	const timer = setTimeout(
		() =>
			finish(() => {
				kill();
				reject(new Error(`${cmd} timed out after ${opts.timeout ?? BW_TIMEOUT_MS}ms`));
			}),
		opts.timeout ?? BW_TIMEOUT_MS,
	);
	opts.signal?.addEventListener("abort", onAbort, { once: true });
	if (opts.signal?.aborted) onAbort();
	child.stdout?.on("data", (chunk: Buffer | string) => {
		if (out.length < OUTPUT_CAP) out += chunk;
		else truncated = true;
	});
	child.stderr?.on("data", (chunk: Buffer | string) => {
		if (err.length < OUTPUT_CAP) err += chunk;
		else truncated = true;
	});
	child.on("error", (e) => finish(() => reject(e)));
	child.on("close", (code) => finish(() => resolve({ stdout: out, stderr: err, code: code ?? -1, truncated })));
	child.stdin?.on("error", () => {}); // EPIPE when the child dies before reading input
	if (opts.input !== undefined) child.stdin?.write(opts.input);
	child.stdin?.end();
	return promise;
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

const AUDIT_MAX_BYTES = 1024 * 1024;
let auditModeFixed = false;

/** One audit line per event. `session` is the binding's label, so a subagent's `bw_run` can be told from its parent's. */
export async function auditEvent(event: string, detail: string, session?: string): Promise<void> {
	try {
		await fs.mkdir(STATE_DIR, { recursive: true, mode: 0o700 });
		const log = path.join(STATE_DIR, "audit.log");
		if (!auditModeFixed) {
			auditModeFixed = true;
			await fs.chmod(STATE_DIR, 0o700).catch(() => {});
			await fs.chmod(log, 0o600).catch(() => {});
		}
		try {
			const stat = await fs.stat(log);
			if (stat.size > AUDIT_MAX_BYTES) await fs.rename(log, `${log}.1`);
		} catch {
			/* first entry */
		}
		// Item names are model/vault supplied: keep one entry per line.
		const safeDetail = detail.replace(/[\r\n]+/g, " ").slice(0, 500);
		const safeSession = session?.replace(/[^\w./-]/g, "").slice(0, 48);
		const line = `${new Date().toISOString()} ${event}${safeSession ? ` session=${safeSession}` : ""} ${safeDetail}\n`;
		await fs.appendFile(log, line, { mode: 0o600 });
	} catch {
		/* best-effort */
	}
}

// ---------------------------------------------------------------------------
// Bitwarden CLI plumbing (secrets only ever travel via env vars / pipes)
// ---------------------------------------------------------------------------
/** How to start the Bitwarden CLI; `pre` is empty unless an npm wrapper had to be unwrapped. Exported for tests. */
let bwLaunch: CliLaunch | undefined;

/** Runs at all: answers `--version` with exit 0. */
async function bwRuns(launch: CliLaunch): Promise<{ ok: boolean; why?: string }> {
	try {
		const r = await exec(launch.program, [...launch.pre, "--version"], { timeout: 20_000 });
		return r.code === 0 ? { ok: true } : { ok: false, why: `exit ${r.code}${r.stderr ? `: ${tail(r.stderr, 120)}` : ""}` };
	} catch (error) {
		// A timeout or a refused start is worth reporting; a missing file is not.
		const why = error instanceof Error && !(error as NodeJS.ErrnoException).code ? error.message : undefined;
		return { ok: false, why };
	}
}

export async function resolveBw(): Promise<CliLaunch> {
	if (bwLaunch) return bwLaunch;
	// `bw.exe` is found by the bare name on Windows, `bw` elsewhere.
	const first = await bwRuns({ program: "bw", pre: [] });
	if (first.ok) {
		bwLaunch = { program: "bw", pre: [] };
		return bwLaunch;
	}
	// "Not found" is what the search below fixes; a bw that is there but will
	// not answer is not, and saying so beats a list of places it is not.
	let trouble = first.why;
	// npm installs `bw` as bw.cmd (with a .ps1 and a sh script beside it), which
	// Windows cannot start without a shell: start the JavaScript it wraps with
	// this Node instead.
	if (WIN32) {
		for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
			if (!dir) continue;
			for (const name of ["bw.exe", "bw.cmd", "bw.bat"]) {
				const candidate = path.join(dir, name);
				if (!existsSync(candidate)) continue;
				const launch = name === "bw.exe" ? { program: candidate, pre: [] } : npmShimLaunch(candidate);
				if (!launch) continue;
				const run = await bwRuns(launch);
				if (run.ok) {
					bwLaunch = launch;
					return bwLaunch;
				}
				trouble ??= run.why && `${candidate}: ${run.why}`;
			}
		}
	}
	try {
		const nvmDir = path.join(homedir(), ".nvm", "versions", "node");
		const versions = (await fs.readdir(nvmDir).catch(() => [] as string[]))
			.filter((v) => /^\d+\.\d+\.\d+$/.test(v))
			.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
			.reverse();
		for (const v of versions) {
			const p = path.join(nvmDir, v, "bin", "bw");
			if (await fs.access(p).then(() => true, () => false)) {
				bwLaunch = { program: p, pre: [] };
				return bwLaunch;
			}
		}
	} catch {
		/* ignore */
	}
	if (trouble) throw new Error(`Bitwarden CLI (\`bw\`) does not start: ${trouble}`);
	throw new Error("Bitwarden CLI (`bw`) not found in PATH or ~/.nvm. Install it, `bw login`, and retry.");
}

async function runBw(
	args: string[],
	opts: { session?: string; extraEnv?: Record<string, string>; signal?: AbortSignal; input?: string } = {},
): Promise<string> {
	const bw = await resolveBw();
	const env: Record<string, string> = { ...opts.extraEnv };
	if (opts.session) env.BW_SESSION = opts.session;
	const r = await exec(bw.program, [...bw.pre, ...args, "--nointeraction"], { env, signal: opts.signal, input: opts.input });
	if (r.code !== 0) {
		const hint = tail(r.stderr) || `exit ${r.code}`;
		// Never include stdout in errors — some commands print secrets on success-ish paths.
		throw new Error(`bw ${args.slice(0, 2).join(" ")} failed: ${hint}`);
	}
	return r.stdout;
}

async function runBwJson(args: string[], session?: string, signal?: AbortSignal): Promise<any> {
	return JSON.parse(await runBw(args, { session, signal }));
}

let statusCache: { at: number; json: any } | undefined;

async function bwStatus(session?: string, signal?: AbortSignal): Promise<any> {
	// With a session, this verifies that key. Without one it asks whether the CLI
	// itself is locked; a stale BW_SESSION in the host env would make it exit
	// non-zero, so the probe never inherits the env (see childEnv).
	if (session) {
		const r = await runBw(["status"], { session, signal });
		return JSON.parse(r);
	}
	if (statusCache && Date.now() - statusCache.at < 3000) return statusCache.json;
	const json = await runBwJson(["status"], undefined, signal);
	statusCache = { at: Date.now(), json };
	return json;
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

async function confirmAction(
	ctx: ExtensionContext | undefined,
	title: string,
	message: string,
	signal?: AbortSignal,
	force = false,
): Promise<boolean> {
	if (!force) {
		const settings = await getSettingsSafe(signal);
		if (signal?.aborted) throw new Error("Cancelled.");
		if (!settings.bitwarden.confirm) return true;
	}
	const ok = await confirmWindow(ctx, title, message, signal);
	if (signal?.aborted) throw new Error("Cancelled.");
	return ok;
}

function touchActivity(st: BwState): void {
	st.lastActivity = Date.now();
}

async function startAutoLock(st: BwState, ctx: ExtensionContext | undefined): Promise<void> {
	st.lastActivity = Date.now();
	if (st.lockTimer) return;
	const { autoLockMinutes } = await extensionConfig();
	const autoLockMs = autoLockMinutes > 0 ? autoLockMinutes * 60_000 : 0;
	if (!autoLockMs) return;
	const tick = () => {
		if (st.key && autoLockMs && Date.now() - st.lastActivity > autoLockMs) {
			void lock(st, "auto-idle");
		}
	};
	// A timer made through omp's context is cleared for us on session_shutdown.
	const host = ctx as { setInterval?: (callback: () => void, ms?: number) => NodeJS.Timeout } | undefined;
	st.lockTimer = host?.setInterval ? host.setInterval(tick, 30_000) : setInterval(tick, 30_000);
	st.lockTimer.unref?.();
}

/** Drop this binding's session key and injected variables, and the clipboard. */
async function lock(st: BwState, reason: string): Promise<void> {
	const hadSession = !!st.key;
	// A key kept for `bitwarden.unlock = never | time` must go with an explicit
	// lock, or the next call would silently unlock again.
	void settingsCli().run(["bw-session", "clear"]).catch(() => undefined);
	st.epoch++;
	st.key = undefined;
	st.verifiedAt = 0;
	st.cache = undefined;
	st.injected.clear();
	// An unlock that was waiting for its password window must not be reused;
	// its epoch check already discards the result, and the next call asks again.
	st.inFlight = undefined;
	// From here on the clipboard is not ours to keep: a copy still in flight
	// must clear again when it lands (see copyToClipboard).
	clipboardDrops++;
	await clearClipboardIfOwner();
	if (st.lockTimer) {
		clearInterval(st.lockTimer);
		st.lockTimer = undefined;
	}
	if (hadSession) {
		await auditEvent("lock", `reason=${reason}`, st.sessionLabel);
		if (!releaseSessionKey()) return; // another binding still uses its own key
		try {
			const bw = await resolveBw();
			await exec(bw.program, [...bw.pre, "lock", "--nointeraction"], { timeout: 15_000 });
		} catch {
			/* best-effort; dropping our session key is what matters */
		}
	}
}

async function ensureUnlocked(st: BwState, ctx: ExtensionContext | undefined, signal?: AbortSignal, auth?: SettingsAuth): Promise<string> {
	touchActivity(st);
	// Every audit line of this binding names the session or subagent that asked.
	st.sessionLabel = sessionLabel(ctx);
	if (signal?.aborted) throw new Error("Cancelled.");
	if (st.key && Date.now() - st.verifiedAt < 30_000) return st.key;
	if (st.key) {
		try {
			const status = await bwStatus(st.key, signal);
			if (status?.status === "unlocked") {
				st.verifiedAt = Date.now();
				return st.key;
			}
		} catch {
			if (signal?.aborted) throw new Error("Cancelled.");
			/* stale session key */
		}
		st.key = undefined;
		st.verifiedAt = 0;
		releaseSessionKey();
	}
	if (st.inFlight) {
		const key = await st.inFlight;
		// The shared attempt answers every waiter; the local vault session a
		// waiter arrived with may be gone by the time it resolves.
		if (auth && !auth.current()) throw new Error("cancelled: vault session changed");
		return key;
	}

	const epoch = st.epoch;
	const pending = (async () => {
		// A live sealed key can be read without opening the local vault. The
		// CLI checks expiry and removes the file when persistence is disabled.
		try {
			const saved = await settingsCli().json<{ key: string }>(
				["bw-session", "get", ...(auth?.token ? ["--token", auth.token] : [])],
				{ signal, password: auth?.password, current: auth?.current },
			);
			if (saved?.key) {
				const verify = await bwStatus(saved.key, signal);
				if (verify?.status === "unlocked" && epoch === st.epoch && !signal?.aborted && (!auth || auth.current())) {
					st.key = saved.key;
					st.verifiedAt = Date.now();
					acquireSessionKey();
					await startAutoLock(st, ctx);
					return saved.key;
				}
			}
		} catch (error) {
			// "No saved key" and "your local-vault session is gone" are the same
			// CLI error here; only the first may fall through to the password.
			if (auth && !auth.current()) throw error;
			/* absent or expired: fall through to the password */
		}
		if (epoch !== st.epoch || signal?.aborted || (auth && !auth.current())) throw new Error("Cancelled.");

		const status = await bwStatus(undefined, signal); // no session env
		if (status?.status === "unauthenticated") throw new Error(BW_LOGIN_HINT);

		const pw = await askMasterPassword(ctx, signal);
		const bw = await resolveBw();
		const r = await exec(bw.program, [...bw.pre, "unlock", "--passwordenv", "BW_MASTER_PASSWORD", "--raw"], {
			env: { BW_MASTER_PASSWORD: pw },
			timeout: 60_000,
			signal,
		});
		if (r.code !== 0) {
			await auditEvent("unlock", "deny=bad-password", st.sessionLabel);
			throw new Error(`Unlock failed (wrong master password or CLI error). ${tail(r.stderr, 120)}`);
		}
		const key = r.stdout.replace(/[\r\n]+$/, "");
		if (!key) throw new Error("Unlock failed: empty session key.");
		const verify = await bwStatus(key, signal);
		if (verify?.status !== "unlocked") throw new Error("Unlock failed: session key not accepted.");
		// /bw lock, a session switch, or a local-vault lock ran while the password window was open.
		if (epoch !== st.epoch || signal?.aborted || (auth && !auth.current())) throw new Error("Cancelled.");
		st.key = key;
		st.verifiedAt = Date.now();
		acquireSessionKey();
		await startAutoLock(st, ctx);
		if ((!auth || auth.current()) && epoch === st.epoch) {
			// Provider keys are machine-wide (`never` or `time`), so keep the key
			// where the CLI can hand it back; the file's expiry comes from the
			// bitwarden.hours policy.
			await settingsCli().run(
				["bw-session", "put", ...(auth?.token ? ["--token", auth.token] : [])],
				{ stdin: key, signal, password: auth?.password, current: auth?.current },
			).catch(() => undefined);
		}
		await auditEvent("unlock", "ok", st.sessionLabel);
		// Refresh in the background: a full sync can take seconds on large vaults.
		const lastSync = Date.parse(status?.lastSync ?? "");
		if (!Number.isFinite(lastSync) || Date.now() - lastSync > 15 * 60_000) {
			void runBw(["sync"], { session: key }).catch(() => {
				/* offline ok — cached vault */
			});
		}
		return key;
	})();
	st.inFlight = pending;
	// Only clear the slot if it still belongs to this attempt: a lock followed
	// by a new unlock must not have its promise erased by the old one.
	void pending.then(
		() => {
			if (st.inFlight === pending) st.inFlight = undefined;
		},
		() => {
			if (st.inFlight === pending) st.inFlight = undefined;
		},
	);
	return pending;
}

const BW_TYPE_NAMES: Record<number, string> = { 1: "login", 2: "note", 3: "card", 4: "identity", 5: "sshKey", 6: "bankAccount", 7: "driversLicense", 8: "passport" };

function toLite(raw: BwItem): LiteItem {
	const type = BW_TYPE_NAMES[raw.type ?? 1] ?? `type-${raw.type}`;
	// The identifying, non-secret line of each type: username for a login,
	// cardholder for a card, a person's name for an identity, and so on.
	const who =
		raw.login?.username ??
		raw.card?.cardholderName ??
		(raw.identity ? [raw.identity.title, raw.identity.firstName, raw.identity.lastName].filter(Boolean).join(" ") : "") ??
		"";
	return {
		id: raw.id ?? "",
		name: raw.name ?? "",
		username: who,
		uri: raw.login?.uris?.[0]?.uri ?? "",
		type,
	};
}

async function listItems(
	st: BwState,
	session: string,
	signal?: AbortSignal,
	opts: { fresh?: boolean } = {},
): Promise<LiteItem[]> {
	if (!opts.fresh && st.cache && Date.now() - st.cache.at < 5 * 60_000) return st.cache.items;
	const raw = (await runBwJson(["list", "items"], session, signal)) as BwItem[];
	const items = raw.map(toLite);
	st.cache = { at: Date.now(), items };
	return items;
}

/** The whole entry, secret fields included. Called only for an entry the user already approved, by id. */
async function getItemById(session: string, id: string, signal?: AbortSignal): Promise<BwItem> {
	try {
		return (await runBwJson(["get", "item", id], session, signal)) as BwItem;
	} catch (e) {
		// Only a missing item is reported as such; a CLI or network error keeps its own message.
		if (e instanceof Error && /not found/i.test(e.message)) throw new Error(`No Bitwarden item with id ${id}.`);
		throw e;
	}
}

function itemScore(item: LiteItem, query: string): number {
	const haystack = `${item.name} ${item.username} ${item.uri}`.toLowerCase();
	let score = 0;
	for (const token of query.split(/\s+/).filter(Boolean)) {
		if (haystack.includes(token)) score += 10;
		else if (token.length > 3 && haystack.includes(token.slice(0, Math.max(3, token.length - 2)))) score += 3;
	}
	return score;
}

/**
 * Resolve the model's reference to the entry it really names, as metadata.
 * Asking the user only needs the name and username; the entry's fields are
 * fetched by id in secretOf(), after the user has agreed.
 */
async function resolveItem(st: BwState, session: string, ref: string, signal?: AbortSignal): Promise<LiteItem> {
	if (UUID_RE.test(ref)) {
		let items = await listItems(st, session, signal);
		// An item created after the cache was filled is missing from it: look once more.
		if (!items.some((i) => i.id === ref)) items = await listItems(st, session, signal, { fresh: true });
		const byId = items.find((i) => i.id === ref);
		if (byId) return byId;
		throw new Error(`No Bitwarden item with id ${ref}. Use bw_list to browse item ids.`);
	}

	const items = await listItems(st, session, signal);
	const query = ref.trim().toLowerCase();
	if (!query) throw new Error("Item reference is empty; pass an item name or id.");
	const exact = items.filter((i) => i.name.toLowerCase() === query);
	const partial = items.filter((i) =>
		`${i.name}\n${i.username}\n${i.uri}`.toLowerCase().includes(query),
	);
	const hits = exact.length > 0 ? exact : partial;
	const only = hits[0];
	if (hits.length === 1 && only) return only;

	const list = (items: LiteItem[]) =>
		items
			.slice(0, 10)
			.map((i) => `- ${i.name || "?"} | user: ${i.username || "-"} | ${i.uri || "-"} | id: ${i.id}`)
			.join("\n");
	if (hits.length > 1) throw new Error(`Multiple Bitwarden items match "${ref}". Specify by id:\n${list(hits)}`);

	const closest = items
		.map((item) => ({ item, score: itemScore(item, query) }))
		.filter((entry) => entry.score > 0)
		.sort((a, b) => b.score - a.score)
		.slice(0, 10)
		.map((entry) => entry.item);
	throw new Error(
		closest.length > 0
			? `No Bitwarden item matches "${ref}". Closest items:\n${list(closest)}`
			: `No Bitwarden item matches "${ref}". Use bw_list to browse item names.`,
	);
}

function extractSecret(item: BwItem, field: string): string {
	let v: string | undefined;
	if (field === "password") v = item.login?.password;
	else if (field === "totp") v = item.login?.totp; // TOTP seed, not the rotating code
	else if (field === "notes") v = item.notes;
	else if (field.startsWith("field:")) {
		const name = field.slice(6);
		v = item.fields?.find((f) => f.name === name)?.value;
	}
	if (typeof v !== "string" || v.length === 0) {
		throw new Error(`Field "${field}" is empty or missing on item "${item.name ?? "?"}".`);
	}
	return v;
}

/**
 * Unlock, resolve the model's reference to the entry it really names, and ask
 * the user about that entry. The window shows the resolved name and username,
 * so a fuzzy or mistyped reference cannot be approved as some other entry.
 * Only metadata is resolved here; the entry's fields are fetched after the
 * user agrees, by the id that was shown.
 */
async function approveItem(
	st: BwState,
	ctx: ExtensionContext | undefined,
	event: string,
	title: string,
	itemRef: string,
	field: string,
	detail: string,
	signal?: AbortSignal,
): Promise<{ session: string; item: LiteItem } | undefined> {
	const session = await ensureUnlocked(st, ctx, signal);
	const item = await resolveItem(st, session, itemRef, signal);
	const name = item.name || "?";
	const user = item.username ? ` (user: ${item.username})` : "";
	// reveal and delete open their window whatever bitwarden.confirm says:
	// one puts plaintext in the model's context, the other cannot be undone.
	const ok = await confirmAction(ctx, title, `Item:   ${name}${user}\nField:  ${field}\n${detail}\n\nAllow?`, signal, event === "reveal" || event === "delete");
	if (!ok) {
		await auditEvent(event, `deny item="${name}" field=${field}`, st.sessionLabel);
		return undefined;
	}
	return { session, item };
}

/** Read one field of an entry the user has just approved: the entry is fetched now, by the id that was shown. */
async function secretOf(
	session: string,
	item: LiteItem,
	field: string,
	signal?: AbortSignal,
): Promise<{ value: string; itemId: string; itemName: string }> {
	const itemName = item.name || "?";
	if (!item.id) {
		throw new Error(`Bitwarden item "${itemName}" has no id, so ${field === "code" ? "no TOTP code can be generated" : "its fields cannot be read"}.`);
	}
	if (field === "code") {
		const code = (await runBw(["get", "totp", item.id], { session, signal })).trim();
		if (!code) throw new Error(`No TOTP code available for item "${itemName}".`);
		return { value: code, itemId: item.id, itemName };
	}
	const full = await getItemById(session, item.id, signal);
	return { value: extractSecret(full, field), itemId: item.id, itemName };
}

export type BitwardenMeta = { id: string; name: string; username: string; uri: string };

/** Metadata only. Unlocks Bitwarden (master-password window) on first use. */
export async function queryBitwarden(
	st: BwState,
	ctx: ExtensionContext | undefined,
	search: string | undefined,
	signal?: AbortSignal,
	auth?: SettingsAuth,
): Promise<BitwardenMeta[]> {
	const session = await ensureUnlocked(st, ctx, signal, auth);
	let items = await listItems(st, session, signal);
	const query = (search ?? "").trim().toLowerCase();
	if (query) {
		items = items.filter((item) => `${item.name}\n${item.username}\n${item.uri}`.toLowerCase().includes(query));
	}
	return items.map((item) => ({ id: item.id, name: item.name, username: item.username, uri: item.uri }));
}

/**
 * Every item that matches `search`, ready to store in the local vault: all
 * types, field for field. Call only after the user has agreed to the import —
 * this reads secrets.
 */
export async function pullBitwardenItems(
	st: BwState,
	ctx: ExtensionContext | undefined,
	search: string | undefined,
	signal?: AbortSignal,
	auth?: SettingsAuth,
): Promise<Draft[]> {
	const session = await ensureUnlocked(st, ctx, signal, auth);
	const raw: unknown = await runBwJson(["list", "items"], session, signal);
	return filterItems(bitwardenItems(raw), search);
}

export type BitwardenHit = { draft: Draft; label: string };

/**
 * Look one item up, of any type, and return it as a draft with its secrets,
 * with no window of its own: the caller shows the user what was found and asks
 * whether to read it. `undefined` means "no such item"; an ambiguous reference
 * throws with the candidates so the model can pick one.
 */
export async function lookupBitwardenItem(
	st: BwState,
	ctx: ExtensionContext | undefined,
	ref: string,
	signal?: AbortSignal,
	auth?: SettingsAuth,
): Promise<BitwardenHit | undefined> {
	const session = await ensureUnlocked(st, ctx, signal, auth);
	let item: LiteItem;
	try {
		item = await resolveItem(st, session, ref, signal);
	} catch (e) {
		if (e instanceof Error && /^No Bitwarden item matches/.test(e.message)) return undefined;
		throw e;
	}
	if (!item.id) throw new Error(`Bitwarden item "${item.name}" has no id, so it cannot be read.`);
	const full = (await runBwJson(["get", "item", item.id], session, signal)) as unknown;
	const [draft] = bitwardenItems([full]);
	if (!draft) return undefined;
	const who = item.username ? `  ${item.username}` : "";
	return { draft, label: `${draft.name}${who}  (${item.type})` };
}

/**
 * Bitwarden writes an empty field as `null`, the local store as `""`. For a
 * comparison the two are the same emptiness, and object keys carry no order.
 */
function comparable(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(comparable);
	if (value === null || typeof value !== "object") return value === "" ? null : value;
	const out: Record<string, unknown> = {};
	const record = value as Record<string, unknown>;
	for (const key of Object.keys(record).sort()) out[key] = comparable(record[key]);
	return out;
}
const sameJson = (a: unknown, b: unknown): boolean => JSON.stringify(comparable(a)) === JSON.stringify(comparable(b));

const objectBlock = (value: unknown): Record<string, unknown> =>
	value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};

/**
 * The item to send `bw edit item`, given the item as Bitwarden holds it and
 * the local entry mapped onto Bitwarden's shape. Everything Bitwarden keeps
 * and the local store does not (folder, collections, favourite, password
 * history, attachments, URI match rules) stays; what the local store owns is
 * overwritten.
 */
function mergedItem(before: Record<string, unknown>, mapped: Record<string, unknown>, key: string): Record<string, unknown> {
	const oldBlock = objectBlock(before[key]);
	const newBlock = objectBlock(mapped[key]);
	const block: Record<string, unknown> = { ...oldBlock, ...newBlock };
	if (key === "login") {
		// A URI that was already on the item keeps the match rule it had.
		const uriOf = (entry: unknown) => (entry && typeof entry === "object" ? (entry as Record<string, unknown>).uri : undefined);
		const oldUris = Array.isArray(oldBlock.uris) ? oldBlock.uris : [];
		if (Array.isArray(newBlock.uris)) block.uris = newBlock.uris.map((entry) => oldUris.find((old) => uriOf(old) === uriOf(entry)) ?? entry);
		if (!sameJson(oldBlock.password, newBlock.password)) block.passwordRevisionDate = new Date().toISOString();
	}
	return { ...before, ...mapped, [key]: block };
}

export interface BitwardenSaveOptions {
	/** The Bitwarden folder the item goes into; see {@link findBitwardenFolder}. */
	folderId?: string;
}

export interface BitwardenSaveResult {
	id: string;
	name: string;
	/** `unchanged`: nothing the local store owns differs from the item already in Bitwarden. */
	mode: "created" | "updated" | "unchanged";
	/** The item the local entry pointed at was gone from Bitwarden, so a new one was made. */
	relinked: boolean;
}

/**
 * Write one full local entry to Bitwarden. An entry that records where it
 * came from updates that item; any other is created. The item JSON goes to
 * `bw` over stdin, so it is on no command line; nothing here returns a secret.
 */
export async function saveLocalItemToBitwarden(
	st: BwState,
	ctx: ExtensionContext | undefined,
	item: VaultItem,
	signal?: AbortSignal,
	options: BitwardenSaveOptions = {},
): Promise<BitwardenSaveResult> {
	const session = await ensureUnlocked(st, ctx, signal);
	const sourceId = item.source?.kind === "bitwarden" ? item.source.id : undefined;
	let original: Record<string, unknown> | undefined;
	let payload: Record<string, unknown> | undefined;
	let mode: BitwardenSaveResult["mode"] = "created";
	let relinked = false;
	if (sourceId) {
		try {
			const existing: unknown = await runBwJson(["get", "item", sourceId], session, signal);
			if (existing && typeof existing === "object" && !Array.isArray(existing)) original = existing as Record<string, unknown>;
		} catch (error) {
			// Deleted in Bitwarden after it was imported here: a new item is
			// made, and the caller points the local entry at it.
			if (!/not found/i.test(error instanceof Error ? error.message : String(error))) throw error;
			relinked = true;
		}
		if (original) {
			const mapped = localItemToBitwarden(item, true);
			const theirsType = typeof original.type === "number" ? original.type : mapped.type;
			if (theirsType !== mapped.type) {
				const theirs = Object.entries(ITEM_TYPES).find(([, spec]) => spec.code === theirsType)?.[0] ?? `type ${theirsType}`;
				throw new Error(
					`the local entry is a ${item.type} but Bitwarden item ${sourceId} is a ${theirs}; Bitwarden was left unchanged. Save it under a new name to create a separate item.`,
				);
			}
			payload = mergedItem(original, mapped, ITEM_TYPES[item.type].key);
			mode = "updated";
		}
	}
	payload ??= localItemToBitwarden(item);
	if (options.folderId) payload.folderId = options.folderId;
	if (mode === "updated" && original && sameJson(payload, original)) mode = "unchanged";
	if (mode !== "unchanged") {
		// `bw create/edit item` takes the base64 JSON on stdin.
		const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
		const out = await runBw(sourceId && !relinked ? ["edit", "item", sourceId] : ["create", "item"], {
			session,
			input: `${encoded}\n`,
			signal,
		});
		let saved: unknown;
		try {
			saved = JSON.parse(out);
		} catch {
			throw new Error("Bitwarden saved the item but returned an unreadable response; check the vault before retrying");
		}
		const rec = saved && typeof saved === "object" ? (saved as Record<string, unknown>) : {};
		const id = typeof rec.id === "string" ? rec.id : sourceId && !relinked ? sourceId : "";
		if (!id) throw new Error("Bitwarden saved the item but returned no id; check the vault before retrying");
		const name = typeof rec.name === "string" ? rec.name : item.name;
		// The listing this binding cached no longer describes the vault: a name
		// that is looked up next (bw_save again, bw_delete) must resolve to the
		// new item, not to "no such item".
		st.cache = undefined;
		await auditEvent("bw.save", `${mode} item="${name}" (${id})`, sessionLabel(ctx));
		return { id, name, mode, relinked };
	}
	await auditEvent("bw.save", `unchanged item="${item.name}" (${sourceId})`, sessionLabel(ctx));
	return { id: sourceId ?? "", name: item.name, mode, relinked };
}

export interface BitwardenCreateRequest {
	name: string;
	type: ItemType;
	/** The type's own non-secret fields, by Bitwarden's names. Values the model gave. */
	fields?: Record<string, string>;
	/**
	 * Optional secret fields the user is to be asked for as well, by name
	 * (a login's `totp`). The type's primary secret is always asked for; the
	 * other secrets are asked for only when they are named here, because most
	 * items have none, and a window left empty cannot be told from one closed.
	 */
	secrets?: string[];
	/** Login only, kept apart the way the local store keeps them. */
	username?: string;
	uris?: string[];
	notes?: string;
	/** Custom fields the model supplies, NAME → value. Stored as plain text: a value the model has is no secret. */
	customFields?: Record<string, string>;
	/**
	 * Custom fields the user is to type, each in a window, stored hidden
	 * (Bitwarden type 1): an API key, a recovery code. Their names only.
	 */
	customSecrets?: string[];
}

export interface BitwardenCreateOptions {
	folderId?: string;
	/**
	 * Collects one secret from the user, in a window: the typed value, or
	 * undefined when the window was closed or left empty.
	 */
	askSecret: (label: string, signal?: AbortSignal) => Promise<string | undefined>;
}

/** A custom field name that is not blank, and clamped to the length Bitwarden keeps. */
export function normalizeCustomFieldName(raw: string): string {
	const name = raw.replace(/[\r\n]+/g, " ").trim().slice(0, 200);
	if (!name) throw new Error("a custom field needs a name");
	return name;
}

/**
 * The custom fields to write, text ones from the model and hidden ones the
 * user will type, with no name used twice. A name given both ways is an
 * error, so a value can never end up in the wrong kind of field.
 */
export function planCustomFields(
	// An undefined value (a field named with no value) is an empty text field.
	customFields: Record<string, string | undefined> = {},
	customSecrets: string[] = [],
): { fields: Field[]; hidden: string[] } {
	const fields: Field[] = [];
	const seen = new Set<string>();
	for (const [raw, value] of Object.entries(customFields)) {
		const name = normalizeCustomFieldName(raw);
		const key = name.toLowerCase();
		if (seen.has(key)) throw new Error(`custom field "${name}" is given more than once`);
		seen.add(key);
		fields.push({ name, value: value ?? "", type: 0 });
	}
	const hidden: string[] = [];
	for (const raw of customSecrets) {
		const name = normalizeCustomFieldName(raw);
		const key = name.toLowerCase();
		if (seen.has(key)) throw new Error(`custom field "${name}" is given both as text and as a secret; leave its value out so the user types it`);
		seen.add(key);
		hidden.push(name);
	}
	return { fields, hidden };
}

/**
 * The secret every new item of the type is asked for, in a window of its own:
 * the same one `ai-vault add` asks for, the type's primary (a login's
 * password, a card's code, an SSH key's private key). A type with no primary
 * (a note, an identity) is asked for nothing unless the request says so.
 */
export function primarySecretOf(type: ItemType): string | undefined {
	return ITEM_TYPES[type].primary;
}

/**
 * The secrets to ask the user for, in order: the type's own, then the others
 * the request named. A window left empty cannot be told from one closed, so a
 * secret the type has but this item may lack is asked for only on request;
 * naming one the type does not have is an error.
 */
export function secretsToAsk(type: ItemType, wanted: string[] = []): string[] {
	const own = primarySecretOf(type);
	const out: string[] = own ? [own] : [];
	const all = ITEM_TYPES[type].fields.filter((field) => isSecretField(type, field));
	for (const name of wanted) {
		const field = name.trim();
		if (!field) continue;
		if (!all.includes(field)) {
			const others = all.filter((secret) => secret !== own);
			throw new Error(
				`"${field}" is not a secret field of a ${type}.` +
					(others.length ? ` Its optional secrets: ${others.join(", ")}.` : "") +
					(own ? ` ${own} is always asked for.` : ""),
			);
		}
		if (!out.includes(field)) out.push(field);
	}
	return out;
}

/**
 * Create an item in Bitwarden directly, with nothing in the local store.
 *
 * The model supplies the name, the type and the non-secret fields; every
 * secret field of that type is typed by the user, in a window, one at a time,
 * and goes from that window to `bw create item`: the value is in no argv, no
 * conversation and no result. A secret the model filled in is refused here as
 * well as by the tool, so this cannot be used to slip one in. The item is
 * built through the same mapping the local → Bitwarden copy uses, so its
 * JSON is the shape `bw` has already been taking.
 */
export async function createBitwardenItem(
	st: BwState,
	ctx: ExtensionContext | undefined,
	req: BitwardenCreateRequest,
	options: BitwardenCreateOptions,
	signal?: AbortSignal,
): Promise<BitwardenSaveResult> {
	const kind = req.type;
	const given: Record<string, string> = {};
	for (const [field, value] of Object.entries(req.fields ?? {})) {
		const text = typeof value === "string" ? value : "";
		if (text !== "" && isSecretField(kind, field)) {
			throw new Error(`"${field}" is a secret field: leave it empty so the user types it in a dialog`);
		}
		if (text !== "") given[field] = text;
	}
	const known = new Set(ITEM_TYPES[kind].fields);
	for (const field of Object.keys(given)) {
		if (!known.has(field)) {
			throw new Error(
				`"${field}" is not a field of a ${kind}. Its fields: ${ITEM_TYPES[kind].fields.join(", ") || "(none; use notes)"}.`,
			);
		}
	}
	// Which secrets and custom fields there will be is settled before the
	// first window, so nothing is refused after the user has typed anything.
	const secrets = secretsToAsk(kind, req.secrets);
	const planned = planCustomFields(req.customFields, req.customSecrets);
	const session = await ensureUnlocked(st, ctx, signal);
	// A name that already names an item would end with two of the same: the
	// user is told so now, rather than after typing the secrets.
	if (await nameTaken(st, session, req.name, signal)) {
		throw new Error(
			`a Bitwarden item named "${req.name}" already exists. Use bw_save on a local entry to update it, or choose another name.`,
		);
	}
	const data: Record<string, string> = { ...given };
	for (const field of secrets) {
		const value = await options.askSecret(`${req.name} · ${field}`, signal);
		// promptSecret answers undefined for a window closed or left empty:
		// either way the user stopped, and nothing is created.
		if (!value) throw new Error("Cancelled.");
		data[field] = value;
	}
	const item: VaultItem = {
		id: "",
		name: req.name.trim(),
		type: kind,
		...(kind === "login" ? { username: req.username ?? given.username ?? "" } : {}),
		uris: kind === "login" ? (req.uris ?? []) : [],
		notes: req.notes ?? "",
		data,
		fields: [],
	};
	// Custom fields: the model's text ones as given, then one window per
	// hidden one, typed in the order they were named.
	item.fields = [...planned.fields];
	for (const name of planned.hidden) {
		const value = await options.askSecret(`${req.name} · ${name}`, signal);
		// As for the type's own secrets: a window closed or left empty stops the create.
		if (!value) throw new Error("Cancelled.");
		item.fields.push({ name, value, type: 1 });
	}
	const payload = localItemToBitwarden(item);
	if (options.folderId) payload.folderId = options.folderId;
	// `bw create item` takes the base64 JSON on stdin: no command line holds it.
	const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
	let saved: unknown;
	try {
		saved = JSON.parse(await runBw(["create", "item"], { session, input: `${encoded}\n`, signal }));
	} catch {
		throw new Error("Bitwarden did not create the item; check the vault before retrying");
	}
	const rec = saved && typeof saved === "object" ? (saved as Record<string, unknown>) : {};
	const id = typeof rec.id === "string" ? rec.id : "";
	if (!id) throw new Error("Bitwarden created the item but returned no id; check the vault before retrying");
	const name = typeof rec.name === "string" ? rec.name : req.name;
	// The listing this binding cached no longer describes the vault.
	st.cache = undefined;
	await auditEvent("bw.create", `item="${name}" (${id})`, sessionLabel(ctx));
	return { id, name, mode: "created", relinked: false };
}

/** Whether an item with exactly this name is in the vault (the listing only; no secret is read). */
async function nameTaken(st: BwState, session: string, name: string, signal?: AbortSignal): Promise<boolean> {
	const wanted = name.trim().toLowerCase();
	if (!wanted) return false;
	const items = await listItems(st, session, signal);
	return items.some((item) => item.name.trim().toLowerCase() === wanted);
}

/** A Bitwarden folder, as `bw list folders` names it. */
export interface BitwardenFolder {
	id: string;
	name: string;
}

/**
 * The folder a user named. An exact name wins; otherwise a name that contains
 * it, when exactly one does. Nothing is created: a folder that is not there is
 * an error that says which ones are.
 */
export async function findBitwardenFolder(
	st: BwState,
	ctx: ExtensionContext | undefined,
	name: string,
	signal?: AbortSignal,
): Promise<BitwardenFolder> {
	const session = await ensureUnlocked(st, ctx, signal);
	const wanted = name.trim().toLowerCase();
	if (!wanted) throw new Error("no folder name was given");
	const raw: unknown = await runBwJson(["list", "folders"], session, signal);
	const folders: BitwardenFolder[] = (Array.isArray(raw) ? raw : []).flatMap((entry) => {
		const record = objectBlock(entry);
		return typeof record.id === "string" && record.id ? [{ id: record.id, name: String(record.name ?? "") }] : [];
	});
	const exact = folders.filter((folder) => folder.name.toLowerCase() === wanted);
	const hits = exact.length > 0 ? exact : folders.filter((folder) => folder.name.toLowerCase().includes(wanted));
	const known = folders.slice(0, 15).map((folder) => folder.name).join(", ") || "(none)";
	if (hits.length === 1) return hits[0] as BitwardenFolder;
	if (hits.length === 0) throw new Error(`no Bitwarden folder matches "${name}". folders: ${known}`);
	throw new Error(`several Bitwarden folders match "${name}": ${hits.map((folder) => folder.name).join(", ")}. Name one exactly.`);
}

/** What `bw_delete` removed, and how. */
export interface BitwardenDeleteResult {
	id: string;
	name: string;
	username: string;
	/** `true`: gone for good. `false`: in Bitwarden's trash, restorable there for 30 days. */
	permanent: boolean;
}

/**
 * Delete one item from Bitwarden. The window names the item that was really
 * matched (name and username, as the read approvals do), so a mistyped
 * reference cannot delete some other item; it opens on every call whatever
 * `bitwarden.confirm` says, because nothing here asks again. By default the
 * item goes to Bitwarden's trash, where it can be restored; `permanent`
 * skips the trash and says so in the window. The reference resolves to
 * exactly one item or nothing is deleted. Nothing here reads a secret: the
 * id is enough for `bw delete item`.
 */
export async function deleteBitwardenItem(
	st: BwState,
	ctx: ExtensionContext | undefined,
	itemRef: string,
	options: { permanent?: boolean } = {},
	signal?: AbortSignal,
): Promise<BitwardenDeleteResult> {
	const session = await ensureUnlocked(st, ctx, signal);
	const permanent = options.permanent === true;
	const approved = await approveItem(
		st,
		ctx,
		"delete",
		tr("Bitwarden · delete item", "Bitwarden · 删除条目"),
		itemRef,
		tr("(the whole item)", "（整个条目）"),
		permanent
			? tr(
					"PERMANENT delete: the item and its passwords, notes, cards, attachments and history are gone for good. This cannot be undone.",
					"永久删除：该条目及其密码、备注、卡片、附件和历史将被彻底清除。无法撤销。",
				)
			: tr(
					"Delete the item from Bitwarden, with its passwords, notes, cards and attachments. It goes to Bitwarden's trash, where it can be restored for 30 days.",
					"从 Bitwarden 删除该条目，包括密码、备注、卡片和附件。它会进入 Bitwarden 回收站，30 天内可恢复。",
				),
		signal,
	);
	if (!approved) throw new Error("User declined the deletion.");
	if (!approved.item.id) throw new Error(`Bitwarden item "${approved.item.name}" has no id, so it cannot be deleted.`);
	// The id is the whole request; `--nointeraction` makes bw ask nothing more.
	await runBw(["delete", "item", approved.item.id, ...(permanent ? ["--permanent"] : [])], { session, signal });
	await auditEvent(
		"bw.delete",
		`${permanent ? "permanent" : "trash"} item="${approved.item.name}" (${approved.item.id})`,
		sessionLabel(ctx),
	);
	// The list no longer holds it; the next lookup must not resolve to it.
	st.cache = undefined;
	return { id: approved.item.id, name: approved.item.name, username: approved.item.username, permanent };
}

export function normalizeEnvName(raw: string): string {
	const name = raw.trim().toUpperCase();
	if (!/^[A-Z_][A-Z0-9_]*$/.test(name)) {
		throw new Error(`Invalid env var name "${raw}". Use letters, digits, underscores; must not start with a digit.`);
	}
	if (ENV_BLOCKLIST.test(name)) {
		throw new Error(`Env var name "${name}" is blocked (shell/loader/Bitwarden internals). Pick a specific name like MYAPP_TOKEN.`);
	}
	return name;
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
			const session = await ensureUnlocked(st, ctx, signal);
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
			const gone = await deleteBitwardenItem(st, ctx, params.item, { permanent: params.permanent }, signal);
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
					ctx,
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
				ctx,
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
				ctx,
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
				ctx,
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
				await lock(st, "user");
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
					await ensureUnlocked(st, ctx);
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
		await lock(st, `session-${reason}`);
		safeStatus(ctx, undefined);
	});
}

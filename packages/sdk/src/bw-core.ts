/**
 * The Bitwarden core, with no host in it.
 *
 * Everything here is what any agent host needs to use a Bitwarden vault
 * through the `bw` CLI: unlocking and keeping one session key per binding,
 * resolving a model's reference to the item it really names, asking before a
 * secret moves, creating, updating and deleting items, and the audit line
 * that names who asked. The host — pi, omp, OpenCode — supplies the windows
 * and nothing else, through {@link BwHost}.
 *
 * Secrets do not leave this file's callers: they go to `bw` over stdin or
 * come back from it to a window, never into an argument list, a log or a
 * tool result.
 */

import { spawn } from "node:child_process";
import { existsSync, promises as fs } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { bitwardenItems, filterItems, isSecretField, ITEM_TYPES, localItemToBitwarden, parseItemType } from "./import-map.js";
import type { Draft, Field, ItemSummary, ItemType, VaultItem } from "./types.js";
import { CliError, npmShimLaunch, type CliLaunch } from "./cli.js";
import { approvalDecision, getSettingsSafe, settingsCli, type ApprovalAction, type Settings, type SettingsAuth } from "./settings.js";
import { tr } from "./i18n.js";
import { ensureUnlocked as unlockLocal, tokenArgs, type Scope } from "./session.js";
import { loginPassword } from "./entry.js";
import { LOCAL_FIELD_RE, readLocalField } from "./field.js";
import { forDialog, untilAborted, type PromptHost } from "./prompt.js";
import { scrubText } from "./scrub.js";

/** A timer handle, whoever made it (Node's has unref; a host's may have clear). */
export interface BwTimer {
	unref?: () => void;
	clear?: () => void;
}

/**
 * What the core needs from the host it runs in. pi and OpenCode each hand in
 * their own; the core knows nothing else about either.
 */
export interface BwHost {
	/** The Bitwarden master password, asked for the host's way: a desktop window, or its input dialog. */
	askMasterPassword(signal?: AbortSignal): Promise<string>;
	/** A yes/no question for the user, in a window. */
	confirm(title: string, message: string, signal?: AbortSignal): Promise<boolean>;
	/** Names the session or subagent behind each audit line. */
	readonly sessionLabel?: string;
	/** Runs `tick` every `ms` until the binding is locked. */
	setInterval(tick: () => void, ms: number): BwTimer;
	/**
	 * Called whenever this binding locks (by the user, on idle, or when its
	 * session ends), before the key is dropped. A host that copied a secret
	 * to the clipboard clears it here.
	 */
	onLock?(): Promise<void>;
	warn?(message: string): void;
}

const STATE_DIR = process.env.OMP_VAULT_BW_DIR ?? path.join(homedir(), ".bw", "pi-extension");

/** The extension's own knobs are settings in the store: one machine, one answer, inside the ciphertext. */
export async function extensionConfig(): Promise<Settings["extension"]> {
	return (await getSettingsSafe()).extension;
}

const BW_TIMEOUT_MS = 120_000;

const ENV_BLOCKLIST =
	/^(PATH|HOME|SHELL|USER|LOGNAME|PWD|OLDPWD|IFS|PS1|PS2|PROMPT_COMMAND|BASH_ENV|BASH_FUNC_.+|BASH_LOADABLES_PATH|ENV|SHELLOPTS|BASHOPTS|LD_.+|DYLD_.+|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|RUBYOPT|NODE_OPTIONS|NODE_PATH|GIT_CONFIG|GIT_CONFIG_GLOBAL|GIT_CONFIG_SYSTEM|GIT_SSH|GIT_SSH_COMMAND|GIT_ASKPASS|GIT_EDITOR|GIT_PAGER|GIT_EXTERNAL_DIFF|SSH_AUTH_SOCK|SSH_ASKPASS|SUDO_ASKPASS|LESSOPEN|LESSCLOSE|PAGER|MANPAGER|EDITOR|VISUAL|BROWSER|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|CURL_HOME|CURL_CA_BUNDLE|http_proxy|https_proxy|all_proxy|no_proxy|PI_.+|BW_.+)$/i;

export const FIELD_RE = /^(password|totp|code|notes|field:[\w.\- ]{1,64})$/;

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
	sshKey?: { privateKey?: string; publicKey?: string; keyFingerprint?: string };
	fields?: { name?: string; value?: string; type?: number }[];
};

/** Only metadata is cached; secrets stay in the vault process until needed. */
type LiteItem = { id: string; name: string; username: string; uri: string; uris: string[]; fingerprint?: string; type: string };

interface UnlockWaiter {
	signal?: AbortSignal;
	auth?: SettingsAuth;
}

interface UnlockAttempt {
	controller: AbortController;
	waiters: Set<UnlockWaiter>;
	result: Promise<{ key: string; epoch: number }>;
}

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
	inFlight?: UnlockAttempt;
	/** A failed explicit CLI lock can be retried after the local key is gone. */
	retryCliLock?: boolean;
	/** Bumped by lock(): an unlock that started earlier is discarded. */
	epoch: number;
	/** Metadata only; an entry's fields are fetched by id, for an approved request. */
	cache?: { at: number; items: LiteItem[] };
	/** Audit label of the session or subagent this binding serves (set when it unlocks). */
	sessionLabel?: string;
	/** pi only: ENV -> injected secret, read by this binding's bash tool. */
	injected: Map<string, InjectedSecret>;
	/** Made by the host (see BwHost.setInterval); cleared on lock. */
	lockTimer?: BwTimer;
	autoLockStarting?: boolean;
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
export const scrubValues = new Map<string, { env: string; value: string }>();

const MAX_SCRUB_VALUES = 512;

/**
 * Bindings in this process that still hold a Bitwarden session key.
 *
 * `bw lock` destroys every active session key, not just ours, so it must run
 * only for an explicit lock of the last local binding. This counter cannot
 * see other processes or the sealed key saved for the next host.
 */
let liveSessionKeys = 0;

function acquireSessionKey(): void {
	liveSessionKeys++;
}

/** Returns true when no binding in this process holds a key. */
function releaseSessionKey(): boolean {
	if (liveSessionKeys > 0) liveSessionKeys--;
	return liveSessionKeys === 0;
}

export function rememberScrubValue(env: string, value: string): void {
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

export function tail(s: string, n = 200): string {
	const t = s.trim();
	if (!t) return "";
	return t.length > n ? t.slice(-n) : t;
}

/** Most output kept per stream; a runaway command must not exhaust memory. */
export const OUTPUT_CAP = 8 * 1024 * 1024;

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
export function childEnv(extra?: Record<string, string>): NodeJS.ProcessEnv {
	const env: NodeJS.ProcessEnv = {};
	for (const [key, value] of Object.entries(process.env)) {
		if (!key.startsWith("BW_")) env[key] = value;
	}
	if (extra) Object.assign(env, extra);
	return env;
}

export const WIN32 = process.platform === "win32";

/** A file under the Windows directory: `%SystemRoot%` already is `C:\Windows`. */
export const systemFile = (...parts: string[]): string => path.join(process.env.SystemRoot ?? "C:/Windows", ...parts);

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
export const COPY_TIMEOUT_MS = 15_000;

export function exec(cmd: string, args: string[], opts: ExecOptions = {}): Promise<ExecResult> {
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
	const raw = await runBw(args, { session, signal });
	try {
		return JSON.parse(raw);
	} catch {
		// JSON.parse errors may quote part of the vault response.
		throw new Error("Invalid JSON from Bitwarden CLI.");
	}
}

let statusCache: { at: number; json: any } | undefined;

export async function bwStatus(session?: string, signal?: AbortSignal): Promise<any> {
	// With a session, this verifies that key. Without one it asks whether the CLI
	// itself is locked; a stale BW_SESSION in the host env would make it exit
	// non-zero, so the probe never inherits the env (see childEnv).
	if (session) {
		return runBwJson(["status"], session, signal);
	}
	if (statusCache && Date.now() - statusCache.at < 3000) return statusCache.json;
	const json = await runBwJson(["status"], undefined, signal);
	statusCache = { at: Date.now(), json };
	return json;
}

export function touchActivity(st: BwState): void {
	st.lastActivity = Date.now();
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
		fingerprint: raw.sshKey?.keyFingerprint,
		uris: (raw.login?.uris ?? []).map((u) => u.uri ?? ""),
		type,
	};
}

// The same persisted key may be reused after a lock. Check the binding's
// generation too, so an old dialog or CLI result cannot cross that boundary.
function sessionGuard(st: BwState, session: string, signal?: AbortSignal, auth?: SettingsAuth): () => void {
	const epoch = st.epoch;
	return () => {
		if (!isCurrent({ signal, auth }) || st.epoch !== epoch || st.key !== session) {
			throw new Error("Cancelled: Bitwarden session changed.");
		}
	};
}

export async function listItems(
	st: BwState,
	session: string,
	signal?: AbortSignal,
	opts: { fresh?: boolean; sync?: boolean; auth?: SettingsAuth } = {},
): Promise<LiteItem[]> {
	const assertCurrent = sessionGuard(st, session, signal, opts.auth);
	assertCurrent();
	if (opts.sync) {
		await runBw(["sync"], { session, signal });
		assertCurrent();
		st.cache = undefined;
	}
	if (!opts.fresh && st.cache && Date.now() - st.cache.at < 5 * 60_000) return st.cache.items;
	const raw = (await runBwJson(["list", "items"], session, signal)) as BwItem[];
	assertCurrent();
	const items = raw.map(toLite);
	st.cache = { at: Date.now(), items };
	return items;
}

/** The whole entry, secret fields included. Called only for an entry the user already approved, by id. */
export async function getItemById(session: string, id: string, signal?: AbortSignal): Promise<BwItem> {
	try {
		return (await runBwJson(["get", "item", id], session, signal)) as BwItem;
	} catch (e) {
		// Only a missing item is reported as such; a CLI or network error keeps its own message.
		if (e instanceof Error && /not found/i.test(e.message)) throw new Error(`No Bitwarden item with id ${id}.`);
		throw e;
	}
}

function itemScore(item: LiteItem, query: string): number {
	const haystack = `${item.name} ${item.username} ${item.uris.join(" ")}`.toLowerCase();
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
export async function resolveItem(st: BwState, session: string, ref: string, signal?: AbortSignal, auth?: SettingsAuth): Promise<LiteItem> {
	if (UUID_RE.test(ref)) {
		let items = await listItems(st, session, signal, { auth });
		// An item created after the cache was filled is missing from it: look once more.
		if (!items.some((i) => i.id === ref)) items = await listItems(st, session, signal, { fresh: true, auth });
		const byId = items.find((i) => i.id === ref);
		if (byId) return byId;
		throw new Error(`No Bitwarden item with id ${ref}. Use bw_list to browse item ids.`);
	}

	const items = await listItems(st, session, signal, { fresh: true, auth });
	const query = ref.trim().toLowerCase();
	if (!query) throw new Error("Item reference is empty; pass an item name or id.");
	const exact = items.filter((i) => i.name.toLowerCase() === query);
	const partial = items.filter((i) =>
		`${i.name}\n${i.username}\n${i.uris.join("\n")}`.toLowerCase().includes(query),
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
	else if (field === "privateKey") {
		const key = item.sshKey?.privateKey?.trim();
		// ssh-add expects LF and a final newline, even when the vault omitted it.
		if (key) v = key.replace(/\r\n?/g, "\n") + "\n";
	}
	else if (field.startsWith("field:")) {
		const name = field.slice(6);
		v = item.fields?.find((f) => f.name === name)?.value;
	}
	if (typeof v !== "string" || v.length === 0) {
		throw new Error(`Field "${field}" is empty or missing on item "${item.name ?? "?"}".`);
	}
	return v;
}

/** Read one field of an entry the user has just approved: the entry is fetched now, by the id that was shown. */
export async function secretOf(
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

export interface BitwardenCreateRequest {
	password?: string;
	name: string;
	type: ItemType;
	/** The type's own non-secret fields, by Bitwarden's names. Values the model gave. */
	fields?: Record<string, string | undefined>;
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
	customFields?: Record<string, string | undefined>;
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

/** Whether an item with exactly this name is in the vault (the listing only; no secret is read). */
async function nameTaken(st: BwState, session: string, name: string, signal?: AbortSignal): Promise<boolean> {
	const wanted = name.trim().toLowerCase();
	if (!wanted) return false;
	const items = await listItems(st, session, signal, { fresh: true });
	return items.some((item) => item.name.trim().toLowerCase() === wanted);
}

/** What `bw_edit` changes on one item. Every member is optional: what is left out stays as it is. */
export interface BitwardenEditRequest {
	password?: string;
	/** The item: its name, its id, or whatever else resolves to exactly one item. */
	item: string;
	/** A new name for the item. */
	name?: string;
	/** The type's own non-secret fields to set, by Bitwarden's names. `""` clears the field. */
	fields?: Record<string, string>;
	/** Secret fields to set, each typed by the user in a window: a new password, a new TOTP seed. */
	secrets?: string[];
	/** Login only: the username. `""` clears it. */
	username?: string;
	/** Login only: the URIs, replacing every one the item has. */
	uris?: string[];
	/** The notes. `""` clears them. */
	notes?: string;
	/** Custom fields to set by name: a field the item lacks is added, one it has is overwritten (as plain text). */
	customFields?: Record<string, string>;
	/** Custom fields to set, each typed by the user and stored hidden. */
	customSecrets?: string[];
	/** Names of custom fields to remove. */
	removeCustomFields?: string[];
	/** The Bitwarden folder to move the item to, by its exact name. */
	folder?: string;
}

/**
 * One line of what `bw_edit` will do, for the window that asks: what a
 * field holds now and what it will hold. A secret is never either: it is
 * dots before and dots after, so the window can say it changes without
 * saying what it is.
 */
export interface BitwardenEditChange {
	field: string;
	before: string;
	after: string;
	/** A secret, shown as dots on both sides. */
	secret?: boolean;
}

export interface BitwardenEditOptions extends BitwardenCreateOptions {
	/** Set when the caller resolved `req.folder`: the item is moved there. */
	folderId?: string;
	/** The folder's name as the request gave it, for the window. */
	folderName?: string;
}

export interface BitwardenEditResult {
	id: string;
	name: string;
	/** How many fields the edit set, added or removed; 0 when there was nothing to do. */
	changes: number;
}

const shownValue = (value: unknown, secret: boolean): string =>
	secret ? "••••" : value === null || value === undefined || value === "" ? "(empty)" : forDialog(value as string, 80);

/**
 * The edit as a list of changes: what differs between the item as
 * Bitwarden holds it and the item this request would make of it. Built
 * before anything is typed, so the window can show the whole of it and a
 * request that changes nothing can be refused without a window.
 */
export function planItemEdit(
	before: Record<string, unknown>,
	kind: ItemType,
	req: Omit<BitwardenEditRequest, "item">,
	planned: ReturnType<typeof planCustomFields>,
): { changes: BitwardenEditChange[]; patch: Record<string, unknown> } {
	const key = ITEM_TYPES[kind].key;
	const block = objectBlock(before[key]);
	const next: Record<string, unknown> = { ...block };
	const changes: BitwardenEditChange[] = [];
	const secretFields = new Set(ITEM_TYPES[kind].fields.filter((field) => isSecretField(kind, field)));
	const differs = (a: unknown, b: unknown) => !sameJson(a ?? "", b ?? "");

	for (const [field, value] of Object.entries(req.fields ?? {})) {
		if (secretFields.has(field)) continue; // the user types those: handled below
		if (differs(next[field], value)) {
			changes.push({ field, before: shownValue(next[field], false), after: shownValue(value, false) });
			next[field] = value;
		}
	}
	// A secret the request names is a change whether or not it differs: the
	// user types it now, and it is not read to find out whether it would be
	// the same. The placeholder stands for it until it has been typed.
	for (const field of req.secrets ?? []) {
		if (!secretFields.has(field)) continue; // not this type's secret: editBitwardenItem refuses it, naming the type
		changes.push({ field, before: "••••", after: "••••", secret: true });
		next[field] = EDIT_SECRET_PLACEHOLDER;
	}
	const patch: Record<string, unknown> = {};
	if (req.name !== undefined && req.name.trim() !== "" && req.name.trim() !== (before.name as string | undefined)) {
		changes.push({ field: "name", before: shownValue(before.name, false), after: shownValue(req.name, false) });
		patch.name = req.name.trim();
	}
	if (kind === "login" && req.username !== undefined && differs(block.username, req.username)) {
		changes.push({ field: "username", before: shownValue(block.username, false), after: shownValue(req.username, false) });
		next.username = req.username;
	}
	if (kind === "login" && req.uris !== undefined) {
		const oldUris = Array.isArray(block.uris) ? block.uris.map((u) => objectBlock(u).uri ?? "") : [];
		if (!sameJson(oldUris, req.uris)) {
			changes.push({ field: "uris", before: shownValue(oldUris.join(", ") || "(empty)", false), after: shownValue(req.uris.join(", ") || "(empty)", false) });
			// A URI that was already on the item keeps the match rule it had.
			next.uris = req.uris.map((uri) => (Array.isArray(block.uris) ? block.uris.find((old) => objectBlock(old).uri === uri) : undefined) ?? { uri, match: null });
		}
	}
	if (req.notes !== undefined && differs(before.notes, req.notes)) {
		changes.push({ field: "notes", before: shownValue(before.notes, false), after: shownValue(req.notes, false) });
		patch.notes = req.notes;
	}

	// Custom fields: by name, case-sensitively as Bitwarden keeps them.
	const beforeCustomChanges = changes.length;
	const oldCustom = Array.isArray(before.fields) ? (before.fields as Record<string, unknown>[]).map(objectBlock) : [];
	const custom = oldCustom.map((field) => ({ ...field }));
	const removed = new Set((req.removeCustomFields ?? []).map((name) => name.trim()).filter(Boolean));
	const after = custom.filter((field) => {
		if (removed.has(String(field.name ?? ""))) {
			changes.push({ field: String(field.name), before: shownValue(field.value, field.type === 1), after: "(removed)" });
			return false;
		}
		return true;
	});
	const setCustom = (name: string, value: unknown, type: number, secret: boolean) => {
		const at = after.findIndex((field) => String(field.name ?? "") === name);
		const existing = at >= 0 ? after[at] : undefined;
		if (existing) {
			if (secret || differs(existing.value, value)) {
				changes.push({ field: name, before: shownValue(existing.value, secret || existing.type === 1), after: secret ? "••••" : shownValue(value, false), secret });
				after[at] = { ...existing, value, type };
			}
		} else {
			changes.push({ field: name, before: "(none)", after: secret ? "••••" : shownValue(value, false), secret });
			after.push({ name, value, type });
		}
	};
	for (const field of planned.fields) setCustom(field.name, field.value, 0, false);
	for (const name of planned.hidden) setCustom(name, EDIT_SECRET_PLACEHOLDER, 1, true);
	if (changes.length > beforeCustomChanges) patch.fields = after;

	return { changes, patch: { ...patch, [key]: next } };
}

/** Stands for a secret in the patch until the user has typed it. */
const EDIT_SECRET_PLACEHOLDER = Symbol("typed secret");

/**
 * Change one item in Bitwarden in place, with nothing in the local store.
 *
 * `bw edit item` takes the whole item, so the item is fetched, the fields
 * the request names are set on it, and everything else — what only
 * Bitwarden keeps: folder, collections, favourite, password history,
 * attachments, URI match rules — is sent back as it was. A field the
 * request does not name is not touched; one named with `""` is cleared.
 * Secrets are typed by the user in a window, after a window that lists
 * every change with each secret as dots. A request that changes nothing
 * is refused without a window. The item's type cannot change: that is a
 * different item, and Bitwarden would lose the type's block.
 */
export async function editBitwardenItem(
	st: BwState,
	host: BwHost,
	req: BitwardenEditRequest,
	options: BitwardenEditOptions,
	signal?: AbortSignal,
): Promise<BitwardenEditResult> {
	try {
		return await applyBitwardenEdit(st, host, req, options, signal);
	} catch (error) {
		if (!(error instanceof Error && error.message === "User declined the edit.")) {
			await auditEvent("bw.edit", `error item="${forDialog(req.item, 80)}"`, host.sessionLabel);
		}
		throw error;
	}
}

async function applyBitwardenEdit(
	st: BwState,
	host: BwHost,
	req: BitwardenEditRequest,
	options: BitwardenEditOptions,
	signal?: AbortSignal,
): Promise<BitwardenEditResult> {
	for (const [field, value] of Object.entries(req.fields ?? {})) {
		const types = (Object.keys(ITEM_TYPES) as ItemType[]).filter(type => ITEM_TYPES[type].fields.includes(field));
		if (value && types.length && types.every(type => isSecretField(type, field))) {
			throw new Error(`"${field}" is a secret field: name it in \`secrets\` so the user types it in a dialog`);
		}
	}
	const password = loginPassword(req.password, undefined, req.secrets);
	const customFields = req.customFields ?? {};
	const customSecrets = req.customSecrets ?? [];
	// Refused before any window: a named secret the type does not have, a
	// custom field given both ways, or one to remove and to set.
	const wanted = secretsToAskForEdit(req);
	if (password !== undefined) wanted.push("password");
	const planned = planCustomFields(customFields, customSecrets);
	const removing = new Set((req.removeCustomFields ?? []).map((name) => normalizeCustomFieldName(name)));
	for (const name of [...planned.fields.map((f) => f.name), ...planned.hidden]) {
		if (removing.has(name)) throw new Error(`custom field "${name}" is both removed and set; do one or the other`);
	}
	const session = await ensureUnlocked(st, host, signal);
	const assertCurrent = sessionGuard(st, session, signal);
	const folder = req.folder?.trim();
	if (folder && !options.folderId) {
		const resolved = await findBitwardenFolder(st, host, folder, signal);
		assertCurrent();
		options = { ...options, folderId: resolved.id, folderName: resolved.name };
	}
	const item = await resolveItem(st, session, req.item, signal);
	if (!item.id) throw new Error(`Bitwarden item "${item.name}" has no id, so it cannot be edited.`);
	assertCurrent();
	const before = (await runBwJson(["get", "item", item.id], session, signal)) as Record<string, unknown>;
	assertCurrent();
	const code = typeof before.type === "number" ? before.type : 1;
	const entry = (Object.entries(ITEM_TYPES) as [ItemType, (typeof ITEM_TYPES)[ItemType]][]).find(([, spec]) => spec.code === code);
	if (!entry) throw new Error(`Bitwarden item "${item.name}" has type ${code}, which is not one this can edit.`);
	const kind: ItemType = entry[0];
	// A secret the type does not have is refused by name, before the plan:
	// the plan would skip it, and the edit would look like an empty one.
	for (const field of wanted) {
		// A secret of this type is a field it has that is secret. isSecretField
		// goes by name alone (privateKey is a secret whoever holds it), so a
		// login would otherwise accept a privateKey it has nowhere to put.
		if (!ITEM_TYPES[kind].fields.includes(field) || !isSecretField(kind, field)) {
			const own = ITEM_TYPES[kind].fields.filter((f) => isSecretField(kind, f));
			throw new Error(`"${field}" is not a secret field of a ${kind}.${own.length ? ` Its secret fields: ${own.join(", ")}.` : ""}`);
		}
	}
	for (const field of Object.keys(req.fields ?? {})) {
		if (!ITEM_TYPES[kind].fields.includes(field)) throw new Error(`"${field}" is not a field of a ${kind}.`);
		if (req.fields?.[field] && isSecretField(kind, field)) throw new Error(`"${field}" is a secret field: use secrets instead`);
	}
	const { changes, patch } = planItemEdit(before, kind, { ...req, secrets: wanted }, planned);
	if (options.folderId && options.folderId !== before.folderId) {
		changes.push({ field: "folder", before: "(current)", after: forDialog(options.folderName || options.folderId, 80) });
	}
	if (changes.length === 0) throw new Error(`nothing to change on "${item.name}": every field already holds the value given.`);

	const lines = changes.slice(0, 20).map((c) => `${c.field}:  ${c.before}  →  ${c.after}`);
	const more = changes.length > 20 ? `\n… and ${changes.length - 20} more` : "";
	const approved = await approveEdit(
		host,
		`Item:  ${item.name}${item.username ? ` (user: ${item.username})` : ""}\n\n${lines.join("\n")}${more}` +
			"\n\nFields not listed stay as they are.",
		signal,
	);
	if (!approved) {
		await auditEvent("bw.edit", `deny item="${item.name}"`, host.sessionLabel);
		throw new Error("User declined the edit.");
	}

	// The secrets the user types now take the placeholder's place.
	assertCurrent();
	const typed = new Map<string, string>();
	for (const field of wanted) {
		const value = field === "password" && password !== undefined ? password : await options.askSecret(`${item.name} · ${field}`, signal);
		assertCurrent();
		if (!value) throw new Error("Cancelled.");
		typed.set(field, value);
	}
	const typedCustom = new Map<string, string>();
	for (const name of planned.hidden) {
		const value = await options.askSecret(`${item.name} · ${name}`, signal);
		assertCurrent();
		if (!value) throw new Error("Cancelled.");
		typedCustom.set(name, value);
	}
	// Every placeholder is the whole value of the field it sits under, and
	// that field has a typed secret by now: the type's own under its name,
	// a custom one under the name it was given.
	const typeKey = ITEM_TYPES[kind].key;
	const block = objectBlock(patch[typeKey]);
	const nextBlock: Record<string, unknown> = {};
	for (const [field, value] of Object.entries(block)) {
		const secret = value === EDIT_SECRET_PLACEHOLDER ? typed.get(field) : undefined;
		if (value === EDIT_SECRET_PLACEHOLDER && secret === undefined) throw new Error("a secret was not typed; Bitwarden was left unchanged");
		nextBlock[field] = secret ?? value;
	}
	const nextFields = Array.isArray(patch.fields)
		? (patch.fields as Record<string, unknown>[]).map((field) => {
				const secret = field.value === EDIT_SECRET_PLACEHOLDER ? typedCustom.get(String(field.name)) : undefined;
				if (field.value === EDIT_SECRET_PLACEHOLDER && secret === undefined) throw new Error("a secret was not typed; Bitwarden was left unchanged");
				return field.value === EDIT_SECRET_PLACEHOLDER ? { ...field, value: secret } : field;
			})
		: undefined;
	// mergedItem keeps what only Bitwarden holds on the type's block (URI
	// match rules, a password's revision date is set anew below).
	const payload = mergedItem(before, { ...patch, [typeKey]: nextBlock }, typeKey);
	if (options.folderId) payload.folderId = options.folderId;
	if (patch.name !== undefined) payload.name = patch.name;
	if (patch.notes !== undefined) payload.notes = patch.notes;
	if (nextFields) payload.fields = nextFields;
	const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
	assertCurrent();
	await runBw(["edit", "item", item.id], { session, input: `${encoded}\n`, signal });
	st.cache = undefined;
	await auditEvent("bw.edit", `item="${(payload.name as string) ?? item.name}" (${item.id}) changes=${changes.length}`, host.sessionLabel);
	return { id: item.id, name: typeof payload.name === "string" ? payload.name : item.name, changes: changes.length };
}

/** The secret fields the edit will set, checked against the item's type once it is known. */
function secretsToAskForEdit(req: BitwardenEditRequest): string[] {
	const out: string[] = [];
	for (const raw of req.secrets ?? []) {
		const field = raw.trim();
		if (field && !out.includes(field)) out.push(field);
	}
	return out;
}

async function approveEdit(host: BwHost, body: string, signal?: AbortSignal): Promise<boolean> {
	if (await approvalFor("edit", host.sessionLabel, signal) === "allow") return true;
	return host.confirm(tr("Bitwarden · edit item", "Bitwarden · 编辑条目"), `${body}\n\nSave these changes?`, signal);
}

/** A Bitwarden folder, as `bw list folders` names it. */
export interface BitwardenFolder {
	id: string;
	name: string;
}

/** What `bw_delete` removed, and how. */
export interface BitwardenDeleteResult {
	id: string;
	name: string;
	username: string;
	/** `true`: gone for good. `false`: in Bitwarden's trash, restorable there for 30 days. */
	permanent: boolean;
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

export async function approvalFor(
	action: ApprovalAction,
	session: string | undefined,
	signal?: AbortSignal,
	itemId?: string,
	auth?: SettingsAuth,
) {
	const { effect, rule } = await approvalDecision(action, signal, itemId, auth);
	if (signal?.aborted) throw new Error("Cancelled.");
	await auditEvent("approval", `action=${action} decision=${effect} rule=${rule}`, session);
	if (signal?.aborted) throw new Error("Cancelled.");
	return effect;
}

function startAutoLock(st: BwState, host: BwHost): void {
	st.lastActivity = Date.now();
	if (st.lockTimer || st.autoLockStarting) return;
	st.autoLockStarting = true;
	void extensionConfig()
		.then(({ autoLockMinutes }) => {
			st.autoLockStarting = false;
			if (st.lockTimer || !st.key) return;
			const autoLockMs = autoLockMinutes > 0 ? autoLockMinutes * 60_000 : 0;
			if (!autoLockMs) return;
			const tick = () => {
				if (st.key && autoLockMs && Date.now() - st.lastActivity > autoLockMs) void lock(st, "auto-idle", host);
			};
			// A timer the host makes may be cleared for us on session shutdown (omp); this one is cleared on lock.
			st.lockTimer = host.setInterval(tick, 30_000);
			st.lockTimer.unref?.();
		})
		.catch(() => {
			st.autoLockStarting = false;
		});
}

// Finish a due sync before publishing the session, including restored sessions.
async function syncIfDue(key: string, lastSync: string | undefined, signal?: AbortSignal): Promise<void> {
	const at = Date.parse(lastSync ?? "");
	if (Number.isFinite(at) && Date.now() - at <= 15 * 60_000) return;
	await runBw(["sync"], { session: key, signal }).catch(() => {
		/* Offline: the CLI can still read its local copy. */
	});
}

function requestSignal(signal?: AbortSignal, auth?: SettingsAuth): AbortSignal | undefined {
	if (!auth?.signal || auth.signal === signal) return signal;
	return signal ? AbortSignal.any([signal, auth.signal]) : auth.signal;
}

function isCurrent({ signal, auth }: UnlockWaiter): boolean {
	return !signal?.aborted && (!auth || auth.current());
}

/**
 * Only an explicit /bw unlock may use a local login. Background tools still prompt after /bw lock.
 * The native bw-unlock subcommand (crates/ai-vault/src/cli.rs) applies the same local-login
 * policy for callers without a host; keep the two in sync.
 */
export async function unlockBitwardenCli(st: BwState, host: BwHost, scope: Scope, dialogs: PromptHost): Promise<void> {
	const binding = scope.cancel.signal;
	const cli = settingsCli();
	await ensureUnlocked(st, {
		...host,
		async askMasterPassword(signal) {
			const name = (process.env.AI_VAULT_BW_ENTRY ?? "bw-cli").trim();
			if (!name) throw new Error("AI_VAULT_BW_ENTRY must name a local login.");
			const request = signal ? AbortSignal.any([signal, binding]) : binding;
			if (!cli.available || !existsSync(path.join(cli.dir, "store.json"))) return host.askMasterPassword(request);
			const token = scope.token;
			const current = () => !request.aborted && scope.token === token;
			let list;
			try {
				// Do not open a second, local master-password dialog just to check for the login.
				list = await cli.json<{ items: ItemSummary[] }>(["list", ...tokenArgs({ token })], {
					signal: request, current, env: { AI_VAULT_NO_UI: "1" },
				});
			} catch (error) {
				if (current() && !token && error instanceof CliError && (error.auth || error.needsUi === "password")) {
					return host.askMasterPassword(request);
				}
				throw error;
			}
			const item = list.items.find(i => i.name.toLowerCase() === name.toLowerCase());
			if (!item) return host.askMasterPassword(request);
			if (item.type !== "login") throw new Error("The Bitwarden entry must be a local login.");
			const auth = await unlockLocal(scope, {
				requester: host.sessionLabel ?? "bw-unlock", dialogs,
				notify(message) { throw new Error(message); },
			}, request);
			if (!auth) throw new Error("Cancelled.");
			const result = await readLocalField(auth, {
				name: item.name, field: "password", reason: "Unlock Bitwarden CLI",
				confirm: {
					title: tr("ai-vault · unlock Bitwarden", "ai-vault · 解锁 Bitwarden"),
					message: tr(
						`Use "${forDialog(item.name)}" to unlock Bitwarden CLI? This grants the same requester read access for 5 minutes.`,
						`使用「${forDialog(item.name)}」解锁 Bitwarden CLI？同一请求方将获得 5 分钟读取授权。`,
					),
				},
			}, dialogs, request);
			if (!auth.current()) throw new Error("Cancelled: vault session changed.");
			return result.value;
		},
	}, binding);
}

export async function ensureUnlocked(st: BwState, host: BwHost, signal?: AbortSignal, auth?: SettingsAuth): Promise<string> {
	const waiter = { signal: requestSignal(signal, auth), auth };
	if (!isCurrent(waiter)) throw new Error("Cancelled: vault session changed.");
	touchActivity(st);
	st.sessionLabel = host.sessionLabel;
	if (st.key && Date.now() - st.verifiedAt < 30_000) return st.key;

	// Share verification as well as the prompt. Each request owns its own
	// cancellation and authority, including the one that opened the dialog.
	if (!st.inFlight) {
		const controller = new AbortController();
		const waiters = new Set<UnlockWaiter>();
		const result = Promise.resolve().then(() => refreshSession(st, host, controller.signal, waiters))
			.finally(() => {
				if (st.inFlight?.controller === controller) st.inFlight = undefined;
			});
		st.inFlight = { controller, waiters, result };
	}
	const attempt = st.inFlight;
	attempt.waiters.add(waiter);
	try {
		const stop = attempt.controller.signal;
		const result = await untilAborted(attempt.result, waiter.signal ? AbortSignal.any([stop, waiter.signal]) : stop);
		if (!result) throw new Error("Cancelled.");
		if (!isCurrent(waiter) || result.epoch !== st.epoch || result.key !== st.key) {
			throw new Error("Cancelled: Bitwarden session changed.");
		}
		return result.key;
	} finally {
		attempt.waiters.delete(waiter);
		if (!attempt.waiters.size && st.inFlight === attempt) {
			st.inFlight = undefined;
			attempt.controller.abort();
		}
	}
}

async function refreshSession(st: BwState, host: BwHost, signal: AbortSignal, waiters: Set<UnlockWaiter>) {
	let epoch = st.epoch;
	// Select a live caller anew at each CLI boundary. A cancelled request
	// cannot lend its local vault credentials to a remaining waiter.
	const activeAuth = () => {
		if (epoch === st.epoch && !signal.aborted) {
			for (const waiter of waiters) if (isCurrent(waiter)) return waiter.auth;
		}
		throw new Error("Cancelled: vault session changed.");
	};
	activeAuth();
	if (st.key) {
		const key = st.key;
		const status = await bwStatus(key, signal).catch(() => undefined);
		activeAuth();
		if (status?.status === "unlocked") {
			st.verifiedAt = Date.now();
			return { key, epoch };
		}
		// Invalidate outstanding approvals without cancelling the refresh itself.
		dropLocalSession(st);
		epoch = st.epoch;
		await Promise.all([host.onLock?.(), auditEvent("lock", "reason=stale", st.sessionLabel)]);
		activeAuth();
	}
	const key = await settingsCli().withBitwardenLock(async () => {
		// Read only after acquiring the lock: a previous host may just have
		// saved a key while this request waited.
		// A live sealed key can be read without opening the local vault. The
		// CLI checks expiry and removes the file when persistence is disabled.
		// Whenever it is not used, the audit says why before the window opens:
		// nothing saved, saved but rejected by `bw status`, or the CLI failing
		// to hand it back. A category and an exit code, never an error text: a
		// message may quote a CLI's output, and `bw-session get` outputs the key.
		let stage = "get";
		let missed = "no-saved-key";
		try {
			// If the caller supplying local credentials leaves during the read,
			// retry with a live caller before falling back to another dialog.
			let saved: { key: string } | undefined;
			for (;;) {
				const auth = activeAuth();
				try {
					saved = await settingsCli().json<{ key: string }>(
						["bw-session", "get", ...(auth?.token ? ["--token", auth.token] : [])],
						{ signal, password: auth?.password, current: auth?.current },
					);
					break;
				} catch (error) {
					if (!auth || auth.current() || activeAuth() === auth) throw error;
				}
			}
			activeAuth();
			if (saved?.key) {
				stage = "verify";
				const verify = await bwStatus(saved.key, signal);
				activeAuth();
				if (verify?.status === "unlocked") {
					await syncIfDue(saved.key, verify.lastSync, signal);
					activeAuth();
					st.key = saved.key;
					st.verifiedAt = Date.now();
					acquireSessionKey();
					startAutoLock(st, host);
					return saved.key;
				}
				missed = typeof verify?.status === "string" ? `saved-key-${verify.status}` : "saved-key-unverified";
			}
		} catch (error) {
			// "No saved key" and "your local-vault session is gone" are the same
			// CLI error here; only the first may fall through to the password.
			activeAuth();
			/* absent or expired: fall through to the password */
			missed = stage === "get" ? `get-failed exit=${error instanceof CliError ? error.code : "?"}` : "verify-failed";
		}
		activeAuth();
		await auditEvent("unlock", `sealed-key-miss ${missed}`, st.sessionLabel);

		const status = await bwStatus(undefined, signal); // no session env
		if (status?.status === "unauthenticated") throw new Error(BW_LOGIN_HINT);

		activeAuth();
		const pw = await host.askMasterPassword(signal);
		activeAuth();
		const bw = await resolveBw();
		activeAuth();
		const r = await exec(bw.program, [...bw.pre, "unlock", "--passwordenv", "BW_MASTER_PASSWORD", "--raw"], {
			env: { BW_MASTER_PASSWORD: pw },
			timeout: 60_000,
			signal,
		});
		if (r.code !== 0) {
			await auditEvent("unlock", "deny=bad-password", st.sessionLabel);
			throw new Error("Unlock failed (wrong master password or CLI error).");
		}
		const key = r.stdout.replace(/[\r\n]+$/, "");
		if (!key) throw new Error("Unlock failed: empty session key.");
		const verify = await bwStatus(key, signal);
		if (verify?.status !== "unlocked") throw new Error("Unlock failed: session key not accepted.");
		await syncIfDue(key, verify.lastSync ?? status?.lastSync, signal);
		let saved = false;
		try {
			const auth = activeAuth();
			// Provider keys are machine-wide (`never` or `time`), so keep the key
			// where the CLI can hand it back; the file's expiry comes from the
			// bitwarden.hours policy.
			await settingsCli().run(
				["bw-session", "put", ...(auth?.token ? ["--token", auth.token] : [])],
				{ stdin: key, signal, write: true, password: auth?.password, current: auth?.current },
			);
			saved = true;
		} catch (error) {
			activeAuth();
			await auditEvent("unlock", `save-failed exit=${error instanceof CliError ? error.code : "?"}`, st.sessionLabel);
			host.warn?.(tr("Bitwarden unlocked for this session only. Saving the session key failed.",
				"Bitwarden 已解锁，但会话密钥保存失败。下次可能需要再次输入主密码。"));
		}
		activeAuth();
		st.key = key;
		st.verifiedAt = Date.now();
		acquireSessionKey();
		startAutoLock(st, host);
		if (saved) await auditEvent("unlock", "ok", st.sessionLabel);
		if (epoch !== st.epoch || st.key !== key || signal?.aborted) throw new Error("Cancelled: Bitwarden session changed.");
		return key;
	}, signal);
	activeAuth();
	return { key, epoch };
}

/** What a lock takes with it, beyond this binding's own copy of the session key. */
export interface LockOptions {
	/**
	 * The user asked for this lock (`/bw lock`): a key kept for
	 * `bitwarden.unlock = never | time` goes with it, or the next call would
	 * silently unlock again. A session that ends or sits idle is not that lock:
	 * it drops its own copy only. The sealed key is machine-wide, and the other
	 * sessions on the machine still use it; `time` expires it on its own.
	 */
	explicit?: boolean;
}

function dropLocalSession(st: BwState): boolean {
	const hadSession = !!st.key;
	st.epoch++;
	st.key = undefined;
	st.verifiedAt = 0;
	st.cache = undefined;
	st.injected.clear();
	st.lockTimer?.clear?.();
	st.lockTimer = undefined;
	return hadSession && releaseSessionKey();
}

/** Drop this binding's session key and injected variables, and the clipboard. */
export async function lock(st: BwState, reason: string, host?: BwHost, opts: LockOptions = {}): Promise<void> {
	const hadSession = !!st.key;
	const lastLocalKey = dropLocalSession(st);
	const attempt = st.inFlight;
	st.inFlight = undefined;
	attempt?.controller.abort();
	// Queue the clear before yielding to clipboard cleanup or a new unlock.
	const clearing = opts.explicit ? settingsCli().withBitwardenLock(async () => {
		let failed = false;
		try {
			await settingsCli().run(["bw-session", "clear"]);
		} catch {
			failed = true;
			await auditEvent("lock", "clear-failed", st.sessionLabel);
		}
		if ((lastLocalKey || st.retryCliLock) && liveSessionKeys === 0) {
			try {
				const bw = await resolveBw();
				const result = await exec(bw.program, [...bw.pre, "lock", "--nointeraction"], { timeout: 15_000 });
				if (result.code !== 0) throw new Error("bw lock failed");
				st.retryCliLock = false;
			} catch {
				failed = true;
				st.retryCliLock = true;
				await auditEvent("lock", "bw-lock-failed", st.sessionLabel);
			}
		}
		if (failed) throw new Error("Bitwarden lock incomplete");
	}) : undefined;
	await Promise.all([
		host?.onLock?.(),
		hadSession ? auditEvent("lock", `reason=${reason}`, st.sessionLabel) : undefined,
		clearing,
	]);
}

/**
 * Unlock, resolve the model's reference to the entry it really names, and ask
 * the user about that entry. The window shows the resolved name and username,
 * so a fuzzy or mistyped reference cannot be approved as some other entry.
 * Only metadata is resolved here; the entry's fields are fetched after the
 * user agrees, by the id that was shown.
 */
export async function approveItem(
	st: BwState,
	host: BwHost,
	event: "fill" | "run" | "inject" | "clipboard" | "reveal" | "delete",
	title: string,
	itemRef: string,
	field: string,
	detail: string,
	signal?: AbortSignal,
): Promise<{ session: string; item: LiteItem; assertCurrent: () => void } | undefined> {
	const session = await ensureUnlocked(st, host, signal);
	const assertCurrent = sessionGuard(st, session, signal);
	const item = await resolveItem(st, session, itemRef, signal);
	assertCurrent();
	const name = item.name || "?";
	const user = item.username ? ` (user: ${item.username})` : "";
	// reveal and delete open their window whatever bitwarden.confirm says:
	// one puts plaintext in the model's context, the other cannot be undone.
	const effect = await approvalFor(event, st.sessionLabel, signal, item.id);
	assertCurrent();
	const ok = effect === "allow" || await host.confirm(title, `Item:   ${name}${user}\nField:  ${field}\n${detail}\n\nAllow?`, signal);
	if (signal?.aborted) throw new Error("Cancelled.");
	if (!ok) {
		await auditEvent(event, `deny item="${name}" field=${field}`, st.sessionLabel);
		return undefined;
	}
	assertCurrent();
	return { session, item, assertCurrent };
}

export type BitwardenMeta = Pick<LiteItem, "id" | "name" | "username" | "uri" | "type">;

/** Metadata only. Unlocks Bitwarden (master-password window) on first use. */
export async function queryBitwarden(
	st: BwState,
	host: BwHost,
	search: string | undefined,
	signal?: AbortSignal,
	auth?: SettingsAuth,
): Promise<BitwardenMeta[]> {
	signal = requestSignal(signal, auth);
	const session = await ensureUnlocked(st, host, signal, auth);
	const assertCurrent = sessionGuard(st, session, signal, auth);
	let items = await listItems(st, session, signal, { fresh: true, auth });
	assertCurrent();
	const query = (search ?? "").trim().toLowerCase();
	if (query) {
		items = items.filter((item) => `${item.name}\n${item.username}\n${item.uris.join("\n")}`.toLowerCase().includes(query));
	}
	return items.map((item) => ({ id: item.id, name: item.name, username: item.username, uri: item.uri, type: item.type }));
}

/**
 * Every item that matches `search`, ready to store in the local vault: all
 * types, field for field. Call only after the user has agreed to the import —
 * this reads secrets.
 */
export async function pullBitwardenItems(
	st: BwState,
	host: BwHost,
	search: string | undefined,
	signal?: AbortSignal,
	auth?: SettingsAuth,
	approved?: readonly BitwardenMeta[],
): Promise<Draft[]> {
	signal = requestSignal(signal, auth);
	const session = await ensureUnlocked(st, host, signal, auth);
	const assertCurrent = sessionGuard(st, session, signal, auth);
	assertCurrent();
	const raw: unknown = await runBwJson(["list", "items"], session, signal);
	assertCurrent();
	if (!approved) return filterItems(bitwardenItems(raw), search);
	// The list may have changed while the confirmation was open. Match the
	// approved identities, never a second search that could include new items.
	if (!Array.isArray(raw)) throw new Error("invalid Bitwarden item list");
	const byId = new Map(raw.map(item => [item.id, item]));
	return bitwardenItems(approved.map(entry => {
		const item = byId.get(entry.id);
		const current = item && toLite(item);
		if (!entry.id || !current || current.name !== entry.name || current.type !== entry.type
			|| current.username !== entry.username || current.uri !== entry.uri) {
			throw new Error("Bitwarden entry changed after preview; retry the import");
		}
		return item;
	}));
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
	host: BwHost,
	ref: string,
	signal?: AbortSignal,
	auth?: SettingsAuth,
): Promise<BitwardenHit | undefined> {
	signal = requestSignal(signal, auth);
	const session = await ensureUnlocked(st, host, signal, auth);
	const assertCurrent = sessionGuard(st, session, signal, auth);
	assertCurrent();
	let item: LiteItem;
	try {
		item = await resolveItem(st, session, ref, signal, auth);
	} catch (e) {
		assertCurrent();
		if (e instanceof Error && /^No Bitwarden item matches/.test(e.message)) return undefined;
		throw e;
	}
	if (!item.id) throw new Error(`Bitwarden item "${item.name}" has no id, so it cannot be read.`);
	assertCurrent();
	const full = (await runBwJson(["get", "item", item.id], session, signal)) as unknown;
	assertCurrent();
	const [draft] = bitwardenItems([full]);
	if (!draft) return undefined;
	const who = item.username ? `  ${item.username}` : "";
	return { draft, label: `${draft.name}${who}  (${item.type})` };
}

/**
 * Write one full local entry to Bitwarden. An entry that records where it
 * came from updates that item; any other is created. The item JSON goes to
 * `bw` over stdin, so it is on no command line; nothing here returns a secret.
 */
export async function saveLocalItemToBitwarden(
	st: BwState,
	host: BwHost,
	item: VaultItem,
	signal?: AbortSignal,
	options: BitwardenSaveOptions = {},
): Promise<BitwardenSaveResult> {
	const session = await ensureUnlocked(st, host, signal);
	const assertCurrent = sessionGuard(st, session, signal);
	const sourceId = item.source?.kind === "bitwarden" ? item.source.id : undefined;
	let original: Record<string, unknown> | undefined;
	let payload: Record<string, unknown> | undefined;
	let mode: BitwardenSaveResult["mode"] = "created";
	let relinked = false;
	if (sourceId) {
		try {
			const existing: unknown = await runBwJson(["get", "item", sourceId], session, signal);
			assertCurrent();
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
		assertCurrent();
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
		await auditEvent("bw.save", `${mode} item="${name}" (${id})`, host.sessionLabel ?? "cli");
		return { id, name, mode, relinked };
	}
	await auditEvent("bw.save", `unchanged item="${item.name}" (${sourceId})`, host.sessionLabel ?? "cli");
	return { id: sourceId ?? "", name: item.name, mode, relinked };
}

function planCreate(req: BitwardenCreateRequest) {
	if (!req.name.trim()) throw new Error("the item needs a name");
	const kind = req.type;
	const given: Record<string, string> = Object.create(null);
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
	const password = loginPassword(req.password, kind, req.secrets);
	const secrets = secretsToAsk(kind, req.secrets);
	const planned = planCustomFields(req.customFields, req.customSecrets);
	return { given, secrets, planned, password };
}

export interface BwCreateInput {
	password?: string;
	name: string;
	type?: string;
	username?: string;
	uri?: string;
	notes?: string;
	fields?: Record<string, string | undefined>;
	secrets?: string[];
	customFields?: Record<string, string | undefined>;
	customSecrets?: string[];
	folder?: string;
}

/** Validate and preview the same snapshot that will be written, before any secret prompt. */
export async function createFromTool(
	st: BwState,
	host: BwHost,
	input: BwCreateInput,
	askSecret: BitwardenCreateOptions["askSecret"],
	signal?: AbortSignal,
) {
	const kind = parseItemType(input.type) ?? (input.type ? undefined : "login");
	if (!kind) throw new Error(`unknown type "${input.type}" — login, note, card, identity, sshkey, bankaccount, driverslicense, passport`);
	const req: BitwardenCreateRequest = {
		name: input.name.trim(), type: kind, username: input.username, notes: input.notes, password: input.password,
		uris: input.uri ? [input.uri] : [], fields: input.fields, secrets: input.secrets,
		customFields: input.customFields, customSecrets: input.customSecrets,
	};
	const plan = planCreate(req);
	const { given, secrets, planned } = plan;
	const epoch = st.epoch;
	const shown = [
		...(input.username ? [`${tr("Username:", "用户名:")} ${forDialog(input.username, 60)}`] : []),
		...Object.entries(given).map(([f, v]) => `${f} ${forDialog(v, 120)}`),
		...secrets.map((f) => `${f} ••••`),
		...planned.fields.map((f) => `${f.name} ${forDialog(f.value, 120)}`),
		...planned.hidden.map((name) => `${name} ••••`),
		...(input.uri ? [`${tr("URI:", "网址:")} ${forDialog(input.uri, 120)}`] : []),
		...(input.notes ? [`${tr("Notes:", "备注:")} ${forDialog(input.notes, 120)}`] : []),
	];
	const folder = input.folder?.trim();
	const assertCurrent = () => {
		if (signal?.aborted || st.epoch !== epoch) throw new Error("Cancelled: Bitwarden session changed.");
	};
	const decision = await approvalFor("create", host.sessionLabel, signal);
	assertCurrent();
	const allowed = decision === "allow" || await host.confirm(
		tr("Bitwarden · create item", "Bitwarden · 新建条目"),
		tr(
			`Create the ${kind} "${forDialog(req.name)}" in Bitwarden?${shown.length ? `\n${shown.join("\n")}` : ""}${folder ? `\nFolder: ${forDialog(folder, 80)}` : ""}\n\nMissing secrets will be requested separately.`,
			`在 Bitwarden 新建${kind}「${forDialog(req.name)}」吗？${shown.length ? `\n${shown.join("\n")}` : ""}${folder ? `\n文件夹: ${forDialog(folder, 80)}` : ""}\n\n未提供的密钥将另行询问。`,
		),
		signal,
	);
	if (!allowed) {
		await auditEvent("bw.create", `deny item="${forDialog(req.name, 80)}"`, host.sessionLabel);
		return { denied: true } as const;
	}
	try {
		assertCurrent();
		const folderId = folder ? (await findBitwardenFolder(st, host, folder, signal)).id : undefined;
		assertCurrent();
		const saved = await writeNewItem(st, host, req, { folderId, askSecret }, plan, signal);
		return { denied: false, kind, saved } as const;
	} catch (error) {
		await auditEvent("bw.create", `error item="${forDialog(req.name, 80)}"`, host.sessionLabel);
		throw error;
	}
}

async function writeNewItem(
	st: BwState,
	host: BwHost,
	req: BitwardenCreateRequest,
	options: BitwardenCreateOptions,
	{ given, secrets, planned, password }: ReturnType<typeof planCreate>,
	signal?: AbortSignal,
): Promise<BitwardenSaveResult> {
	const kind = req.type;
	const session = await ensureUnlocked(st, host, signal);
	const assertCurrent = sessionGuard(st, session, signal);
	// A name that already names an item would end with two of the same: the
	// user is told so now, rather than after typing the secrets.
	if (await nameTaken(st, session, req.name, signal)) {
		throw new Error(
			`a Bitwarden item named "${req.name}" already exists. Use bw_save on a local entry to update it, or choose another name.`,
		);
	}
	const data: Record<string, string> = { ...given };
	for (const field of secrets) {
		const value = field === "password" && password !== undefined ? password : await options.askSecret(`${req.name} · ${field}`, signal);
		assertCurrent();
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
		assertCurrent();
		// As for the type's own secrets: a window closed or left empty stops the create.
		if (!value) throw new Error("Cancelled.");
		item.fields.push({ name, value, type: 1 });
	}
	const payload = localItemToBitwarden(item);
	if (options.folderId) payload.folderId = options.folderId;
	// `bw create item` takes the base64 JSON on stdin: no command line holds it.
	const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
	assertCurrent();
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
	await auditEvent("bw.create", `item="${name}" (${id})`, host.sessionLabel ?? "cli");
	return { id, name, mode: "created", relinked: false };
}

/**
 * The folder a user named. An exact name wins; otherwise a name that contains
 * it, when exactly one does. Nothing is created: a folder that is not there is
 * an error that says which ones are.
 */
export async function findBitwardenFolder(
	st: BwState,
	host: BwHost,
	name: string,
	signal?: AbortSignal,
): Promise<BitwardenFolder> {
	const session = await ensureUnlocked(st, host, signal);
	const assertCurrent = sessionGuard(st, session, signal);
	const wanted = name.trim().toLowerCase();
	if (!wanted) throw new Error("no folder name was given");
	const raw: unknown = await runBwJson(["list", "folders"], session, signal);
	assertCurrent();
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
	host: BwHost,
	itemRef: string,
	options: { permanent?: boolean } = {},
	signal?: AbortSignal,
): Promise<BitwardenDeleteResult> {
	const permanent = options.permanent === true;
	const approved = await approveItem(
		st,
		host,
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
	approved.assertCurrent();
	const session = approved.session;
	if (!approved.item.id) throw new Error(`Bitwarden item "${approved.item.name}" has no id, so it cannot be deleted.`);
	// The id is the whole request; `--nointeraction` makes bw ask nothing more.
	await runBw(["delete", "item", approved.item.id, ...(permanent ? ["--permanent"] : [])], { session, signal });
	await auditEvent(
		"bw.delete",
		`${permanent ? "permanent" : "trash"} item="${approved.item.name}" (${approved.item.id})`,
		host.sessionLabel ?? "cli",
	);
	// The list no longer holds it; the next lookup must not resolve to it.
	st.cache = undefined;
	return { id: approved.item.id, name: approved.item.name, username: approved.item.username, permanent };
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

/** Both adapters search the same current metadata, including SSH fingerprints. */
export async function searchItems(st: BwState, host: BwHost, params: { search?: string; sync?: boolean }, signal?: AbortSignal) {
	const session = await ensureUnlocked(st, host, signal);
	let items = [...(await listItems(st, session, signal, { fresh: true, sync: params.sync }))].sort((a, b) => a.name.localeCompare(b.name));
	const query = (params.search ?? "").trim().toLowerCase();
	if (query) {
		items = items.filter((i) => `${i.type}\n${i.fingerprint ?? ""}\n${i.name}\n${i.username}\n${i.uris.join("\n")}`.toLowerCase().includes(query));
	}
	return items;
}

export interface RunRequest {
	item: string;
	field?: string;
	command: string;
	env?: string;
	timeout?: number;
}

function commandOptions(params: Pick<RunRequest, "command" | "env" | "timeout">) {
	if (!params.command.trim()) throw new Error("Command is empty.");
	const envName = normalizeEnvName(params.env ?? "VAULT_SECRET");
	const timeoutInput = params.timeout;
	const seconds =
		typeof timeoutInput === "number" && Number.isFinite(timeoutInput)
			? Math.min(600, Math.max(1, Math.trunc(timeoutInput)))
			: 120;
	return { envName, timeoutMs: seconds * 1000 };
}

export interface LocalCommandHost {
	dialogs: PromptHost;
	unlock(): Promise<SettingsAuth | undefined>;
	onGranted?(): void;
	subagent?: string;
	cwd: string;
}

/** Resolve a local field and send it directly to the scrubbed command runner. */
export async function runLocalCommand(
	params: Omit<RunRequest, "item"> & { name: string; reason?: string; cwd?: string },
	host: LocalCommandHost, signal?: AbortSignal,
) {
	const field = (params.field ?? "password").trim();
	if (!LOCAL_FIELD_RE.test(field)) {
		throw new Error(`Invalid field "${field}". Use password | notes | field:<name> | a data field name.`);
	}
	const { envName, timeoutMs } = commandOptions(params);
	const cwd = params.cwd?.trim() || host.cwd;
	const sub = host.subagent;
	const auth = await host.unlock();
	if (!auth) return undefined;
	const read = await readLocalField(auth, {
		name: params.name, field, reason: params.reason,
		confirm: {
			title: tr("ai-vault · run with local secret", "ai-vault · 用本地密钥运行命令"),
			message: tr(
				`Entry: ${forDialog(params.name)}\nField: ${field}\nRequester: ${sub ? `subagent ${forDialog(sub, 32)}` : "main session"}\nReason: ${forDialog(params.reason ?? "(none given)", 120)}\nEnv: $${envName}\nCwd: ${cwd}\nCommand:\n${params.command}\n\n`,
				`条目: ${forDialog(params.name)}\n字段: ${field}\n请求方: ${sub ? `子代理 ${forDialog(sub, 32)}` : "主会话"}\n原因: ${forDialog(params.reason ?? "(未说明)", 120)}\n环境变量: $${envName}\n工作目录: ${cwd}\n命令:\n${params.command}\n\n`,
			) + tr(
				"Allowing lets the same requester read it again for 5 minutes. The value goes into the command's environment. Output is scrubbed.",
				"允许后 5 分钟内同一请求方可再次读取。值只进入命令的环境变量，命令输出会被擦洗。",
			),
		},
	}, host.dialogs, signal, host.onGranted);
	const active = requestSignal(signal, auth);
	if (!auth.current() || active?.aborted) throw new Error("Cancelled: vault session changed.");
	const result = await runWithSecret({ envName, value: read.value, command: params.command, cwd, timeoutMs, signal: active });
	return { ...result, itemName: read.itemName, envName, field };
}

/** Validate before prompting. Only scrubbed output and metadata reach the adapter. */
export async function runBitwardenCommand(st: BwState, host: BwHost, params: RunRequest, cwd: string, signal?: AbortSignal) {
	const field = (params.field ?? "password").trim();
	if (field !== "privateKey" && !FIELD_RE.test(field)) {
		throw new Error(`Invalid field "${field}". Use password | privateKey | totp | code | notes | field:<name>.`);
	}
	const { envName, timeoutMs } = commandOptions(params);
	const approved = await approveItem(
		st,
		host,
		"run",
		tr("Bitwarden · run a command", "Bitwarden · 运行命令"),
		params.item,
		field,
		`Env:     $${envName}\nCwd:     ${cwd}\nCommand:\n${params.command}\n\n` +
			`The command runs once with $${envName} set. The value never enters the chat; output is scrubbed.`,
		signal,
	);
	if (!approved) return undefined;
	approved.assertCurrent();
	const { value, itemName } = await secretOf(approved.session, approved.item, field, signal);
	approved.assertCurrent();
	const r = await runWithSecret({ envName, value, command: params.command, cwd, timeoutMs, signal });
	await auditEvent("run", `allow env=${envName} item="${itemName}" field=${field} exit=${r.code}`, st.sessionLabel);
	return { ...r, itemName, envName, field };
}

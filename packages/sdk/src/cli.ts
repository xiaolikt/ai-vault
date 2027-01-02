/**
 * Thin client for the `ai-vault` binary.
 *
 * The extension holds no key and does no cryptography: it asks the CLI to
 * unlock (one desktop password window), keeps the session token, and passes
 * that token back for every later call. Passwords are typed into the CLI's own
 * windows; a headless machine answers exit code 3 ("needs-ui") and the host
 * dialog takes over here.
 */
import { createHmac, randomBytes } from "node:crypto";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { setTimeout as delay } from "node:timers/promises";
import { homedir } from "node:os";
import { delimiter, dirname, extname, join } from "node:path";
import { lang, tr } from "./i18n.js";
import { fileURLToPath } from "node:url";

export const EXIT = {
	error: 1,
	usage: 2,
	needsUi: 3,
	denied: 4,
	auth: 5,
} as const;

/** Which dialog the CLI would have opened, when it cannot open one. */
export type UiStep = "password" | "text" | "confirm";

export interface CliRun {
	code: number;
	stdout: string;
	stderr: string;
}

/** Non-zero exit from the CLI, with the meaning of the code preserved. */
export class CliError extends Error {
	/** For `needsUi === "password"`: the hidden field the CLI wants next. */
	readonly field: string | undefined;

	constructor(
		readonly code: number,
		readonly needsUi: UiStep | undefined,
		message: string,
		readonly stderr: string,
		field?: string,
	) {
		super(message);
		this.name = "CliError";
		this.field = field;
	}

	get denied(): boolean {
		return this.code === EXIT.denied;
	}

	get auth(): boolean {
		return this.code === EXIT.auth;
	}
}

export function unsupported(error: unknown, diagnostic: string, argument: string): boolean {
	return error instanceof CliError && error.code === EXIT.usage &&
		error.stderr.includes(`${diagnostic} '${argument}'`);
}

/** How to start the CLI: a program, plus what has to precede our arguments. */
export interface CliLaunch {
	program: string;
	pre: string[];
}

const WIN32 = process.platform === "win32";
/** The file npm links for the bin: an `.exe` where there is one, else its `.cmd` wrapper. */
const BIN_NAMES = WIN32 ? ["ai-vault.exe", "ai-vault.cmd"] : ["ai-vault"];

/**
 * What an npm `.cmd` wrapper starts, so that that can be started instead.
 *
 * npm links a package's bin as a sh script, a `.cmd` and a `.ps1` beside the
 * real thing. Node refuses to run any of them without a shell on Windows
 * (`spawn EINVAL`), and a shell would hand every argument to cmd.exe's parser.
 * A `.cmd` is a fixed format, though; it ends with
 *
 *   "%_prog%"  "%dp0%\node_modules\pkg\bin\tool.js" %*
 *
 * so it is read, and what it names is started directly: a script with this
 * very Node, anything else as the program it is.
 */
export function npmShimLaunch(shim: string): CliLaunch | undefined {
	let text: string;
	try {
		text = readFileSync(shim, "utf8");
	} catch {
		return undefined;
	}
	const target = /"%dp0%([^"\r\n]+)"\s*%\*/.exec(text)?.[1];
	if (!target) return undefined;
	const wrapped = join(dirname(shim), target);
	if (!existsSync(wrapped)) return undefined;
	return /\.[cm]?js$/i.test(wrapped) ? { program: process.execPath, pre: [wrapped] } : { program: wrapped, pre: [] };
}

/** A file that was found, as something `spawn` can start. */
export function launchOf(candidate: string): CliLaunch | undefined {
	if (!existsSync(candidate)) return undefined;
	if (!WIN32) return { program: candidate, pre: [] };
	const ext = extname(candidate).toLowerCase();
	if (ext === ".exe" || ext === ".com") return { program: candidate, pre: [] };
	if (ext === ".cmd" || ext === ".bat") return npmShimLaunch(candidate);
	return undefined; // the sh script and the .ps1 need a shell as well
}

/**
 * The prebuilt binary that came with this package: `@xiaolikt/ai-vault`
 * depends on `@xiaolikt/ai-vault-<os>-<arch>`, resolved by Node from here, so
 * a hoisted and a nested node_modules layout both work.
 */
function platformBinary(): CliLaunch | undefined {
	const id = `@xiaolikt/ai-vault-${process.platform}-${process.arch}/package.json`;
	try {
		const manifest = createRequire(import.meta.url).resolve(id);
		const binary = join(dirname(manifest), "bin", WIN32 ? "ai-vault.exe" : "ai-vault");
		return existsSync(binary) ? { program: binary, pre: [] } : undefined;
	} catch {
		return undefined; // no prebuilt binary for this platform
	}
}

/**
 * `AI_VAULT_BIN`, then the prebuilt binary that came with this package, then
 * the wrappers npm links in a node_modules/.bin next to or above the plugin,
 * then PATH, then the usual install spots.
 *
 * On Windows the program is always a real executable: a wrapper is unwrapped
 * to what it starts, never handed to `spawn` as it is.
 */
export function resolveLaunch(): CliLaunch | undefined {
	const explicit = process.env.AI_VAULT_BIN;
	if (explicit) return launchOf(explicit);

	const bundled = platformBinary();
	if (bundled) return bundled;

	// npm layouts hoist differently: walk up from the SDK installation.
	let dir = dirname(fileURLToPath(import.meta.url));
	for (let depth = 0; depth < 5; depth++) {
		for (const name of BIN_NAMES) {
			const found = launchOf(join(dir, "node_modules", ".bin", name));
			if (found) return found;
		}
		const parent = dirname(dir);
		if (parent === dir) break;
		dir = parent;
	}

	for (const entry of (process.env.PATH ?? "").split(delimiter)) {
		if (!entry) continue;
		for (const name of BIN_NAMES) {
			const found = launchOf(join(entry, name));
			if (found) return found;
		}
	}
	for (const base of [join(homedir(), ".local", "bin"), join(homedir(), ".cargo", "bin"), join(homedir(), ".ai-vault", "bin")]) {
		for (const name of BIN_NAMES) {
			const found = launchOf(join(base, name));
			if (found) return found;
		}
	}
	return undefined;
}

/** The program `resolveLaunch()` would start, for messages and the like. */
export function resolveBinary(): string | undefined {
	return resolveLaunch()?.program;
}

/**
 * The CLI's dialog program on Windows: `dialog.exe`, which `build.rs` puts
 * beside `ai-vault.exe`. It is the window the CLI opens for the store's own
 * master password, and the one the extension opens itself for prompts of its
 * own (Bitwarden's master password, a name, a yes/no). `AI_VAULT_DIALOG` names
 * another program speaking the same stdin/stdout JSON. Nothing on other
 * platforms: there the extension runs zenity and osascript directly.
 */
export function resolveDialog(): string | undefined {
	if (!WIN32) return undefined;
	const explicit = process.env.AI_VAULT_DIALOG;
	if (explicit) return existsSync(explicit) ? explicit : undefined;
	const beside = (program: string) => join(dirname(program), "dialog.exe");
	const launch = resolveLaunch();
	if (launch && launch.pre.length === 0 && launch.program.toLowerCase().endsWith(".exe")) {
		const found = beside(launch.program);
		if (existsSync(found)) return found;
	}
	const bundled = platformBinary();
	if (bundled) {
		const found = beside(bundled.program);
		if (existsSync(found)) return found;
	}
	return undefined;
}

/**
 * Start one CLI call. A program Node will not start is reported through
 * `CliError` like every other failure, not thrown from inside the promise.
 */
/** The message of the last start failure, for the callback below. */
let lastStartError = "";

/**
 * Start one CLI call. A program Node will not start is reported through
 * `CliError` like every other failure — thrown here when `spawn` refuses
 * outright, or handed to `onError` when the failure arrives as an event (a
 * policy, a virus scanner holding the file) — never thrown from inside the
 * promise the caller is building.
 */
function startCli(
	launch: CliLaunch,
	args: string[],
	env: NodeJS.ProcessEnv,
	onError: () => void,
): ChildProcessWithoutNullStreams {
	try {
		// windowsHide: the CLI is a console program, and gets no window of its
		// own when the host has none. The dialogs it opens are windows it opens
		// on purpose, and show regardless.
		const child = spawn(launch.program, [...launch.pre, ...args], { stdio: ["pipe", "pipe", "pipe"], env, windowsHide: true });
		child.on("error", (error) => {
			lastStartError = error.message;
			onError();
		});
		return child;
	} catch (error) {
		throw new CliError(EXIT.error, undefined, `cannot run ${launch.program}: ${error instanceof Error ? error.message : String(error)}`, "");
	}
}

const NEEDS_UI = /^needs-ui:\s*(\w+)(?:\s+field=(\S+))?/m;

function message(stderr: string, fallback: string): string {
	const lines = stderr
		.split(/\r?\n/)
		.map((line) => line.trim())
		.filter((line) => line.length > 0 && !line.startsWith("needs-ui:") && !line.startsWith("no desktop window"));
	return lines[0]?.replace(/^ai-vault:\s*/, "") ?? fallback;
}

/**
 * The secret every pi/omp process on this machine shares for the sessions
 * it unlocked. It lives in `<store>/.host` (0600), next to the store and its
 * `.wrap` key, so it is protected by exactly what protects them: the user's
 * home directory.
 *
 * It used to be minted per process, which meant every herdr tab, every
 * subagent and every `/new` had its own secret and could not read a session
 * another one had opened — so each of them asked for the master password
 * again. One secret per store fixes that: a session opened in one tab is
 * usable in the next.
 *
 * What this does not change: a session file is still signed with this secret,
 * so the model's bash still cannot use a token it finds on disk *unless* it
 * also reads `.host`. That is the same exposure as `.wrap` — the "same user"
 * line the README already draws — and the per-read confirm window is the
 * control on top of it, unchanged.
 */
export class HostSecret {
	#value: string | undefined;
	#file: string | undefined;

	/** Point the secret at a store directory: the first `value` reads or creates it there. */
	attach(storeDir: string): void {
		this.#file = join(storeDir, ".host");
	}

	get present(): boolean {
		return this.#value !== undefined;
	}

	/** Use the one the CLI echoed back at unlock time (it is ours already). */
	adopt(secret: string | undefined): void {
		if (secret && secret.length >= 32) this.#value = secret;
	}

	/** 32 fresh bytes, hex — a new secret for this store; every live session is voided. */
	rotate(): string {
		const fresh = randomBytes(32).toString("hex");
		this.#value = fresh;
		if (this.#file) this.#persist(fresh);
		return fresh;
	}

	/** The secret: the store's, read or created on first use. */
	get value(): string {
		if (this.#value) return this.#value;
		this.#value = this.#read() ?? this.rotate();
		return this.#value;
	}

	/** Environment for a CLI child: marks us as the host and passes the secret. */
	env(): Record<string, string> {
		return { AI_VAULT_HOST: "1", AI_VAULT_HOST_SECRET: this.value, AI_VAULT_LANG: lang() };
	}

	/** HMAC over "allow:<token>:<entry>:<y|n>", what `get --answer-stdin` expects. */
	approve(token: string, entry: string, answer: boolean): string | undefined {
		if (!this.#value) return undefined;
		return createHmac("sha256", this.#value)
			.update(`allow:${token}:${entry.toLowerCase()}:${answer ? "y" : "n"}`)
			.digest("hex");
	}

	#read(): string | undefined {
		if (!this.#file) return undefined;
		try {
			const text = readFileSync(this.#file, "utf8").trim();
			if (/^[0-9a-f]{64}$/.test(text)) return text;
		} catch {
			/* not there yet */
		}
		return undefined;
	}

	#persist(secret: string): void {
		if (!this.#file) return;
		try {
			writeFileSync(this.#file, `${secret}\n`, { mode: 0o600 });
			chmodSync(this.#file, 0o600);
		} catch {
			/* a read-only store directory: the secret stays in memory for this process */
		}
	}
}

/** The store directory, by the CLI's own rule: `AI_VAULT_DIR`, else `~/.ai-vault`. */
export function storeDir(): string {
	return process.env.AI_VAULT_DIR || join(homedir(), ".ai-vault");
}

interface CallOptions {
	stdin?: string;
	signal?: AbortSignal;
	password?: string;
	current?: () => boolean;
	/** A successful write is still a success if its caller left while it committed. */
	write?: boolean;
	/** Extra environment for the CLI child (e.g. AI_VAULT_NO_UI=1 to route a prompt through the host). */
	env?: Record<string, string>;
}

export class VaultCli {
	private readonly launch = resolveLaunch();
	private prompting = false;
	/** The program that gets started: `AI_VAULT_BIN` when that was set. */
	readonly bin = this.launch?.program;
	/** One per store, shared by every process that uses it: `<store>/.host`. */
	host = new HostSecret();

	constructor() {
		this.host.attach(storeDir());
	}

	get available(): boolean {
		return this.bin !== undefined;
	}

	/** The store directory the CLI will use, for messages only. */
	get dir(): string {
		return process.env.AI_VAULT_DIR ?? join(homedir(), ".ai-vault");
	}

	async run(args: string[], opts: CallOptions = {}): Promise<CliRun> {
		return this.invoke(args, opts);
	}

	private async invoke(args: string[], opts: CallOptions, onReady?: () => Promise<void>, cancelOnEof = false): Promise<CliRun> {
		const launch = this.launch;
		if (!launch) {
			throw new CliError(EXIT.error, undefined, "ai-vault CLI not found", "");
		}
		if (opts.signal?.aborted) {
			throw new CliError(EXIT.denied, undefined, "aborted", "");
		}
		if (opts.current && !opts.current()) {
			throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
		}
		const run = await new Promise<CliRun>((resolve, reject) => {
			// A program Node will not start fails here like any other CLI failure,
			// not as a bare exception from inside the promise.
			// `every` mode: the master password travels in the child's environment,
			// never on the command line, and lives for exactly this call.
			const hostEnv = this.host.env();
			const owned = new Set([...Object.keys(hostEnv), "AI_VAULT_TOKEN", "AI_VAULT_PASSWORD"]);
			const env = { ...process.env };
			// A spread loses process.env's case-insensitive lookup on Windows.
			for (const key of Object.keys(env)) {
				if (owned.has(process.platform === "win32" ? key.toUpperCase() : key)) delete env[key];
			}
			Object.assign(env, hostEnv, opts.env);
			if (opts.password !== undefined) env.AI_VAULT_PASSWORD = opts.password;
			const child = startCli(launch, args, env, () => {
				opts.signal?.removeEventListener("abort", onAbort);
				reject(new CliError(EXIT.error, undefined, `cannot run ${launch.program}: ${lastStartError}`, ""));
			});
			let stdout = "";
			let stderr = "";
			let prompt: Promise<void> | undefined;
			// The child may exit before it reads stdin, including on abort.
			child.stdin.on("error", () => undefined);
			const onAbort = () => {
				if (cancelOnEof && !prompt) child.stdin.end();
				else if (!opts.write) child.kill("SIGKILL");
			};
			opts.signal?.addEventListener("abort", onAbort, { once: true });
			child.stdout?.on("data", (chunk: Buffer | string) => {
				if (stdout.length < 32 * 1024 * 1024) stdout += chunk;
				if (onReady && !prompt && /^ready\r?\n$/.test(stdout)) {
					prompt = Promise.resolve().then(onReady).finally(() => child.stdin.end());
					void prompt.catch(() => undefined);
				}
			});
			child.stderr?.on("data", (chunk: Buffer | string) => {
				if (stderr.length < 256_000) stderr += chunk;
			});
			child.on("error", (error) => {
				opts.signal?.removeEventListener("abort", onAbort);
				reject(new CliError(EXIT.error, undefined, `cannot run ${launch.program}: ${error.message}`, ""));
			});
			child.on("close", (code) => {
				opts.signal?.removeEventListener("abort", onAbort);
				const done = () => resolve({ code: code ?? -1, stdout, stderr });
				if (prompt) void prompt.then(done, reject);
				else done();
			});
			// EOF releases a delegated prompt lock. Never send a password there.
			if (!onReady && !cancelOnEof) child.stdin.end(opts.stdin);
		});
		if ((!opts.write || run.code !== 0) && (opts.signal?.aborted || (opts.current && !opts.current()))) {
			throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
		}
		if (run.code !== 0) {
			const match = NEEDS_UI.exec(run.stderr);
			const step = match?.[1] as UiStep | undefined;
			throw new CliError(run.code, step, message(run.stderr, `ai-vault exited with ${run.code}`), run.stderr, match?.[2]);
		}
		return run;
	}

	/** Request an owned session. v0.15.0 issued one on plain tokenless status. */
	async adoptStatus<T extends { mode: string; token?: string | null }>(requester: string): Promise<T> {
		try {
			return await this.json<T>(["status", "--requester", requester]);
		} catch (error) {
			if (!unsupported(error, "unexpected argument", "--requester")) throw error;
		}
		const legacy = await this.json<T>(["status"]);
		// Replacement can happen between the failed probe and the fallback.
		return legacy.mode === "time" && !legacy.token
			? this.json<T>(["status", "--requester", requester])
			: legacy;
	}

	/** A supervised native dialog returns only a password, never a token. */
	async nativePassword(every: boolean, signal: AbortSignal): Promise<string | undefined> {
		try {
			const run = await this.invoke(["prompt-password", ...(every ? ["--every"] : []), "--json"], { signal }, undefined, true);
			return (JSON.parse(run.stdout) as { password: string }).password;
		} catch (error) {
			if (unsupported(error, "unrecognized subcommand", "prompt-password")) return undefined;
			throw error;
		}
	}

	/** A supervised native set+confirm for a new store; undefined on an old CLI. */
	async nativeInitPassword(signal: AbortSignal): Promise<string | undefined> {
		try {
			const run = await this.invoke(["prompt-password", "--init", "--json"], { signal }, undefined, true);
			return (JSON.parse(run.stdout) as { password: string }).password;
		} catch (error) {
			if (unsupported(error, "unrecognized subcommand", "prompt-password")) return undefined;
			throw error;
		}
	}

	// Keep local operations FIFO. Other processes coordinate through the CLI's
	// advisory lock, scoped separately so a Bitwarden dialog cannot deadlock
	// a local vault prompt. The child releases the lock on EOF or host exit.
	private bwQueue: Promise<void> = Promise.resolve();

	withBitwardenLock<T>(work: () => Promise<T>, signal?: AbortSignal): Promise<T> {
		const pending = this.bwQueue.then(() => this.runBitwardenLocked(work, signal));
		this.bwQueue = pending.then(() => {}, () => {});
		return pending;
	}

	private async runBitwardenLocked<T>(work: () => Promise<T>, signal?: AbortSignal): Promise<T> {
		signal?.throwIfAborted();
		if (!this.available) return work();
		let started = false;
		let value!: T;
		try {
			// Close stdin while queued on cancellation. Once ready, hold the lock
			// until work settles, including any write already dispatched.
			await this.invoke(["bw-session-lock"], { signal, write: true }, async () => {
				started = true;
				signal?.throwIfAborted();
				value = await work();
			}, true);
			if (!started) {
				signal?.throwIfAborted();
				throw new Error("Bitwarden lock was not acquired");
			}
			return value;
		} catch (error) {
			if (started || !unsupported(error, "unrecognized subcommand", "bw-session-lock")) throw error;
		}

		// CLI 0.25.0 and earlier only expose the nonblocking prompt lock.
		const env = { AI_VAULT_DIR: join(storeDir(), ".bw-coordination") };
		const deadline = Date.now() + 180_000;
		for (let wait = 50; ; wait = Math.min(500, wait * 2)) {
			signal?.throwIfAborted();
			if (!this.available) return work();
			let started = false;
			let value!: T;
			try {
				// Do not kill the lock holder on cancellation: an already dispatched
				// save must finish before a queued clear can start.
				await this.invoke(["prompt-lock"], { env }, async () => {
					started = true;
					signal?.throwIfAborted();
					value = await work();
				});
				if (!started) throw new Error("Bitwarden lock was not acquired");
				return value;
			} catch (error) {
				if (started) throw error;
				if (unsupported(error, "unrecognized subcommand", "prompt-lock")) return work();
				if (!(error instanceof CliError) || !/another password window|已经有一个密码窗口/.test(error.stderr)
					|| Date.now() >= deadline) throw error;
				await delay(wait, undefined, { signal });
			}
		}
	}

	/** Share the Rust advisory lock with native windows in other processes. */
	async withPromptLock<T>(ask: () => Promise<T>, opts: Pick<CallOptions, "current" | "signal">): Promise<T | undefined> {
		if (this.prompting) {
			throw new CliError(EXIT.error, undefined, tr(
				"another password window is already open for this store — answer it, or close it, and try again",
				"这个库已经有一个密码窗口开着——先处理它，再重试",
			), "");
		}
		this.prompting = true;
		try {
			let answer: T | undefined;
			try {
				// Once ready, the desktop prompt handles cancellation itself.
				// Keep the lock until that process has actually exited.
				await this.invoke(["prompt-lock"], { current: opts.current }, async () => {
					if (!opts.signal?.aborted && (!opts.current || opts.current())) answer = await ask();
				});
				return answer;
			} catch (error) {
				if (!unsupported(error, "unrecognized subcommand", "prompt-lock")) throw error;
			}
			return !opts.signal?.aborted && (!opts.current || opts.current()) ? await ask() : undefined;
		} finally {
			this.prompting = false;
		}
	}

	/**
	 * `init` or `unlock`: returns the parsed result with the token, and keeps
	 * the host secret the CLI minted (or used ours) for later signing.
	 */
	async open<T extends { hostSecret?: string }>(subcommand: "init" | "unlock", args: string[], opts: { stdin?: string; signal?: AbortSignal; password?: string } = {}): Promise<T> {
		const result = await this.json<T>([subcommand, ...args], opts);
		this.host.adopt(result.hostSecret);
		return result;
	}

	/** One CLI call whose output is a JSON object. */
	async json<T>(args: string[], opts: CallOptions = {}): Promise<T> {
		const run = await this.run([...args, "--json"], opts);
		try {
			return JSON.parse(run.stdout) as T;
		} catch {
			throw new CliError(EXIT.error, undefined, `ai-vault returned non-JSON output: ${run.stdout.slice(0, 200)}`, run.stderr);
		}
	}

	/** Start a call, turning a "needs-ui password" into the host secret dialog. */
	/**
	 * A call the CLI may refuse until the master password is proved. Every
	 * caller of this one parses the result, so the output is JSON; and a
	 * failure to prove the password is `needs-ui`, which the `ask` closure
	 * answers. (`--json` used to be the caller's job and three of them forgot:
	 * the CLI answered in its human format and JSON.parse threw.)
	 */
	async withPassword(
		args: string[],
		ask: () => Promise<string | undefined>,
		opts: CallOptions = {},
	): Promise<CliRun> {
		const json = args.includes("--json") ? args : [...args, "--json"];
		// In `every` mode the call already carries the master password: the CLI
		// reuses it for the verification instead of asking for it again.
		if (opts.password !== undefined) return this.run(json, { ...opts, write: true });
		try {
			return await this.run(json, { ...opts, write: true });
		} catch (error) {
			if (!(error instanceof CliError) || !error.needsUi) throw error;
			if (opts.current && !opts.current()) throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
			const password = await ask();
			if (!password) throw new CliError(EXIT.denied, undefined, "cancelled: no password entered", "");
			return this.run([...json, "--password-stdin"], { ...opts, write: true, stdin: `${password}\n` });
		}
	}
}

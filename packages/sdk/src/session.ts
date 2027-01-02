import { CliError, EXIT } from "./cli.js";
import { tr } from "./i18n.js";
import { promptSecret, untilAborted, type PromptHost } from "./prompt.js";
import { settingsCli, type SettingsAuth } from "./settings.js";

export type UnlockModeName = "never" | "time" | "every";

export interface StatusResult {
	ok: boolean;
	unlocked: boolean;
	/** The session the call ran under; a binding that came without a token adopts it. */
	token?: string | null;
	items: number;
	requester: string;
	idleMs: number;
	expiresAt: number | null;
	mode: UnlockModeName;
	hours: number;
	auto: boolean;
	grants: Record<string, { expiresAt: number; leftMs: number }>;
}

export interface UnlockResult {
	ok: boolean;
	token: string | null;
	expiresAt: number | null;
	items: number;
	mode?: UnlockModeName;
	auto?: boolean;
	/** Minted by the CLI for a host; kept in memory only, signs approvals. */
	hostSecret?: string;
}

/**
 * One binding (a session, or a subagent) and the CLI session token it holds.
 * The token is not the key: the key never leaves the ai-vault process tree.
 */
export interface Scope {
	token?: string;
	/** Bumped when access is dropped; an unlock prompt opened before is discarded. */
	epoch: number;
	cancel: AbortController;
	/** Cached entry count for the status line. */
	items: number;
	unlocking?: { cancel: AbortController; waiters: number; result: Promise<UnlockModeName | false> };
	locking?: Promise<void>;
	pending: Set<Promise<unknown>>;
}

export function newScope(): Scope {
	return { epoch: 0, items: 0, cancel: new AbortController(), pending: new Set() };
}

export interface VaultHost {
	requester: string;
	dialogs: PromptHost;
	notify(message: string, level: "warning" | "error"): void;
}

export interface VaultAuth extends SettingsAuth {
	mode: UnlockModeName;
}

const cli = settingsCli();

export const CLI_MISSING =
	tr("ai-vault CLI not found. Install it once for a machine-wide store: cargo install --path <repo>/crates/ai-vault (or point AI_VAULT_BIN at a compiled binary)", "ai-vault CLI 没找到。装一次就有全机共享的库：cargo install --path <repo>/crates/ai-vault（或用 AI_VAULT_BIN 指向编译好的二进制）");
const NOT_INITIALIZED = tr("the local store is not initialised — run /vault init", "本地库还没初始化 — 运行 /vault init");
const describe = (error: unknown) => error instanceof Error ? error.message : String(error);

export function forgetRejectedToken(scope: Scope, auth: SettingsAuth): void {
	if (auth.current() && scope.token === auth.token) scope.token = undefined;
}

/** End this binding's CLI session. The CLI deletes the token file. */
export async function lockNow(scope: Scope): Promise<void> {
	const { token, unlocking, locking } = scope;
	scope.token = undefined;
	scope.epoch++;
	scope.cancel.abort();
	scope.cancel = new AbortController();
	scope.items = 0;
	const revoke = token && cli.available ? cli.run(["lock", "--token", token]) : undefined;
	// A tokenless status can only adopt after the old token and any token
	// minted by a superseded unlock have been cleaned up.
	const pending = Promise.allSettled([locking, unlocking?.result, revoke, ...scope.pending]).then(() => {
		if (scope.locking === pending) scope.locking = undefined;
	});
	scope.locking = pending;
	await pending;
}

/** Args for a CLI call: this binding's token, or the machine-wide session. */
export const tokenArgs = ({ token }: { token?: string }): string[] => (token ? ["--token", token] : []);
export function callOpts(auth: SettingsAuth, signal?: AbortSignal) {
	return { signal: auth.signal ?? signal, password: auth.password, current: auth.current };
}

export function track<T>(scope: Scope, pending: Promise<T>): Promise<T> {
	scope.pending.add(pending);
	const done = () => { scope.pending.delete(pending); };
	void pending.then(done, done);
	return pending;
}

export async function initializeStore(scope: Scope, host: Pick<VaultHost, "dialogs" | "requester">,
	options: { nativeDialog: boolean; signal?: AbortSignal }) {
	if (!cli.available) throw new Error(CLI_MISSING);
	const binding = scope.cancel.signal;
	const signal = options.signal ? AbortSignal.any([binding, options.signal]) : binding;
	const args = ["--requester", host.requester];
	const finish = async (result: UnlockResult) => {
		if (signal.aborted) {
			if (result.token && !result.auto) await cli.run(["lock", "--token", result.token]).catch(() => undefined);
			return;
		}
		scope.token = !result.auto && result.mode !== "every" ? result.token ?? undefined : undefined;
		scope.items = result.items;
		return { items: result.items, mode: result.mode ?? "time" };
	};

	if (signal.aborted) return;
	let password: string | undefined;
	if (options.nativeDialog && process.platform !== "linux") {
		try {
			password = await cli.nativeInitPassword(signal);
			// Older CLIs combine the dialog and creation. A late result is revoked by finish.
			if (password === undefined && !signal.aborted) return track(scope, cli.open<UnlockResult>("init", args).then(finish));
		} catch (error) {
			if (!(error instanceof CliError) || !error.needsUi) throw error;
		}
	}
	if (signal.aborted) return;
	if (password === undefined) {
		const ask = (title: string, label: string) => promptSecret(host.dialogs, title, label, signal, undefined, { reveal: true });
		password = await ask(tr("ai-vault · set master password", "ai-vault · 创建主密码"), tr("at least 8 characters", "至少 8 位"));
		if (signal.aborted) return;
		if (!password || password.length < 8) {
			throw new CliError(EXIT.denied, undefined, tr("cancelled, or the password is shorter than 8 characters", "已取消，或密码短于 8 位"), "");
		}
		const again = await ask(tr("ai-vault · confirm master password", "ai-vault · 确认主密码"), tr("type it again", "再输入一次"));
		if (signal.aborted) return;
		if (again !== password) {
			throw new CliError(EXIT.denied, undefined, tr("the two passwords do not match; cancelled", "两次主密码不一致，已取消"), "");
		}
	}
	if (!password || signal.aborted) return;
	// Lock cancels dialogs but waits for a started write and any late token revocation.
	return track(scope, cli.open<UnlockResult>("init", [...args, "--password-stdin"], { stdin: `${password}\n` }).then(finish));
}

/** Share the reusable unlock, never the password or approval for an `every` call. */
export async function ensureUnlocked(scope: Scope, host: VaultHost, signal?: AbortSignal): Promise<VaultAuth | undefined> {
	if (!cli.available) {
		host.notify(CLI_MISSING, "error");
		return;
	}
	const binding = scope.cancel.signal;
	const combined = signal ? AbortSignal.any([binding, signal]) : binding;
	const current = () => !combined.aborted;
	if (scope.locking) await untilAborted(scope.locking, combined);
	if (!current()) return;
	const title = tr("ai-vault · unlock", "ai-vault · 解锁");
	const askPassword = (label: string, promptSignal: AbortSignal) => promptSecret(
		host.dialogs,
		title,
		label,
		promptSignal,
		// A master password: the window offers to show what was typed (a typo is
		// expensive), as the CLI's own window for it does.
		(ask) => cli.withPromptLock(ask, { signal: promptSignal, current: () => !promptSignal.aborted }),
		{ reveal: true },
	);

	const startUnlock = (attemptSignal: AbortSignal): Promise<UnlockModeName | false> => {
		const adopt = async (result: StatusResult | UnlockResult, minted: boolean): Promise<UnlockModeName | false> => {
			const mode = result.mode ?? (result.auto ? "never" : "time");
			const token = !result.auto && mode !== "every" ? result.token ?? undefined : undefined;
			if (attemptSignal.aborted) {
				if (minted && token) await cli.run(["lock", "--token", token]).catch(() => undefined);
				return false;
			}
			scope.items = result.items;
			if (token) scope.token = token;
			// Keep a normal token for cleanup in never mode, but do not use
			// it for commands while the machine-wide session is available.
			return mode;
		};
		return (async () => {
			const existing = scope.token;
			if (existing) {
				try {
					const status = await cli.json<StatusResult>(["status", ...tokenArgs({ token: existing })], { signal: attemptSignal });
					return await adopt(status, false);
				} catch (error) {
					if (!(error instanceof CliError) || !error.auth) throw error;
					if (attemptSignal.aborted) return false;
					if (scope.token === existing) scope.token = undefined;
				}
			}
			try {
				// Let this finish even on cancellation so we can revoke any token it minted.
				const status = await cli.adoptStatus<StatusResult>(host.requester);
				return await adopt(status, true);
			} catch (error) {
				if (error instanceof CliError && error.needsUi === "password") return "every" as const;
				if (!(error instanceof CliError) || !error.auth) throw error;
			}
			if (attemptSignal.aborted) return false;
			const args = ["--requester", host.requester];
			let password: string | undefined;
			if (process.platform !== "linux") {
				try {
					password = await cli.nativePassword(false, attemptSignal);
					if (password === undefined && !attemptSignal.aborted) {
						// Older binaries combine the dialog and mint. Let them
						// finish so we can clean up a token even if cancelled.
						return await adopt(await cli.open<UnlockResult>("unlock", args), true);
					}
				} catch (error) {
					if (!(error instanceof CliError) || !error.needsUi) throw error;
				}
			}
			password ??= await askPassword(tr("local store master password", "本地库主密码"), attemptSignal);
			if (!password || attemptSignal.aborted) return false;
			const result = await cli.open<UnlockResult>("unlock", [...args, "--password-stdin"], { stdin: `${password}\n` });
			return await adopt(result, true);
		})();
	};

	try {
		// A new request must not join an attempt whose last waiter left.
		while (scope.unlocking?.cancel.signal.aborted) {
			await untilAborted(scope.unlocking.result.catch(() => undefined), combined);
			if (!current()) return;
		}
		if (!scope.unlocking) {
			const cancel = new AbortController();
			const result = startUnlock(AbortSignal.any([binding, cancel.signal])).finally(() => {
				if (scope.unlocking?.result === result) scope.unlocking = undefined;
			});
			scope.unlocking = { cancel, result, waiters: 0 };
		}
		const attempt = scope.unlocking;
		attempt.waiters++;
		let unlocked: UnlockModeName | false | undefined;
		try {
			unlocked = await untilAborted(attempt.result, combined);
		} finally {
			if (--attempt.waiters === 0) attempt.cancel.abort();
		}
		if (!unlocked || !current()) return;
		if (unlocked !== "every") {
			const owned = scope.token;
			const token = unlocked === "never" ? undefined : owned;
			return { mode: unlocked, token, signal: combined, current: () => current() && scope.token === owned };
		}

		const password = await track(scope, (async () => {
			if (process.platform !== "linux") {
				try {
					const native = await cli.nativePassword(true, combined);
					if (native !== undefined) return native;
				} catch (error) {
					if (!(error instanceof CliError) || !error.needsUi) throw error;
				}
			}
			return askPassword(tr("master password (asked on every call)", "主密码（每次调用都会问）"), combined);
		})());
		if (!password || !current()) return;
		const status = await cli.json<StatusResult>(["status"], { signal: combined, password });
		if (!current() || status.mode !== "every") return;
		scope.items = status.items;
		return { mode: "every", password, signal: combined, current };
	} catch (error) {
		if (!current()) return;
		if (error instanceof CliError && /not initialized/i.test(error.message)) host.notify(NOT_INITIALIZED, "warning");
		else host.notify(`ai-vault: ${describe(error)}`, "error");
	}
}

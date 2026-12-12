import { tr } from "./i18n.js";
/**
 * ai-vault — the pi/omp extension.
 *
 * The store itself lives in the `ai-vault` Rust binary, in one machine-wide
 * directory (~/.ai-vault), so pi, omp, and anything else on this computer
 * share the same imported passwords. This file only registers tools and a
 * command, keeps one session token per binding, and opens host dialogs when
 * the CLI has no desktop window of its own.
 *
 * Bitwarden stays here: `bw_*` tools query the live vault through the `bw`
 * CLI, and `vault_import` copies login items into the local store via
 * `ai-vault save`.
 */
import type { ExtensionAPI, ExtensionCommandContext, ExtensionToolContext, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import {
	auditEvent,
	lookupBitwardenItem,
	newBwState,
	pullBitwardenItems,
	queryBitwarden,
	findBitwardenFolder,
	registerBitwarden,
	saveLocalItemToBitwarden,
	type BitwardenMeta,
	type BitwardenSaveResult,
	type BwState,
} from "./bitwarden.js";
import { CliError } from "./cli.js";
import { ITEM_TYPES, isSecretField, parseItemType } from "./import-map.js";
import type { Draft, ItemType, ItemSummary, VaultItem } from "./types.js";
import { registerEnte } from "./ente.js";
import { isOmpHost, onSessionLeave, sessionLabel, subagentId, withTier } from "./host.js";
import { confirmWindow, forDialog, promptSecret, promptText, untilAborted, type PromptHost } from "./prompt.js";
import { getSettingsSafe, settingsCli, type Settings, type SettingsAuth } from "./settings.js";

type Ctx = ExtensionToolContext | ExtensionCommandContext;

const GRANT_MS_DEFAULT = 5 * 60_000;

type UnlockModeName = "never" | "time" | "every";

interface StatusResult {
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

interface UnlockResult {
	ok: boolean;
	token: string | null;
	expiresAt: number | null;
	items: number;
	mode?: UnlockModeName;
	auto?: boolean;
	/** Minted by the CLI for a host; kept in memory only, signs approvals. */
	hostSecret?: string;
}

interface ListResult {
	ok: boolean;
	count: number;
	items: { name: string; username?: string | null; uris: string[]; updatedAt: string }[];
}

interface RemovingResult {
	ok: boolean;
	removed: boolean;
}

interface SaveResult {
	ok: boolean;
	count: number;
	names: string[];
}

interface AuditResult {
	ok: boolean;
	entries: { ts: string; session: string; event: string; item?: string; reason?: string }[];
}

/**
 * One binding (a session, or a subagent) and the CLI session token it holds.
 * The token is not the key: the key never leaves the ai-vault process tree.
 */
interface Scope {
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

const cli = settingsCli();

const CLI_MISSING =
	tr("ai-vault CLI not found. Install it once for a machine-wide store: cargo install --path <repo>/crates/ai-vault (or point AI_VAULT_BIN at a compiled binary)", "ai-vault CLI 没找到。装一次就有全机共享的库：cargo install --path <repo>/crates/ai-vault（或用 AI_VAULT_BIN 指向编译好的二进制）");
const NOT_INITIALIZED = tr("the local store is not initialised — run /vault init", "本地库还没初始化 — 运行 /vault init");
const LOCKED = "local vault is locked (no master password entered, or the window was cancelled)";

const dialogs = (ctx: Ctx): PromptHost => ctx as unknown as PromptHost;
const note = (ctx: Ctx, text: string, level: "info" | "warning" | "error" = "info"): void => ctx.ui.notify(text, level);

const describe = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** What a tool call hands back; every error path uses the same shape. */
interface ToolOutcome {
	content: { type: "text"; text: string }[];
	details: { ok?: boolean; denied?: boolean; item?: string; via?: string; count?: number };
	isError?: boolean;
}

type Failure = ToolOutcome;

const fail = (text: string, denied = false): Failure => ({
	content: [{ type: "text" as const, text }],
	details: { ok: false, ...(denied ? { denied: true } : {}) },
	isError: true,
});

/** Turn a CLI error into a tool result, dropping a token the CLI rejected. */
function forgetRejectedToken(scope: Scope, auth: SettingsAuth): void {
	if (auth.current() && scope.token === auth.token) scope.token = undefined;
}

function failure(scope: Scope, auth: SettingsAuth, error: unknown): Failure {
	if (error instanceof CliError && error.auth) {
		forgetRejectedToken(scope, auth);
		return fail(LOCKED);
	}
	if (error instanceof CliError && error.denied) return fail(error.message, true);
	return fail(describe(error));
}

const setStatus = (ctx: Ctx, scope: Scope, suffix = ""): void => {
	const base = scope.token ? `vault:open(${scope.items})` : "vault:locked";
	ctx.ui.setStatus("ai-vault", `${base}${suffix}`);
};

/** End this binding's CLI session. The CLI deletes the token file. */
async function lockNow(scope: Scope): Promise<void> {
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
const tokenArgs = ({ token }: { token?: string }): string[] => (token ? ["--token", token] : []);
function callOpts(auth: SettingsAuth, signal?: AbortSignal) {
	return { signal: auth.signal ?? signal, password: auth.password, current: auth.current };
}

function track<T>(scope: Scope, pending: Promise<T>): Promise<T> {
	scope.pending.add(pending);
	const done = () => { scope.pending.delete(pending); };
	void pending.then(done, done);
	return pending;
}

/** Share the reusable unlock, never the password or approval for an `every` call. */
async function ensureUnlocked(scope: Scope, ctx: Ctx, signal?: AbortSignal): Promise<SettingsAuth | undefined> {
	if (!cli.available) {
		note(ctx, CLI_MISSING, "error");
		return;
	}
	const binding = scope.cancel.signal;
	const combined = signal ? AbortSignal.any([binding, signal]) : binding;
	const current = () => !combined.aborted;
	if (scope.locking) await untilAborted(scope.locking, combined);
	if (!current()) return;
	const title = tr("ai-vault · unlock", "ai-vault · 解锁");
	const askPassword = (label: string, promptSignal: AbortSignal) => promptSecret(
		dialogs(ctx),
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
				const status = await cli.adoptStatus<StatusResult>(sessionLabel(ctx));
				return await adopt(status, true);
			} catch (error) {
				if (error instanceof CliError && error.needsUi === "password") return "every" as const;
				if (!(error instanceof CliError) || !error.auth) throw error;
			}
			if (attemptSignal.aborted) return false;
			const args = ["--requester", sessionLabel(ctx)];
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
			return { token, signal: combined, current: () => current() && scope.token === owned };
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
		return { password, signal: combined, current };
	} catch (error) {
		if (!current()) return;
		if (error instanceof CliError && /not initialized/i.test(error.message)) note(ctx, NOT_INITIALIZED, "warning");
		else note(ctx, `ai-vault: ${describe(error)}`, "error");
	}
}

// ---------------------------------------------------------------- local vault

const vaultListParams = Type.Object({});
function vaultListTool(scope: Scope): ToolDefinition<typeof vaultListParams, { ok?: boolean; count?: number }> {
	const tool: ToolDefinition<typeof vaultListParams, { ok?: boolean; count?: number }> = {
		name: "vault_list",
		label: "Vault: list local entries",
		description:
			"List entries in the machine-wide ai-vault store (metadata only: name, username, uris). " +
			"This is NOT Bitwarden — use bw_list to query Bitwarden live, and vault_import to copy Bitwarden logins into this store. " +
			"Use vault_get to read a secret; that opens a confirm window and the grant expires.",
		promptSnippet: "List local vault metadata; secrets need vault_get plus a user grant.",
		parameters: vaultListParams,
		async execute(_id, _params, signal, _onUpdate, ctx) {
			const auth = await ensureUnlocked(scope, ctx, signal);
			if (!auth) return fail(LOCKED);
			try {
				const result = await cli.json<ListResult>(["list", ...tokenArgs(auth)], callOpts(auth, signal));
				scope.items = result.count;
				setStatus(ctx, scope);
				return {
					content: [{ type: "text" as const, text: JSON.stringify(result.items, null, 1) }],
					details: { count: result.count },
				};
			} catch (error) {
				return failure(scope, auth, error);
			}
		},
	};
	return withTier(tool, "read");
}

const vaultGetParams = Type.Object({
	name: Type.String({ description: "Entry name, e.g. 'cloudcone-panel'" }),
	reason: Type.Optional(Type.String({ description: "Why this secret is needed (shown to the user in the confirm window)" })),
});
type VaultGetDetails = { ok?: boolean; denied?: boolean; item?: string; via?: string };

/**
 * The local vault is the first stop; Bitwarden is the fallback. A hit there is
 * offered to the user twice: read it this once, then optionally import it so
 * later reads never touch Bitwarden.
 */
async function bitwardenFallback(
	scope: Scope,
	auth: SettingsAuth,
	ctx: Ctx,
	bw: BwState,
	name: string,
	reason: string | undefined,
	localMiss: string,
	signal?: AbortSignal,
): Promise<ToolOutcome> {
	const missing = localMiss;
	const cancelled = () => fail(tr("cancelled: vault session changed", "已取消：密码库会话已更改"), true);
	let hit;
	try {
		hit = await lookupBitwardenItem(bw, ctx, name, signal, auth);
	} catch (error) {
		if (!auth.current()) return cancelled();
		return fail(`${missing} — the Bitwarden lookup failed: ${describe(error)}`);
	}
	if (!auth.current()) return cancelled();
	if (!hit) return fail(`${missing} — not in Bitwarden either${reason ? ` (reason: ${reason})` : ""}`);
	const draft = hit.draft;
	const secret = draft.type === "login" ? draft.password : (draft.data?.[ITEM_TYPES[draft.type].primary ?? ""] ?? "");

	const asValue = (via: string): ToolOutcome => !auth.current() ? cancelled() : ({
		content: [
			{
				type: "text" as const,
				text: JSON.stringify({ ...draft, password: secret ?? draft.password, via }, null, 1),
			},
		],
		details: { item: draft.name, via },
	});

	const importIt = async (): Promise<ToolOutcome> => {
		try {
			const saved = await cli.json<SaveResult>(["save", "--yes", ...tokenArgs(auth)], {
				stdin: JSON.stringify([draft]),
				...callOpts(auth, signal),
			});
			if (!auth.current()) return cancelled();
			scope.items += saved.count;
			setStatus(ctx, scope);
		} catch (error) {
			if (!auth.current()) return cancelled();
			return fail(`found "${draft.name}" in Bitwarden but could not import it: ${describe(error)}`);
		}
		return asValue("imported-from-bitwarden");
	};

	const settings = await getSettingsSafe(signal, auth);
	const policy = settings.bitwarden.import;
	const confirmRead = settings.bitwarden.confirm;
	if (!auth.current()) return cancelled();
	if (policy === "always") {
		// bitwarden.import = always: the user opted into pulling hits in silently.
		return importIt();
	}

	if (confirmRead) {
		const allow = await confirmWindow(
			dialogs(ctx),
			tr("pi-ai-vault · found in Bitwarden", "pi-ai-vault · Bitwarden 里找到"),
			tr(
				`Not in the local store as "${forDialog(name)}", but Bitwarden has:\n${forDialog(hit.label)}\n\nRead it this once?`,
				`本地库没有「${forDialog(name)}」，Bitwarden 里有：\n${forDialog(hit.label)}\n\n读取这一次吗？`,
			),
			signal,
		);
		if (!auth.current()) return cancelled();
		if (!allow) return fail(`user denied reading "${draft.name}" from Bitwarden — do not retry`, true);
	}
	if (policy === "never") return asValue("bitwarden-once");

	const confirmed = await confirmWindow(
		dialogs(ctx),
		tr("pi-ai-vault · import into ai-vault", "pi-ai-vault · 导入到 ai-vault"),
		tr(
			`Write "${forDialog(draft.name)}" into ai-vault?\n\nAllow → read from the local store from now on (no password under the current unlock policy)\nDeny → use it once only; nothing is written to the local store`,
			`把「${forDialog(draft.name)}」写进 ai-vault 吗？\n\n允许 → 以后直接读本地库（按当前解锁模式，可能免密）\n拒绝 → 只用这一次，不写入本地库`,
		),
		signal,
	);
	if (!auth.current()) return cancelled();
	return confirmed ? importIt() : asValue("bitwarden-once");
}

function vaultGetTool(scope: Scope, bw: BwState): ToolDefinition<typeof vaultGetParams, VaultGetDetails> {
	const viaOf = (stdout: string): string => {
		try {
			return (JSON.parse(stdout) as { via?: string }).via ?? "grant";
		} catch {
			return "grant";
		}
	};
	const tool: ToolDefinition<typeof vaultGetParams, VaultGetDetails> = {
		name: "vault_get",
		label: "Vault: read a secret (local first, Bitwarden second)",
		description:
			"Read one secret. The machine-wide ai-vault store is asked first; that is the vault the agent may use freely, and in `never` unlock mode it answers without any window. " +
			"If the entry is not local, Bitwarden is searched: the user is shown the hit, then asked whether to read it once or import it into ai-vault (the read prompt is skipped when bitwarden.confirm is off). " +
			"If the user denies, do not retry. Use bw_run when the value must never enter the chat.",
		promptSnippet: "Read a secret: local vault first, then Bitwarden (with an import offer).",
		parameters: vaultGetParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const auth = await ensureUnlocked(scope, ctx, signal);
			if (!auth) return fail(LOCKED);
			const base = ["get", params.name, ...(params.reason ? ["--reason", params.reason] : []), ...tokenArgs(auth)];
			try {
				try {
					const run = await cli.run([...base, "--json"], callOpts(auth, signal));
					setStatus(ctx, scope, "·ok");
					return {
						content: [{ type: "text" as const, text: run.stdout.trim() }],
						details: { item: params.name, via: viaOf(run.stdout) },
					};
				} catch (error) {
					if (error instanceof CliError && error.needsUi === "confirm") {
						const sub = subagentId(ctx);
						const allowed = await confirmWindow(
							dialogs(ctx),
							tr("ai-vault · read local password", "ai-vault · 读取本地密码"),
							tr(`Entry: ${forDialog(params.name)}\nRequester: ${sub ? `subagent ${forDialog(sub, 32)}` : "main session"}\nReason: ${forDialog(params.reason ?? "(none given)", 120)}\n\n`, `条目: ${forDialog(params.name)}\n请求方: ${sub ? `子代理 ${forDialog(sub, 32)}` : "主会话"}\n原因: ${forDialog(params.reason ?? "(未说明)", 120)}\n\n`) +
								tr("Allowing lets the same requester read it again for 5 minutes. The password enters the conversation.", "允许后 5 分钟内同一请求方可再次读取。密码会进入对话。"),
							auth.signal,
						);
						// Relaying is our privilege as the host: sign the answer under the
						// host secret so the CLI can tell us from the model's own bash.
						const token = auth.token ?? "";
						const approval = cli.host.approve(token, params.name, allowed);
						if (!approval) {
							return fail("cannot relay an approval: no host secret for this session — run /vault unlock again");
						}
						const run = await cli.run([...base, "--json", "--answer-stdin", "--approval", approval], {
							stdin: allowed ? "y\n" : "n\n",
							...callOpts(auth, signal),
						});
						setStatus(ctx, scope, "·granted");
						return {
							content: [{ type: "text" as const, text: run.stdout.trim() }],
							details: { item: params.name, via: viaOf(run.stdout) },
						};
					}
					if (error instanceof CliError && /^no such entry/.test(error.message)) {
						return await bitwardenFallback(scope, auth, ctx, bw, params.name, params.reason, error.message, auth.signal);
					}
					throw error;
				}
			} catch (error) {
				if (error instanceof CliError && error.denied) setStatus(ctx, scope, "·denied");
				return failure(scope, auth, error);
			}
		},
	};
	return tool;
}

const vaultAddParams = Type.Object({
	name: Type.String({ description: "Entry name to create or update, e.g. 'github'" }),
	type: Type.Optional(
		Type.String({
			description:
				"Item type, as in Bitwarden: login (default), note, card, identity, sshkey, bankaccount, driverslicense, passport. " +
				"A note's content goes in `notes`.",
		}),
	),
	username: Type.Optional(Type.String({ description: "Login: account username. Omit to let the user type it in a dialog." })),
	uri: Type.Optional(Type.String({ description: "Login: site or host URI" })),
	notes: Type.Optional(Type.String({ description: "Notes shared by every type. For a `note` entry this is its content." })),
	fields: Type.Optional(
		Type.Record(
			Type.String(),
			Type.Optional(Type.String()),
			{
				description:
					"The type's own fields by Bitwarden's names (card: cardholderName, brand, number, expMonth, expYear, code; " +
					"sshkey: publicKey, privateKey, keyFingerprint; identity: firstName, lastName, email, …). " +
					"Give a non-secret field as text; give a secret field (password, code, number, privateKey, pin, ssn…) " +
					"as null/undefined so the user types it in a dialog. NEVER put a secret value here.",
			},
		),
	),
});
function vaultAddTool(scope: Scope): ToolDefinition<typeof vaultAddParams, { ok?: boolean; item?: string }> {
	const tool: ToolDefinition<typeof vaultAddParams, { ok?: boolean; item?: string }> = {
		name: "vault_add",
		label: "Vault: store a secret via dialog",
		description:
			"Create or update an entry of any Bitwarden type in the machine-wide ai-vault store (login, note, card, identity, sshkey, " +
			"bankaccount, driverslicense, passport). You supply the name, the type and its non-secret fields. " +
			"Secret fields (password, card number and code, private key, PIN, SSN…) are typed by the user in a desktop window: " +
			"leave them empty, they are NEVER accepted from you and NEVER returned. Do not ask the user to paste a secret into the chat.",
		promptSnippet: "Save a local vault entry; the user types the password in a window.",
		parameters: vaultAddParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const kind = parseItemType(params.type);
			if (!kind) {
				return fail(`unknown type "${params.type}" — login, note, card, identity, sshkey, bankaccount, driverslicense, passport`);
			}
			// A secret field the model filled in is refused rather than stored:
			// only the user types secrets, in a dialog.
			const fields: Record<string, string | undefined> = {};
			for (const [field, value] of Object.entries(params.fields ?? {})) {
				if (value !== undefined && value !== "" && isSecretField(kind, field)) {
					return fail(`"${field}" is a secret field: leave it empty so the user types it in a dialog`);
				}
				fields[field] = value === "" ? undefined : value;
			}
			const result = await saveLocalEntry(scope, ctx, {
				name: params.name,
				type: kind,
				username: params.username,
				uri: params.uri,
				notes: params.notes,
				fields,
				signal,
			});
			const ok = result.startsWith("saved ");
			return {
				content: [{ type: "text" as const, text: result }],
				details: ok ? { item: params.name } : { ok: false },
				isError: ok ? undefined : true,
			};
		},
	};
	return withTier(tool, "write");
}

const vaultImportParams = Type.Object({
	search: Type.Optional(
		Type.String({ description: "Only import items whose name, username, or URI contains this text. Omit for every login that has a password." }),
	),
});
function vaultImportTool(scope: Scope, bw: BwState): ToolDefinition<typeof vaultImportParams, { ok?: boolean; count?: number }> {
	const tool: ToolDefinition<typeof vaultImportParams, { ok?: boolean; count?: number }> = {
		name: "vault_import",
		label: "Vault: import from Bitwarden",
		description:
			"Copy Bitwarden login items into the machine-wide encrypted ai-vault store. " +
			"Asks the user to approve in a window, then stores passwords locally. Does not return secret values. " +
			"Use bw_list to query Bitwarden without copying it. Same-name local entries are updated.",
		promptSnippet: "Import Bitwarden logins into the local vault after the user confirms.",
		parameters: vaultImportParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const result = await importBitwarden(scope, ctx, bw, params.search, signal);
			return {
				content: [{ type: "text" as const, text: result.text }],
				details: { ok: result.ok, count: result.count },
				isError: result.ok ? undefined : true,
			};
		},
	};
	return withTier(tool, "write");
}

// ---------------------------------------------------------------- local → Bitwarden

const folderParam = Type.Optional(
	Type.String({
		description:
			"Bitwarden folder for the item, by its exact name. Omit it: an item that is updated keeps its folder, a new one goes to the top level. Folders are not created.",
	}),
);

const bwSaveParams = Type.Object({
	name: Type.String({ description: "Local entry name to copy into Bitwarden, e.g. 'github'" }),
	folder: folderParam,
});

const vaultExportParams = Type.Object({
	search: Type.Optional(
		Type.String({ description: "Only entries whose name, username, or URI contains this text. Omit for every local entry." }),
	),
	folder: folderParam,
});

type SaveMode = BitwardenSaveResult["mode"];

/** One local entry and what happened to it in Bitwarden. */
interface ExportLine {
	name: string;
	mode?: SaveMode;
	id?: string;
	/** Bitwarden has the item, but the local entry could not be pointed at it. */
	warning?: string;
	error?: string;
}

interface ExportDetails {
	ok?: boolean;
	denied?: boolean;
	count: number;
	created: number;
	updated: number;
	unchanged: number;
	failed: number;
	items: ExportLine[];
	folderId?: string;
}

interface ExportRequest {
	/** These local entries, by exact name. */
	names?: string[];
	/** Every local entry whose name, username, or URI contains this text. */
	search?: string;
	folder?: string;
}

type ExportOutcome = ToolOutcome & { details: ExportDetails };

/** The message a failed copy reports, in the terms the other tools use. */
function exportError(scope: Scope, auth: SettingsAuth, error: unknown): string {
	if (error instanceof CliError && error.auth) {
		forgetRejectedToken(scope, auth);
		return LOCKED;
	}
	return error instanceof CliError && error.denied ? error.message : describe(error);
}

/**
 * Record on a local entry which Bitwarden item it owns, so the next copy
 * updates that item instead of making a second one. The entry is written back
 * as it was, matched by its local id; only the link is new.
 */
async function pointEntryAtBitwardenItem(auth: SettingsAuth, item: VaultItem, id: string): Promise<boolean> {
	try {
		await cli.json(["save", "--yes", ...tokenArgs(auth)], {
			stdin: JSON.stringify([{ ...item, source: { kind: "bitwarden", id } }]),
			write: true,
			...callOpts(auth),
		});
		return true;
	} catch {
		return false;
	}
}

/**
 * Copy local entries into Bitwarden: one window for the whole batch, then
 * `bw create item` or `bw edit item` for each. An entry that records where it
 * came from updates that item and is skipped when nothing differs; any other
 * entry is created and then linked to the new item. Secrets travel store →
 * bw over pipes: none enters the conversation or the result.
 */
async function exportToBitwarden(scope: Scope, ctx: Ctx, bw: BwState, req: ExportRequest, signal?: AbortSignal): Promise<ExportOutcome> {
	const empty = (): ExportDetails => ({ count: 0, created: 0, updated: 0, unchanged: 0, failed: 0, items: [] });
	const stop = (text: string, denied = false, details: ExportDetails = empty()): ExportOutcome => ({
		...fail(text, denied),
		details: { ...details, ok: false, ...(denied ? { denied: true } : {}) },
	});
	const auth = await ensureUnlocked(scope, ctx, signal);
	if (!auth) return stop(LOCKED, false, { ...empty(), failed: 1 });

	let entries: ItemSummary[];
	try {
		entries = (await cli.json<{ items?: ItemSummary[] }>(["list", ...tokenArgs(auth)], callOpts(auth, signal))).items ?? [];
	} catch (error) {
		return stop(exportError(scope, auth, error), error instanceof CliError && error.denied);
	}
	const byName = (name: string) => entries.find((entry) => entry.name.toLowerCase() === name.toLowerCase());
	let chosen: ItemSummary[];
	if (req.names) {
		const missing = req.names.find((name) => !byName(name));
		if (missing) {
			const names = entries.map((entry) => entry.name).join(", ");
			return stop(`no such entry: "${missing}". available: ${names || "(empty)"}`);
		}
		chosen = req.names.map((name) => byName(name) as ItemSummary);
	} else {
		const query = (req.search ?? "").trim().toLowerCase();
		chosen = entries.filter(
			(entry) => !query || `${entry.name}\n${entry.username ?? ""}\n${(entry.uris ?? []).join("\n")}`.toLowerCase().includes(query),
		);
	}
	if (chosen.length === 0) return stop(tr(`no local entries match "${req.search}"`, `没有匹配「${req.search}」的本地条目`));

	const shown = chosen
		.slice(0, 15)
		.map((entry) => `• ${forDialog(entry.name, 80)}  (${entry.type})${entry.username ? `  user:${forDialog(entry.username, 60)}` : ""}`)
		.join("\n");
	const more = chosen.length > 15 ? tr(`\n… and ${chosen.length - 15} more`, `\n… 还有 ${chosen.length - 15} 条`) : "";
	const folder = req.folder?.trim();
	const allowed = await confirmWindow(
		dialogs(ctx),
		tr("ai-vault · save to Bitwarden", "ai-vault · 保存到 Bitwarden"),
		tr(
			`Copy ${chosen.length} local ${chosen.length === 1 ? "entry" : "entries"} to Bitwarden?\n${shown}${more}\n` +
				(folder ? `Folder: ${forDialog(folder, 80)}\n` : "") +
				"Entries that came from Bitwarden update their original item; the others are created. No secret enters the conversation.",
			`把 ${chosen.length} 条本地条目复制到 Bitwarden 吗？\n${shown}${more}\n` +
				(folder ? `文件夹: ${forDialog(folder, 80)}\n` : "") +
				"来自 Bitwarden 的条目更新原条目，其余新建。密钥不会进入对话。",
		),
		auth.signal ?? signal,
	);
	if (!auth.current()) return stop("cancelled: vault session changed", true);
	if (!allowed) {
		await auditEvent("bw.save", `deny items=${chosen.length}`, sessionLabel(ctx));
		return stop(
			tr(`user denied copying ${chosen.length} entries to Bitwarden — do not retry`, `用户拒绝复制 ${chosen.length} 条到 Bitwarden — 不要重试`),
			true,
			{ ...empty(), count: chosen.length },
		);
	}

	let folderId: string | undefined;
	if (folder) {
		try {
			folderId = (await findBitwardenFolder(bw, ctx, folder, signal)).id;
		} catch (error) {
			await auditEvent("bw.save", `error folder="${forDialog(folder, 60)}" ${describe(error)}`, sessionLabel(ctx));
			return stop(exportError(scope, auth, error));
		}
	}

	// A read the CLI wants confirmed is covered by the window above, which
	// named these entries. The answer is signed with the host secret, as for vault_get.
	const readFull = async (name: string): Promise<VaultItem> => {
		const base = ["get", name, ...tokenArgs(auth)];
		try {
			return await cli.json<VaultItem>(base, callOpts(auth, signal));
		} catch (error) {
			if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
			const approval = cli.host.approve(auth.token ?? "", name, true);
			if (!approval) throw new Error("cannot relay the local read approval: no host secret for this session — run /vault unlock again");
			return await cli.json<VaultItem>([...base, "--answer-stdin", "--approval", approval], { stdin: "y\n", ...callOpts(auth, signal) });
		}
	};

	const details: ExportDetails = { ...empty(), count: chosen.length, ...(folderId ? { folderId } : {}) };
	for (const entry of chosen) {
		try {
			const item = await readFull(entry.name);
			const saved = await saveLocalItemToBitwarden(bw, ctx, item, signal, { folderId });
			const line: ExportLine = { name: entry.name, mode: saved.mode, id: saved.id };
			if (saved.mode === "created" || saved.relinked) {
				const linked = await pointEntryAtBitwardenItem(auth, item, saved.id);
				if (!linked) {
					line.warning = "saved to Bitwarden, but the local entry could not be linked to the new item: the next copy would create another one";
				}
			}
			details.items.push(line);
			details[saved.mode] += 1;
		} catch (error) {
			await auditEvent("bw.save", `error item="${forDialog(entry.name, 60)}" ${describe(error)}`, sessionLabel(ctx));
			details.items.push({ name: entry.name, error: exportError(scope, auth, error) });
			details.failed += 1;
		}
	}

	// One line was pushed per chosen entry.
	const first = details.items[0] as ExportLine;
	let text: string;
	if (chosen.length === 1) {
		const name = forDialog(first.name, 80);
		text = first.error
			? tr(`could not save "${name}" to Bitwarden: ${first.error}`, `无法把「${name}」保存到 Bitwarden：${first.error}`)
			: first.mode === "created"
				? tr(
						`Created the Bitwarden item "${name}" (${first.id}). The local entry is linked to it: later saves update it. No secret was returned.`,
						`已新建 Bitwarden 条目「${name}」（${first.id}）。本地条目已关联到它，之后保存会更新它。没有返回密钥。`,
					)
				: first.mode === "updated"
					? tr(`Updated the Bitwarden item "${name}" (${first.id}). No secret was returned.`, `已更新 Bitwarden 条目「${name}」（${first.id}）。没有返回密钥。`)
					: tr(`"${name}" is already in Bitwarden unchanged (${first.id}); nothing was written.`, `「${name}」在 Bitwarden 里已是一样（${first.id}），没有写入。`);
	} else {
		const tally = [
			tr(`${details.created} created`, `${details.created} 条新建`),
			tr(`${details.updated} updated`, `${details.updated} 条更新`),
			tr(`${details.unchanged} unchanged`, `${details.unchanged} 条无变化`),
			...(details.failed ? [tr(`${details.failed} failed`, `${details.failed} 条失败`)] : []),
		];
		text = tr(`Copied ${chosen.length} local entries to Bitwarden: ${tally.join(", ")}.`, `已把 ${chosen.length} 条本地条目复制到 Bitwarden：${tally.join("，")}。`);
		const failed = details.items.filter((line) => line.error).slice(0, 10);
		if (failed.length) text += `\n${failed.map((line) => `• ${forDialog(line.name, 80)}: ${line.error}`).join("\n")}`;
	}
	const warnings = details.items.filter((line) => line.warning).slice(0, 10);
	if (warnings.length) text += `\n${warnings.map((line) => `• ${forDialog(line.name, 80)}: ${line.warning}`).join("\n")}`;

	const ok = details.failed === 0;
	if (ok) setStatus(ctx, scope, "·saved-bw");
	return { content: [{ type: "text" as const, text }], details: { ...details, ok }, isError: ok ? undefined : true };
}

function bwSaveTool(scope: Scope, bw: BwState): ToolDefinition<typeof bwSaveParams, ExportDetails> {
	const tool: ToolDefinition<typeof bwSaveParams, ExportDetails> = {
		name: "bw_save",
		label: "Bitwarden: save one local entry",
		description:
			"Copy one entry from the local ai-vault store into Bitwarden (bw create item; bw edit item for an entry that came from Bitwarden). " +
			"Asks for confirmation on every call and never returns secret values. " +
			"A created item is linked to the local entry, so later saves update it instead of adding a duplicate.",
		promptSnippet: "Save one local vault entry to Bitwarden after the user confirms.",
		parameters: bwSaveParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			return exportToBitwarden(scope, ctx, bw, { names: [params.name], folder: params.folder }, signal);
		},
	};
	return withTier(tool, "write");
}

function vaultExportTool(scope: Scope, bw: BwState): ToolDefinition<typeof vaultExportParams, ExportDetails> {
	const tool: ToolDefinition<typeof vaultExportParams, ExportDetails> = {
		name: "vault_export",
		label: "Vault: copy local entries to Bitwarden",
		description:
			"Copy local entries from the machine-wide ai-vault store into Bitwarden: one confirmation for the whole batch, then one bw create item or bw edit item per entry. " +
			"Entries that came from Bitwarden update their original item (ones with nothing different are skipped); every other entry is created and then linked to its new item. " +
			"Never returns secret values. The reverse of vault_import.",
		promptSnippet: "Copy local vault entries into Bitwarden after the user confirms.",
		parameters: vaultExportParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			return exportToBitwarden(scope, ctx, bw, { search: params.search, folder: params.folder }, signal);
		},
	};
	return withTier(tool, "write");
}
interface SaveRequest {
	name?: string;
	type?: ItemType;
	username?: string;
	uri?: string;
	notes?: string;
	/** The type's own fields, NAME=VALUE; a value of `undefined` means "typed in a dialog". */
	fields?: Record<string, string | undefined>;
	signal?: AbortSignal;
}

/** Save one entry, following the CLI's dialog windows through the host UI. */
async function saveLocalEntry(scope: Scope, ctx: Ctx, req: SaveRequest): Promise<string> {
	const auth = await ensureUnlocked(scope, ctx, req.signal);
	if (!auth) return LOCKED;
	const dialogSignal = auth.signal ?? req.signal;
	let name = req.name?.trim() ?? "";
	if (!name) {
		const entered = await promptText(dialogs(ctx), tr("ai-vault · new entry", "ai-vault · 新条目"), tr("name", "名称"), dialogSignal);
		name = entered?.trim() ?? "";
	}
	if (!name) return "cancelled: no entry name";

	const kind = req.type ?? "login";
	const args = ["add", "--name", name, "--type", kind, ...tokenArgs(auth)];
	if (req.username !== undefined) args.push("--username", req.username);
	if (req.uri?.trim()) args.push("--uri", req.uri.trim());
	if (req.notes?.trim()) args.push("--notes", req.notes.trim());
	const secrets = new Map<string, string>();
	const shown: string[] = [];
	for (const [field, value] of Object.entries(req.fields ?? {})) {
		if (value === undefined) shown.push(`${field} ••••`);
		else {
			args.push("--field", `${field}=${value}`);
			shown.push(`${field} ${isSecretField(kind, field) ? "••••" : forDialog(value, 120)}`);
		}
	}
	const flush = () => {
		// --secret args are re-added on every attempt: the CLI is stateless.
		for (let i = args.length - 1; i >= 0; i--) if (args[i] === "--secret") args.splice(i, 2);
		for (const [field, value] of secrets) args.push("--secret", `${field}=${value}`);
	};
	for (let attempt = 0; attempt < 8; attempt++) {
		flush();
		try {
			const run = await cli.run([...args, "--json"], { ...callOpts(auth, req.signal) });
			const saved = JSON.parse(run.stdout) as { item?: string; created?: boolean; type?: string };
			if (saved.created) scope.items += 1;
			setStatus(ctx, scope);
			return `saved "${saved.item ?? name}" as a ${saved.type ?? kind} (hidden fields entered in dialogs, not shown)`;
		} catch (error) {
			if (!(error instanceof CliError) || !error.needsUi) {
				if (error instanceof CliError && error.auth) forgetRejectedToken(scope, auth);
				return error instanceof CliError && error.denied ? error.message : `ai-vault: ${describe(error)}`;
			}
			if (error.needsUi === "confirm") {
				const meta = [
					...shown,
					req.username?.trim() ? tr(`Username: ${forDialog(req.username, 60)}`, `用户名: ${forDialog(req.username, 60)}`) : "",
					req.uri?.trim() ? `URI: ${forDialog(req.uri, 120)}` : "",
					req.notes?.trim() ? tr(`Notes: ${forDialog(req.notes, 120)}`, `备注: ${forDialog(req.notes, 120)}`) : "",
				]
					.filter(Boolean)
					.join("\n");
				const ok = await confirmWindow(
					dialogs(ctx),
					tr("ai-vault · save to local store", "ai-vault · 保存到本地库"),
					tr(
						`Save the ${kind} entry "${forDialog(name)}".${meta ? `\n${meta}` : ""}\nA window opens next for each hidden field. Nothing enters the conversation.`,
						`保存${kind}条目「${forDialog(name)}」。${meta ? `\n${meta}` : ""}\n接下来每个隐藏字段弹一个窗口。密码不会进入对话。`,
					),
					dialogSignal,
				);
				if (!ok) return `user denied saving "${name}"`;
				args.push("--yes");
				continue;
			}
			if (error.needsUi === "text") {
				const entered = await promptText(dialogs(ctx), `ai-vault · ${name}`, tr("username (optional)", "用户名（可留空）"), dialogSignal);
				if (entered === undefined) return "cancelled";
				args.push("--username", entered);
				continue;
			}
			// needsUi === "password": one hidden field at a time, named by the CLI.
			const field = error.field ?? ITEM_TYPES[kind].primary ?? "password";
			const password = await promptSecret(dialogs(ctx), tr("ai-vault · password", "ai-vault · 密码"), `${name} · ${field}`, dialogSignal);
			if (!password) return "cancelled: no password entered";
			secrets.set(field, password);
		}
	}
	return "cancelled: the save dialog did not settle";
}

async function importBitwarden(
	scope: Scope,
	ctx: Ctx,
	bw: BwState,
	search: string | undefined,
	signal?: AbortSignal,
): Promise<{ text: string; ok: boolean; count: number }> {
	const auth = await ensureUnlocked(scope, ctx, signal);
	if (!auth) return { text: LOCKED, ok: false, count: 0 };
	let meta: BitwardenMeta[];
	try {
		meta = await queryBitwarden(bw, ctx, search, auth.signal ?? signal, auth);
	} catch (error) {
		return { text: `Bitwarden: ${describe(error)}`, ok: false, count: 0 };
	}
	if (meta.length === 0) {
		return { text: search ? `no Bitwarden items match "${search}"` : "Bitwarden vault has no items", ok: false, count: 0 };
	}
	const shown = meta
		.slice(0, 15)
		.map((item) => `• ${item.name}${item.username ? `  user:${item.username}` : ""}${item.uri ? `  ${item.uri}` : ""}`)
		.join("\n");
	const more = meta.length > 15 ? tr(`\n… and ${meta.length - 15} more`, `\n… 还有 ${meta.length - 15} 条`) : "";
	const allowed = await confirmWindow(
		dialogs(ctx),
		tr("ai-vault · import from Bitwarden", "ai-vault · 从 Bitwarden 导入"),
		tr(`Matched ${meta.length} 条。其中带密码的登录项会写入本地加密库，同名条目会被更新。\n\n${shown}${more}\n\nImport?`, `匹配 ${meta.length} 条。其中带密码的登录项会写入本地加密库，同名条目会被更新。\n\n${shown}${more}\n\n允许导入？`),
		signal,
	);
	if (!allowed) return { text: "user denied the Bitwarden import", ok: false, count: 0 };
	let drafts;
	try {
		drafts = await pullBitwardenItems(bw, ctx, search, auth.signal ?? signal, auth);
	} catch (error) {
		return { text: `Bitwarden: ${describe(error)}`, ok: false, count: 0 };
	}
	if (drafts.length === 0) {
		return { text: "nothing matched; nothing imported", ok: false, count: 0 };
	}
	try {
		const saved = await cli.json<SaveResult>(["save", "--yes", ...tokenArgs(auth)], {
			stdin: JSON.stringify(drafts),
			...callOpts(auth, signal),
		});
		scope.items += saved.count;
		setStatus(ctx, scope);
		const listed = saved.names.slice(0, 40).join(", ");
		const extra = saved.names.length > 40 ? ` … +${saved.names.length - 40}` : "";
		return {
			text: `imported ${saved.count} login item(s) into the local vault: ${listed}${extra}`,
			ok: true,
			count: saved.count,
		};
	} catch (error) {
		return { text: `ai-vault: ${describe(error)}`, ok: false, count: 0 };
	}
}

// ---------------------------------------------------------------- commands

const HELP = [
	tr("/vault init                        create the machine-wide encrypted store (a dialog sets the master password)", "/vault init                        创建全机共享的本地加密库（弹出窗口设置主密码）"),
	tr("/vault unlock | lock               unlock / lock (clears this session's grants)", "/vault unlock | lock               解锁 / 锁定（清空本会话的授权）"),
	tr("/vault mode [never|time|session]   show/switch the unlock policy (switching needs the master password)", "/vault mode [never|time|session]   查看/切换解锁模式（切换要主密码）"),
	tr("/vault confirm [off|on]           a window per read while unlocked (off asks the master password)", "/vault confirm [off|on]           解锁后每次读取是否弹确认窗（关要主密码）"),
	tr("/vault settings [key value]        show/change settings (vault.*, bitwarden.*, ente.*, extension.*)", "/vault settings [键 值]            查看/修改设置（vault.*、bitwarden.*、ente.*、extension.*）"),
	tr("/vault ente-key                    save Ente's ENTE_CLI_VAULT_KEY (no keychain, no login)", "/vault ente-key                    保存 ente 的 ENTE_CLI_VAULT_KEY（免钥匙串/免登录）"),
	tr("/vault status                      state and grants left", "/vault status                      状态与授权剩余时间"),
	tr("/vault list                        local entry metadata", "/vault list                        本地条目元数据"),
	tr("/vault add [name]                  add a local entry (username and password typed in a dialog)", "/vault add [名称]                  新增本地条目（用户名、密码在弹窗里输入）"),
	tr('/vault remove <name>               delete an entry (quote names with spaces: "GitHub (2)")', '/vault remove <名称>               删除本地条目（带空格的名称加引号："GitHub (2)"）'),
	tr("/vault grant <name> [minutes]      a standing read grant (default 5 min, max 60)", "/vault grant <名称> [分钟]         手动授权读取（默认 5 分钟，上限 60）"),
	tr("/vault revoke <name|all>           revoke grants", "/vault revoke <名称|all>           撤销授权"),
	tr("/vault audit [n]                   the last n audit lines (default 30)", "/vault audit [n]                   最近 n 条审计（默认 30）"),
	tr("/vault import <bitwarden.json>     import an unencrypted Bitwarden JSON export", "/vault import <bitwarden.json>     从 Bitwarden 未加密 JSON 导出导入"),
	tr("/vault import-bw [search]          import logins straight from the bw CLI (asks first)", "/vault import-bw [搜索词]          直接从 bw CLI 导入登录项（先弹窗确认）"),
	tr("/vault export [--folder f] [search] copy local entries into Bitwarden (asks first)", "/vault export [--folder 名称] [搜索词]  把本地条目复制到 Bitwarden（先弹窗确认）"),
	tr("/bw status|unlock|lock|clear       the live Bitwarden session (see the bw_* tools)", "/bw status|unlock|lock|clear       在线 Bitwarden 会话（见 bw_* 工具）"),
].join("\n");

/** Split a command line into words; quotes keep a name such as "GitHub (2)" intact. */
function words(args: string): string[] {
	const out: string[] = [];
	for (const m of args.trim().matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) out.push(m[1] ?? m[2] ?? m[3] ?? "");
	return out;
}

async function initStore(scope: Scope, ctx: Ctx, label: string): Promise<void> {
	if (!cli.available) {
		note(ctx, CLI_MISSING, "error");
		return;
	}
	const epoch = scope.epoch;
	const binding = scope.cancel.signal;
	const finish = async (result: UnlockResult): Promise<void> => {
		const token = result.auto ? undefined : result.token ?? undefined;
		if (scope.epoch !== epoch) {
			if (token) await cli.run(["lock", "--token", token]).catch(() => undefined);
			return;
		}
		scope.token = token;
		scope.items = 0;
		setStatus(ctx, scope);
		note(ctx, tr(`ai-vault created: ${cli.dir}/store.json`, `ai-vault 已创建: ${cli.dir}/store.json`));
	};
	// Prompting is not tracked: a lock or shutdown cancels it instead of
	// waiting for the user. Only the non-interactive mint is, so a store is
	// never half-created when the session goes away.
	let password: string | undefined;
	if (process.platform !== "linux") {
		try {
			password = await cli.nativeInitPassword(binding);
			if (password === undefined && !binding.aborted) {
				// Older binaries combine the dialog and the mint; a late token
				// is revoked by finish's epoch check.
				try {
					await finish(await cli.open<UnlockResult>("init", ["--requester", label]));
				} catch (error) {
					note(ctx, `ai-vault: ${error instanceof CliError ? error.message : describe(error)}`, "error");
				}
				return;
			}
		} catch (error) {
			if (!(error instanceof CliError) || !error.needsUi) {
				if (error instanceof CliError && error.denied) note(ctx, error.message, "warning");
				else note(ctx, `ai-vault: ${describe(error)}`, "error");
				return;
			}
			// No native window on this machine: the host dialog asks below.
		}
	}
	if (password === undefined && !binding.aborted) {
		const pass = await promptSecret(dialogs(ctx), tr("ai-vault · set master password", "ai-vault · 创建主密码"), tr("at least 8 characters", "至少 8 位"), binding, undefined, { reveal: true });
		if (scope.epoch !== epoch || binding.aborted) return;
		if (!pass || pass.length < 8) {
			note(ctx, tr("cancelled, or the password is shorter than 8 characters", "已取消，或密码短于 8 位"), "warning");
			return;
		}
		const again = await promptSecret(dialogs(ctx), tr("ai-vault · confirm master password", "ai-vault · 确认主密码"), tr("type it again", "再输入一次"), binding, undefined, { reveal: true });
		if (scope.epoch !== epoch || binding.aborted) return;
		if (again !== pass) {
			note(ctx, tr("the two passwords do not match; cancelled", "两次主密码不一致，已取消"), "warning");
			return;
		}
		password = pass;
	}
	if (!password || binding.aborted || scope.epoch !== epoch) return;
	await track(scope, (async () => {
		try {
			await finish(await cli.open<UnlockResult>("init", ["--requester", label, "--password-stdin"], { stdin: `${password}\n` }));
		} catch (error) {
			note(ctx, `ai-vault: ${error instanceof CliError ? error.message : describe(error)}`, "error");
		}
	})());
}

function settingsText(s: Settings): string {
	const persisted = s.bitwarden.persisted
		? s.bitwarden.expiresAt
			? tr(`yes（${Math.max(0, Math.round((s.bitwarden.expiresAt - Date.now()) / 60_000))} 分钟后过期）`, `有（${Math.max(0, Math.round((s.bitwarden.expiresAt - Date.now()) / 60_000))} 分钟后过期）`)
			: tr("yes (no expiry)", "有（不过期）")
		: tr("no", "无");
	return [
		`vault.unlock: ${s.vault.unlock}    (never | time | every)`,
		tr(`vault.hours: ${s.vault.hours}    (time mode)`, `vault.hours: ${s.vault.hours}    (time 模式用)`),
		tr(`vault machine-wide session: ${s.vault.auto ? "yes (no password)" : "no"}`, `vault 机器级会话: ${s.vault.auto ? "有（免密）" : "无"}`),
		`bitwarden.unlock: ${s.bitwarden.unlock}    (never | time)`,
		`bitwarden.hours: ${s.bitwarden.hours}`,
		`bitwarden.import: ${s.bitwarden.import}    (ask | always | never)`,
		`bitwarden.confirm: ${s.bitwarden.confirm}    (Allow before each direct secret use)`,
		tr(`bitwarden persisted session: ${persisted}`, `bitwarden 已落盘的会话: ${persisted}`),
		`ente.unlock: ${s.ente.unlock}    (never | time)`,
		`ente.hours: ${s.ente.hours}`,
		`ente.confirm: ${s.ente.confirm}    (Allow before each code)`,
		tr(`ente persisted key: ${s.ente.persisted ? "yes" : "no"}`, `ente 已落盘的密钥: ${s.ente.persisted ? "有" : "无"}`),
	].join("\n");
}

function commandHandler(scope: Scope, bw: BwState) {
	return async (args: string, ctx: ExtensionCommandContext): Promise<void> => {
		const [sub = "status", ...rest] = words(args);
		const label = sessionLabel(ctx);

		switch (sub) {
			case "help": {
				note(ctx, HELP);
				return;
			}
			case "init": {
				await initStore(scope, ctx, label);
				return;
			}
			case "unlock": {
				if (await ensureUnlocked(scope, ctx)) setStatus(ctx, scope);
				return;
			}
			case "lock": {
				await lockNow(scope);
				setStatus(ctx, scope);
				note(ctx, tr("the local store is locked; grants cleared", "本地库已锁定，授权已清空"));
				return;
			}
			case "status": {
				const { epoch } = scope;
				await scope.locking;
				if (scope.epoch !== epoch) return;
				const { token } = scope;
				try {
					const status = await track(scope, (async () => {
						const result = await cli.json<StatusResult>(["status", ...tokenArgs({ token })]);
						// Old CLIs mint a token even for a read-only status query.
						if (!token && result.token && !result.auto) {
							await cli.run(["lock", "--token", result.token]).catch(() => undefined);
						}
						return result;
					})());
					if (scope.epoch !== epoch) return;
					scope.items = status.items;
					setStatus(ctx, scope);
					const expiry = status.expiresAt
						? `${Math.max(0, Math.round((status.expiresAt - Date.now()) / 1000))}s`
						: "never";
					const how =
						status.mode === "never"
							? tr("never (no password)", "never（免密）")
							: status.mode === "time"
								? tr(`time (the password every ${status.hours}h)`, `time（每 ${status.hours}h 要一次密码）`)
								: tr("every (asks on every call)", "every（每次调用都问）");
					const lines = [
						`store: ${cli.dir}/store.json`,
						`session: ${status.requester}`,
						"state: unlocked",
						`mode: ${how}`,
						`items: ${status.items}`,
						`expires: ${expiry}`,
					];
					for (const [name, grant] of Object.entries(status.grants)) {
						lines.push(`grant: ${name} (${Math.ceil(grant.leftMs / 1000)}s left)`);
					}
					note(ctx, lines.join("\n"));
				} catch (error) {
					if (scope.epoch !== epoch) return;
					if (scope.token === token) scope.token = undefined;
					note(
						ctx,
						[
							`store: ${cli.dir}/store.json`,
							`session: ${label}`,
							"state: locked",
							`ai-vault: ${describe(error)}`,
						].join("\n"),
						"warning",
					);
					setStatus(ctx, scope);
				}
				return;
			}
			case "ente-key": {
				// Ente's unattended key: generated by `ente vault key generate`.
				// Saved sealed, so `ente.unlock = never | time` can use it.
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				const key = await promptSecret(dialogs(ctx), tr("ai-vault · Ente key", "ai-vault · Ente 密钥"), tr("the key printed by ente vault key generate", "ente vault key generate 输出的密钥"), auth.signal);
				if (!key) {
					note(ctx, tr("cancelled", "已取消"), "warning");
					return;
				}
				try {
					const args = ["ente-session", "put", ...tokenArgs(auth)];
					await cli.run(args, { stdin: key, ...callOpts(auth) });
					note(ctx, tr("saved (sealed). You can now set /vault settings ente.unlock never", "已保存（封存）。现在可以设置 /vault settings ente.unlock never"));
				} catch (error) {
					note(ctx, `ai-vault: ${describe(error)}`, "error");
				}
				return;
			}
			case "confirm": {
				// /vault confirm            show
				// /vault confirm off|on     turn the per-read window off (asks the master password) / on
				const [arg] = rest;
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				if (!arg) {
					try {
						const current = await cli.json<Settings>(["settings", ...tokenArgs(auth)], callOpts(auth));
						note(ctx, `vault.confirm: ${current.vault.confirm}${current.vault.confirm ? tr("  (a window per read while unlocked)", "  （解锁后每次读取弹确认窗）") : tr("  (the unlock is the approval; reads are audited)", "  （解锁即授权；读取仍记审计）")}`);
					} catch (error) {
						note(ctx, `ai-vault: ${describe(error)}`, "error");
					}
					return;
				}
				const value = arg.toLowerCase();
				if (!["off", "on", "false", "true"].includes(value)) {
					note(ctx, tr("usage: /vault confirm [off|on]", "用法: /vault confirm [off|on]"), "warning");
					return;
				}
				const turnOff = value === "off" || value === "false";
				try {
					const run = await cli.withPassword(["settings", "vault.confirm", turnOff ? "false" : "true", ...tokenArgs(auth)], () =>
						promptSecret(dialogs(ctx), tr("ai-vault · master password", "ai-vault · 主密码"), tr("turn off the per-read confirmation", "关闭每次读取的确认窗"), auth.signal, undefined, { reveal: true }),
					callOpts(auth));
					const updated = JSON.parse(run.stdout) as Settings;
					note(
						ctx,
						updated.vault.confirm
							? tr("vault.confirm is on: every read opens a confirm window.", "vault.confirm 已开：每次读取弹确认窗。")
							: tr(
									"vault.confirm is off: while a session is unlocked, reads return without a window. Each read is still written to the audit log. Turning it back on: /vault confirm on",
									"vault.confirm 已关：会话解锁期间读取不再弹窗。每次读取仍写审计。重新打开：/vault confirm on",
								),
					);
				} catch (error) {
					note(ctx, `ai-vault: ${error instanceof CliError && error.denied ? tr("cancelled", "已取消") : describe(error)}`, "warning");
				}
				return;
			}
			case "settings": {
				const [key, ...valueParts] = rest;
				const value = valueParts.join(" ").trim();
				// Reading the settings means opening the store: in `every` mode
				// that is a password for this call, asked here.
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				try {
					if (!key) {
						note(ctx, settingsText(await cli.json<Settings>(["settings", ...tokenArgs(auth)], callOpts(auth))));
						return;
					}
					if (!value) {
						const one = await cli.json<{ key: string; value: string }>(["settings", key, ...tokenArgs(auth)], callOpts(auth));
						note(ctx, `${one.key}: ${one.value}`);
						return;
					}
					// `vault.unlock` opens its own password window (or answers
					// needs-ui); the other keys do not prompt at all.
					const run = await cli.withPassword(["settings", key, value, ...tokenArgs(auth)], () =>
						promptSecret(dialogs(ctx), tr("ai-vault · master password", "ai-vault · 主密码"), tr("changing the unlock policy needs verification", "改变解锁模式需要验证"), auth.signal, undefined, { reveal: true }),
					callOpts(auth));
					const updated = JSON.parse(run.stdout) as Settings;
					if (auth.current() && ["vault.unlock", "vault.mode", "unlock", "mode", "vault.hours", "hours", "vault.confirm", "confirm"].includes(key.trim().toLowerCase())) {
						await lockNow(scope);
						setStatus(ctx, scope);
					}
					note(ctx, settingsText(updated));
				} catch (error) {
					note(ctx, `ai-vault: ${error instanceof CliError && error.denied ? tr("cancelled", "已取消") : describe(error)}`, "warning");
				}
				return;
			}
			case "mode": {
				const [sub, hoursArg] = rest;
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				if (!sub || sub === "get" || sub === "status") {
					try {
						const current = await cli.json<{ mode: string; hours: number; auto: boolean }>(["mode", ...tokenArgs(auth)], callOpts(auth));
						note(
							ctx,
							[
								`mode: ${current.mode}`,
								tr(`hours: ${current.hours}(time mode)`, `hours: ${current.hours}（time 模式用）`),
								`machine-wide session: ${current.auto ? tr("yes (no password)", "yes（免密）") : "no"}`,
								"",
								tr("/vault mode every|time|never [hours]   switch unlock policy", "/vault mode every|time|never [小时]   切换解锁模式"),
							].join("\n"),
						);
					} catch (error) {
						note(ctx, `ai-vault: ${describe(error)}`, "error");
					}
					return;
				}
				if (!["every", "time", "never", "no-password", "every-time", "session"].includes(sub)) {
					note(ctx, tr("usage: /vault mode [every|time|never] [hours]", "用法: /vault mode [every|time|never] [小时]"), "warning");
					return;
				}
				const args = ["mode", "set", sub, ...tokenArgs(auth)];
				if (hoursArg) args.push("--hours", hoursArg);
				try {
					const run = await cli.withPassword(args, () => promptSecret(dialogs(ctx), tr("ai-vault · master password", "ai-vault · 主密码"), tr("switch the unlock policy", "切换解锁模式"), auth.signal, undefined, { reveal: true }), callOpts(auth));
					const result = JSON.parse(run.stdout) as { mode: UnlockModeName; hours: number };
					if (auth.current()) await lockNow(scope);
					setStatus(ctx, scope);
					const how =
						result.mode === "never"
							? tr("no password from now on (the key is on disk: anything that can read your files can read every password in the store)", "以后免密（密钥已写盘，任何能读你文件的程序都能读到库里的密码）")
							: result.mode === "every"
								? tr("the password is required on every call; previous tokens are invalid", "以后每次调用都要密码；旧令牌均已失效")
								: tr(`the password is asked again every ${result.hours} hours from now on`, `以后每 ${result.hours} 小时要一次密码`);
					note(ctx, `mode → ${result.mode}，${how}`);
				} catch (error) {
					note(ctx, `ai-vault: ${error instanceof CliError && error.denied ? tr("cancelled", "已取消") : describe(error)}`, "warning");
				}
				return;
			}
			case "list": {
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				try {
					const result = await cli.json<ListResult>(["list", ...tokenArgs(auth)], callOpts(auth));
					scope.items = result.count;
					const rows = result.items.map((i) => `${i.name}\t${i.username ?? ""}\t${i.uris[0] ?? ""}`);
					note(ctx, rows.join("\n") || "(empty)");
				} catch (error) {
					note(ctx, `ai-vault: ${describe(error)}`, "warning");
				}
				return;
			}
			case "add": {
				// /vault add [type:]name [field=value ...] [field] — a bare
				// `field` is typed in a dialog. /vault add card:Visa brand=Visa code
				const [first, ...pairs] = rest;
				let type: ItemType | undefined;
				let name = first ?? "";
				const m = /^([a-z]+):(.+)$/.exec(first ?? "");
				if (m) {
					const parsed = parseItemType(m[1]);
					if (parsed) {
						type = parsed;
						name = m[2] ?? name;
					}
				}
				const fields: Record<string, string | undefined> = {};
				let notes: string | undefined;
				for (const pair of pairs) {
					const eq = pair.indexOf("=");
					const key = eq < 0 ? pair : pair.slice(0, eq);
					const value = eq < 0 ? "" : pair.slice(eq + 1);
					if (!key) continue;
					if (key === "notes" || key === "note") notes = value;
					else fields[key] = value === "" ? undefined : value;
				}
				const text = await saveLocalEntry(scope, ctx, { name: name.trim() || undefined, type, fields, notes });
				note(ctx, text, text.startsWith("saved ") ? "info" : "warning");
				return;
			}
			case "remove": {
				const name = rest.join(" ");
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				if (!name) {
					note(ctx, tr("usage: /vault remove <name>", "用法: /vault remove <名称>"), "warning");
					return;
				}
				const args = ["remove", name, ...tokenArgs(auth)];
				try {
					const result = await cli.json<RemovingResult>(args, callOpts(auth));
					if (result.removed) scope.items = Math.max(0, scope.items - 1);
					setStatus(ctx, scope);
					note(ctx, result.removed ? "removed" : "not found", result.removed ? "info" : "warning");
				} catch (error) {
					if (!(error instanceof CliError) || error.needsUi !== "confirm") {
						note(ctx, `ai-vault: ${describe(error)}`, error instanceof CliError && error.denied ? "warning" : "error");
						return;
					}
					const sure = await confirmWindow(dialogs(ctx), tr("ai-vault · delete entry", "ai-vault · 删除条目"), tr(`Delete "${forDialog(name)}"? This cannot be undone.`, `删除「${forDialog(name)}」？删除后无法恢复。`), auth.signal);
					if (!sure) return;
					try {
						const result = await cli.json<RemovingResult>([...args, "--yes"], callOpts(auth));
						if (result.removed) scope.items = Math.max(0, scope.items - 1);
						setStatus(ctx, scope);
						note(ctx, result.removed ? "removed" : "not found", result.removed ? "info" : "warning");
					} catch (inner) {
						note(ctx, `ai-vault: ${describe(inner)}`, "error");
					}
				}
				return;
			}
			case "grant": {
				const last = rest.at(-1) ?? "";
				// A single numeric token is the entry name ("/vault grant 123");
				// minutes are only read when a name comes before them.
				const minutes = rest.length > 1 && /^\d+$/.test(last) ? rest.pop() : undefined;
				const name = rest.join(" ");
				const auth = name ? await ensureUnlocked(scope, ctx) : undefined;
				if (!auth) {
					note(ctx, tr("unlock first; usage: /vault grant <name> [minutes] (quote names with spaces)", "先解锁；用法: /vault grant <名称> [分钟]（带空格的名称加引号）"), "warning");
					return;
				}
				const args = ["grant", name, ...tokenArgs(auth)];
				if (minutes) args.push("--minutes", minutes);
				try {
					// A standing grant costs the master password, like a mode change.
					const run = await cli.withPassword(args, () =>
						promptSecret(dialogs(ctx), tr("ai-vault · grant read", "ai-vault · 授权读取"), tr("master password (lets this entry be read without confirmation for N minutes)", "主密码（给这条条目 N 分钟免确认）"), auth.signal, undefined, { reveal: true }),
						callOpts(auth));
					const result = JSON.parse(run.stdout) as { name: string; minutes: number };
					setStatus(ctx, scope, "·granted");
					note(ctx, `granted "${result.name}" for ${result.minutes}m`);
				} catch (error) {
					note(ctx, `ai-vault: ${describe(error)}`, "warning");
				}
				return;
			}
			case "revoke": {
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				const target = rest[0] === "all" ? "all" : rest.join(" ").trim();
				const args = ["revoke", ...tokenArgs(auth)];
				if (target === "all") args.push("--all");
				else if (target) args.push(target);
				else {
					note(ctx, tr("usage: /vault revoke <name|all>", "用法: /vault revoke <名称|all>"), "warning");
					return;
				}
				try {
					await cli.json(args, callOpts(auth));
					setStatus(ctx, scope);
					note(ctx, "revoked");
				} catch (error) {
					note(ctx, `ai-vault: ${describe(error)}`, "warning");
				}
				return;
			}
			case "audit": {
				const asked = Number(rest[0] ?? 30);
				const n = Number.isFinite(asked) && asked > 0 ? Math.min(Math.trunc(asked), 1000) : 30;
				try {
					const result = await cli.json<AuditResult>(["audit", String(n)]);
					const rows = result.entries.map(
						(e) => `${e.ts} ${e.session} ${e.event}${e.item ? ` ${e.item}` : ""}${e.reason ? ` (${e.reason})` : ""}`,
					);
					note(ctx, rows.join("\n") || "(no entries)");
				} catch (error) {
					note(ctx, `ai-vault: ${describe(error)}`, "error");
				}
				return;
			}
			case "import": {
				const path = rest.join(" ");
				if (!path) {
					note(ctx, tr("usage: /vault import <bitwarden-export.json>", "用法: /vault import <bitwarden-export.json>"), "warning");
					return;
				}
				const auth = await ensureUnlocked(scope, ctx);
				if (!auth) return;
				const args = ["import", path, ...tokenArgs(auth)];
				try {
					const result = await cli.json<SaveResult>(args, callOpts(auth));
					scope.items += result.count;
					setStatus(ctx, scope);
					note(ctx, `imported ${result.count} login items`);
				} catch (error) {
					if (!(error instanceof CliError) || error.needsUi !== "confirm") {
						note(ctx, `ai-vault: ${describe(error)}`, error instanceof CliError && error.denied ? "warning" : "error");
						return;
					}
					const sure = await confirmWindow(
						dialogs(ctx),
						tr("ai-vault · import from Bitwarden", "ai-vault · 从 Bitwarden 导入"),
						tr(`Import ${path} Bitwarden logins? Same-name entries are updated.`, `导入 ${path} 里的 Bitwarden 登录项？同名条目会被更新。`),
						auth.signal,
					);
					if (!sure) return;
					try {
						const result = await cli.json<SaveResult>([...args, "--yes"], callOpts(auth));
						scope.items += result.count;
						setStatus(ctx, scope);
						note(ctx, `imported ${result.count} login items`);
					} catch (inner) {
						note(ctx, `ai-vault: ${describe(inner)}`, "error");
					}
				}
				return;
			}
			case "import-bw": {
				const search = rest.join(" ").trim() || undefined;
				const result = await importBitwarden(scope, ctx, bw, search);
				note(ctx, result.text, result.ok ? "info" : "warning");
				return;
			}
			case "export": {
				// /vault export [--folder name] [search]
				const at = rest.indexOf("--folder");
				const folder = at >= 0 ? rest[at + 1] : undefined;
				if (at >= 0 && !folder) {
					note(ctx, tr("usage: /vault export [--folder name] [search]", "用法: /vault export [--folder 名称] [搜索词]"), "warning");
					return;
				}
				const search = rest.filter((word, i) => word !== "--folder" && rest[i - 1] !== "--folder").join(" ").trim() || undefined;
				const result = await exportToBitwarden(scope, ctx, bw, { search, folder });
				note(ctx, result.content.map((part) => part.text).join("\n"), result.details.ok ? "info" : "warning");
				return;
			}
			default: {
				note(ctx, `unknown subcommand "${sub}"\n${HELP}`, "warning");
			}
		}
	};
}

export default function aiVault(pi: ExtensionAPI): void {
	const omp = isOmpHost(pi);
	const scope: Scope = { epoch: 0, items: 0, cancel: new AbortController(), pending: new Set() };
	const bw = newBwState();
	pi.registerTool(vaultListTool(scope));
	pi.registerTool(vaultGetTool(scope, bw));
	pi.registerTool(vaultAddTool(scope));
	pi.registerTool(vaultImportTool(scope, bw));
	pi.registerTool(vaultExportTool(scope, bw));
	pi.registerTool(bwSaveTool(scope, bw));
	registerBitwarden(pi, bw, omp);
	// Ente Auth: the `ente` CLI keeps its own login; these tools only read codes.
	registerEnte(pi);
	pi.registerCommand("vault", {
		description: tr("local secret store + Bitwarden import (/vault help)", "本地密码库 + Bitwarden 导入（/vault help）"),
		handler: commandHandler(scope, bw),
	});
	// A transcript that starts fresh (/new, /fork) must not inherit this unlock
	// or its grants. A /resume keeps them: same process, same user.
	onSessionLeave(pi, omp, (reason) => {
		if (reason === "resume") return;
		return lockNow(scope);
	});
}

/** Exported for tests: the shared grant window. */
export const grantMs = GRANT_MS_DEFAULT;

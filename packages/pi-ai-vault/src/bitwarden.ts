/**
 * Bitwarden half of ai-vault — deliver vault secrets to processes, not to the LLM.
 *
 * Security model
 * ==============
 * - Explicit /bw unlock can use the designated local login under vault policy.
 *   Otherwise the user types the password in a dialog (prompt.ts). Only the
 *   unlock child receives it via an env var, never argv. The CLI seals
 *   the session key for reuse across bindings under the configured policy.
 *   BW_SESSION is passed only to bw, never to bash, logs or tool results.
 * - Each binding owns its in-memory copy, cache and injected variables.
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
 *   `bw lock` is global, so it runs only on explicit /bw lock when no
 *   other binding in this process holds a key.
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

import { copyToClipboard, dropClipboard } from "@xiaolikt/ai-vault-sdk/clipboard";
import { constants as fsConstants, promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { ExtensionAPI, ExtensionContext, ToolDefinition, ToolResultEventResult } from "@earendil-works/pi-coding-agent";
import { createBashTool } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import {
	approveItem,
	extensionConfig,
	auditEvent,
	bwStatus,
	deleteBitwardenItem,
	unlockBitwardenCli,
	FIELD_RE,
	searchItems,
	runBitwardenCommand,
	lock as lockBitwardenCore,
	normalizeEnvName,
	OUTPUT_CAP,
	rememberScrubValue,
	scrubValues,
	secretOf,
	tail,
	touchActivity,
	type BitwardenDeleteResult,
	type BwHost,
	type BwState,
} from "@xiaolikt/ai-vault-sdk/bw-core";
import { onSessionLeave, sessionLabel, withTier } from "./host.js";
import { confirmWindow, hasDisplay, promptSecret } from "@xiaolikt/ai-vault-sdk/prompt";
import type { Scope } from "@xiaolikt/ai-vault-sdk/session";
import { tr } from "@xiaolikt/ai-vault-sdk/i18n";
import { scrubDeep, scrubText } from "@xiaolikt/ai-vault-sdk/scrub";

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
		warn: (message) => ctx?.ui.notify(message, "warning"),
		confirm: (title, message, signal) => confirmWindow(ctx, title, message, signal),
		sessionLabel: sessionLabel(ctx),
		setInterval: (tick, ms) => {
			// A timer made through omp's context is cleared for us on session_shutdown.
			const host = ctx as { setInterval?: (callback: () => void, ms?: number) => NodeJS.Timeout } | undefined;
			const timer = host?.setInterval ? host.setInterval(tick, ms) : setInterval(tick, ms);
			return {
				clear: () => "clear" in timer && typeof timer.clear === "function" ? timer.clear() : clearInterval(timer),
				unref: () => timer.unref?.(),
			};
		},
		onLock: async () => {
			safeStatus(ctx, undefined);
			await dropClipboard();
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
	sync: Type.Optional(Type.Boolean({ description: "Sync with the server before listing. Retry with sync=true if an expected item is missing." })),
	search: Type.Optional(Type.String({ description: "Substring filter on name, username, any URI, SSH fingerprint, or type (e.g. sshKey)" })),
	offset: Type.Optional(Type.Number({ description: "Rows to skip (default 0)" })),
	limit: Type.Optional(Type.Number({ description: "Rows to return (default 60, max 200)" })),
});
const executionField = Type.Optional(Type.String({
	description: "password (default) | privateKey (SSH) | totp | code | notes | field:<customFieldName>",
}));
const bwInjectParams = Type.Object({
	...itemField,
	field: executionField,
	env: Type.String({ description: "Env var name for bash commands, e.g. MYAPP_TOKEN" }),
});
const bwRunParams = Type.Object({
	...itemField,
	field: executionField,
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
export function registerBitwarden(pi: ExtensionAPI, st: BwState, ompHost: boolean, scope: Scope): void {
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
			"Search matches item name, username, any URI, SSH fingerprint, or type (sshKey for SSH keys). Paginated with offset/limit. " +
			`First use in a session prompts for the Bitwarden master password (unlock). Use it to find item names/ids before ${delivery} or vault_import. ` +
			"Reads the CLI copy. Retry missing items with sync=true in the same session; vault_list is the separate local ai-vault store.",
		promptSnippet: "List Bitwarden items (no secrets)",
		promptGuidelines: [
			`Use bw_list to find Bitwarden item names/ids, then ${delivery} to pass a credential to a command.`,
		],
		parameters: bwListParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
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
			const items = await searchItems(st, bitwardenHost(ctx), params, signal);
			const query = params.search?.trim();
			const page = items.slice(offset, offset + limit);
			const lines = page.map(
				(i) => `${i.name || "?"} | user: ${i.username || "-"} | type: ${i.type}${i.fingerprint ? " | fingerprint: " + i.fingerprint : ""} | uri: ${i.uri || "-"} | id: ${i.id}`,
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
				"Prefer this over bw_reveal. field: 'password' (default) | 'privateKey' (SSH key, LF terminated) | 'totp' (seed) | 'code' (rotating TOTP code) | 'notes' | 'field:<customFieldName>'.",
			promptSnippet: "Pass a Bitwarden secret to bash via env var (value hidden from model)",
			promptGuidelines: [
				"Use bw_inject when a bash command needs a Bitwarden credential; never ask the user to paste secrets into chat.",
				"To fill a browser login with agent-browser: bw_inject the secret, then run agent-browser fill @ref \"$VAR\" — the value stays out of the conversation.",
				"For repeated browser logins, import once with: printenv $VAR | agent-browser auth save <name> --username <user> --password-stdin — afterwards agent-browser auth login <name> needs no secret.",
			],
			parameters: bwInjectParams,
			async execute(_id, params, signal, _onUpdate, ctx) {
				const field = (params.field ?? "password").trim();
				if (field !== "privateKey" && !FIELD_RE.test(field)) {
					throw new Error(`Invalid field "${field}". Use password | privateKey | totp | code | notes | field:<name>.`);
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

				approved.assertCurrent();
				const { value, itemId, itemName } = await secretOf(approved.session, approved.item, field, signal);
				approved.assertCurrent();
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
			"field: 'password' (default) | 'privateKey' (SSH key, LF terminated) | 'totp' (seed) | 'code' (rotating TOTP) | 'notes' | 'field:<customFieldName>'.",
		promptSnippet: "Run one command with a Bitwarden secret in its env (value hidden)",
		promptGuidelines: [
			"Use bw_run for a command that needs a Bitwarden credential; reference it as $VAULT_SECRET. For SSH use field privateKey and pipe printf %s \"$VAULT_SECRET\" to ssh-add - without another bw unlock.",
			"Never print or echo the value; prefer piping it into the consumer (e.g. --password-stdin).",
		],
		parameters: bwRunParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			const cwd = params.cwd?.trim() || ctx.cwd || process.cwd();
			const r = await runBitwardenCommand(st, bitwardenHost(ctx), params, cwd, signal);
			if (!r) throw new Error("User declined the command.");
			const { itemName, field, envName } = r;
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
			approved.assertCurrent();
			const { value, itemName } = await secretOf(approved.session, approved.item, field, signal);
			approved.assertCurrent();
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
			approved.assertCurrent();
			const { value, itemName } = await secretOf(approved.session, approved.item, field, signal);
			approved.assertCurrent();
			await auditEvent("reveal", `allow item="${itemName}" field=${field}`, st.sessionLabel);
			approved.assertCurrent();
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
		if (scrubValues.size === 0 && event.toolName !== "bash") return undefined;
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
				try {
					await lockBitwardenCore(st, "user", bitwardenHost(ctx), { explicit: true });
				} catch {
					ctx.ui.notify(tr("Local state cleared. Bitwarden lock incomplete. Retry /bw lock and check /bw status.",
						"已清除当前会话的内存数据，但 Bitwarden 锁定未完成。请重试 /bw lock 并检查 /bw status。"), "error");
					return;
				}
				ctx.ui.notify("Bitwarden: locked (session key, its sealed copy + injected env dropped)", "info");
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
					await unlockBitwardenCli(st, bitwardenHost(ctx), scope, ctx);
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

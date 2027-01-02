import { CliError } from "./cli.js";
import { tr } from "./i18n.js";
import { confirmWindow, forDialog, promptSecret, type PromptHost } from "./prompt.js";
import { callOpts, tokenArgs } from "./session.js";
import { settingsCli, type Settings, type SettingsAuth } from "./settings.js";
import type { ItemSummary } from "./types.js";

interface AuditEntry {
	ts: string;
	session: string;
	event: string;
	item?: string;
	reason?: string;
}

export async function listLocalEntries(auth: SettingsAuth, signal?: AbortSignal) {
	const result = await settingsCli().json<{ count?: number; items?: ItemSummary[] }>(
		["list", ...tokenArgs(auth)], callOpts(auth, signal),
	);
	const items = result.items ?? [];
	return { items, count: result.count ?? items.length };
}

export async function readAudit(limit: number, signal?: AbortSignal) {
	// The audit log is independent of the store. Never send credentials to this command.
	const result = await settingsCli().json<{ entries: AuditEntry[] }>(["audit", String(limit)], { signal });
	return result.entries ?? [];
}

export async function removeLocalEntry(auth: SettingsAuth, name: string, dialogs: PromptHost) {
	const args = ["remove", name, ...tokenArgs(auth)];
	const remove = async () => (await settingsCli().json<{ removed: boolean }>(args, callOpts(auth))).removed;
	try {
		return await remove();
	} catch (error) {
		if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
	}
	const allowed = await confirmWindow(dialogs, tr("ai-vault · delete entry", "ai-vault · 删除条目"),
		tr(`Delete "${forDialog(name)}"? This cannot be undone.`, `删除「${forDialog(name)}」？删除后无法恢复。`), auth.signal);
	if (!allowed || !auth.current()) return;
	args.push("--yes");
	return remove();
}

export function getSetting(auth: SettingsAuth, key: string) {
	return settingsCli().json<{ ok: boolean; key: string; value: string }>(["settings", key, ...tokenArgs(auth)], callOpts(auth));
}

export async function setSetting(auth: SettingsAuth, key: string, value: string, dialogs: PromptHost, label: string) {
	const run = await settingsCli().withPassword(["settings", key, value, ...tokenArgs(auth)], () =>
		promptSecret(dialogs, tr("ai-vault · master password", "ai-vault · 主密码"), label, auth.signal, undefined, { reveal: true }),
		callOpts(auth));
	return JSON.parse(run.stdout) as Settings;
}

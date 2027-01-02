import { approvalFor, lookupBitwardenItem, type BwHost, type BwState } from "./bw-core.js";
import { CliError, EXIT } from "./cli.js";
import { tr } from "./i18n.js";
import { isSecretField } from "./import-map.js";
import { listLocalEntries } from "./local.js";
import { forDialog } from "./prompt.js";
import { callOpts, tokenArgs } from "./session.js";
import { settingsCli, type SettingsAuth } from "./settings.js";
import type { Draft } from "./types.js";

/**
 * Metadata of a Bitwarden draft without any secret value: what vault_get may
 * show. Passwords, TOTP seeds, keys, PINs, card numbers, note bodies (a secure
 * note *is* its body) and hidden custom fields are all left out.
 */
function draftMetadata(draft: Draft) {
	const fields: Record<string, string> = {};
	if (draft.username) fields.username = draft.username;
	if (draft.type !== "login" && draft.data) {
		for (const [key, value] of Object.entries(draft.data)) {
			if (key === "password" || isSecretField(draft.type, key)) continue;
			if (typeof value === "string" && value.length > 0) fields[key] = value;
		}
	}
	for (const field of draft.fields ?? []) {
		if (field.type !== 1 && field.name && field.value) fields[field.name] = field.value;
	}
	return {
		name: draft.name,
		type: draft.type,
		username: draft.username ?? null,
		uris: draft.uris ?? [],
		fields,
		hasNotes: !!(draft.notes && draft.notes.length > 0),
	};
}

export async function entryMetadata(auth: SettingsAuth, bw: BwState, host: BwHost, name: string, reason?: string) {
	const check = () => {
		if (!auth.current()) throw new CliError(EXIT.denied, undefined, tr("cancelled: vault session changed", "已取消：密码库会话已更改"), "");
	};
	const { items } = await listLocalEntries(auth);
	check();
	const wanted = name.trim().toLowerCase();
	const local = items.find(item => item.name.toLowerCase() === wanted);
	if (local) return {
		metadata: { ...local, via: "local", note: "Secrets are withheld; use vault_run to use this entry's secret." },
		imported: 0,
	};

	const names = items.map(item => item.name);
	const missing = `no such entry: "${name}". available: ${names.length ? names.join(", ") : "(empty)"}`;
	let hit;
	try {
		hit = await lookupBitwardenItem(bw, host, name, auth.signal, auth);
	} catch (error) {
		check();
		throw new Error(`${missing} — the Bitwarden lookup failed: ${error instanceof Error ? error.message : String(error)}`);
	}
	check();
	if (!hit) throw new Error(`${missing} — not in Bitwarden either${reason ? ` (reason: ${reason})` : ""}`);
	const { draft } = hit;
	const metadata = draftMetadata(draft);
	const policy = await approvalFor("fallback", host.sessionLabel, auth.signal, undefined, auth);
	check();
	const approved = policy === "allow" || (policy !== "metadata" && await host.confirm(
		tr("pi-ai-vault · import into ai-vault", "pi-ai-vault · 导入到 ai-vault"),
		tr(
			`Not in the local store as "${forDialog(name)}", but Bitwarden has:\n${forDialog(hit.label)}\n\nWrite "${forDialog(draft.name)}" into ai-vault?\n\nAllow → vault_run can use it from the local store from now on\nDeny → nothing is written; use bw_run to use the Bitwarden entry`,
			`本地库没有「${forDialog(name)}」，Bitwarden 里有：\n${forDialog(hit.label)}\n\n把「${forDialog(draft.name)}」写进 ai-vault 吗？\n\n允许 → 以后可以用 vault_run 从本地库使用\n拒绝 → 不写入；用 bw_run 使用 Bitwarden 里的这一条`,
		),
		auth.signal,
	));
	check();
	if (!approved) return {
		metadata: { ...metadata, via: "bitwarden-meta", note: "Secrets are withheld; use bw_run to use this Bitwarden entry without showing it." },
		imported: 0,
	};
	let saved;
	try {
		saved = await settingsCli().json<{ count: number }>(["save", "--yes", ...tokenArgs(auth)], {
			stdin: JSON.stringify([draft]), ...callOpts(auth),
		});
	} catch (error) {
		check();
		throw new Error(`found "${draft.name}" in Bitwarden but could not import it: ${error instanceof Error ? error.message : String(error)}`);
	}
	check();
	return {
		metadata: { ...metadata, via: "imported-from-bitwarden", note: "Imported into ai-vault. Secrets are withheld; use vault_run to use it." },
		imported: saved.count,
	};
}

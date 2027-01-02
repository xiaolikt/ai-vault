import { queryBitwarden, pullBitwardenItems, approvalFor, auditEvent, findBitwardenFolder, saveLocalItemToBitwarden,
	type BitwardenSaveResult, type BwState, type BwHost } from "./bw-core.js";
import { CliError, EXIT, unsupported } from "./cli.js";
import { tr } from "./i18n.js";
import { forDialog } from "./prompt.js";
import { settingsCli, type SettingsAuth } from "./settings.js";
import { callOpts, tokenArgs } from "./session.js";
import type { ItemSummary, VaultItem } from "./types.js";

type SaveMode = BitwardenSaveResult["mode"];

/** One local entry and what happened to it in Bitwarden. */
export interface ExportLine {
	name: string;
	mode?: SaveMode;
	relinked?: boolean;
	savedName?: string;
	id?: string;
	/** Bitwarden has the item, but the local entry could not be pointed at it. */
	warning?: string;
	error?: string;
}

export interface ExportDetails {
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

export interface ExportRequest {
	/** These local entries, by exact name. */
	names?: string[];
	/** Every local entry whose name, username, or URI contains this text. */
	search?: string;
	folder?: string;
}

async function link(auth: SettingsAuth, item: VaultItem, bitwardenId: string): Promise<void> {
	const cli = settingsCli();
	const opts = callOpts(auth);
	try {
		await cli.json(["link-bitwarden", "--yes", ...tokenArgs(auth)], {
			...opts, write: true, stdin: JSON.stringify({ id: item.id, updatedAt: item.updatedAt, bitwardenId }),
		});
	} catch (error) {
		if (!unsupported(error, "unrecognized subcommand", "link-bitwarden")) throw error;
		// CLI 0.25 has no atomic link operation. Check the revision again before saving.
		const { items } = await cli.json<{ items: ItemSummary[] }>(["list", ...tokenArgs(auth)], opts);
		if (!items.some(entry => entry.name === item.name && entry.updatedAt === item.updatedAt)) {
			throw new Error("local entry changed during export");
		}
		await cli.json(["save", "--yes", ...tokenArgs(auth)], {
			...opts, write: true, stdin: JSON.stringify([{ id: item.id, type: item.type, name: item.name, source: { kind: "bitwarden", id: bitwardenId } }]),
		});
	}
}

/** Only metadata is read before approval. Both single saves and batch exports use this path. */
export async function exportLocalEntries(
	auth: SettingsAuth, bw: BwState, host: BwHost, req: ExportRequest,
	signal?: AbortSignal, describe = (error: unknown) => error instanceof Error ? error.message : String(error),
): Promise<ExportDetails> {
	const cli = settingsCli();
	const epoch = bw.epoch;
	const assertCurrent = () => {
		if (!auth.current() || signal?.aborted || auth.signal?.aborted || epoch !== bw.epoch) {
			throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
		}
	};
	assertCurrent();
	const entries = (await cli.json<{ items?: ItemSummary[] }>(["list", ...tokenArgs(auth)], callOpts(auth, signal))).items ?? [];
	const byName = (name: string) => entries.find((entry) => entry.name.toLowerCase() === name.toLowerCase());
	let chosen: ItemSummary[];
	if (req.names) {
		const missing = req.names.find((name) => !byName(name));
		if (missing !== undefined) {
			const names = entries.map((entry) => entry.name).join(", ");
			throw new Error(`no such entry: "${missing}". available: ${names || "(empty)"}`);
		}
		chosen = req.names.map((name) => byName(name) as ItemSummary);
	} else {
		const query = (req.search ?? "").trim().toLowerCase();
		chosen = entries.filter(
			(entry) => !query || `${entry.name}\n${entry.username ?? ""}\n${(entry.uris ?? []).join("\n")}`.toLowerCase().includes(query),
		);
	}
	if (chosen.length === 0) throw new Error(tr(`no local entries match "${req.search}"`, `没有匹配「${req.search}」的本地条目`));

	const shown = chosen
		.slice(0, 15)
		.map((entry) => `• ${forDialog(entry.name, 80)}  (${entry.type})${entry.username ? `  user:${forDialog(entry.username, 60)}` : ""}`)
		.join("\n");
	const more = chosen.length > 15 ? tr(`\n… and ${chosen.length - 15} more`, `\n… 还有 ${chosen.length - 15} 条`) : "";
	const folder = req.folder?.trim();
	await approvalFor("export", host.sessionLabel, signal);
	assertCurrent();
	const allowed = await host.confirm(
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
	assertCurrent();
	const details: ExportDetails = { count: chosen.length, created: 0, updated: 0, unchanged: 0, failed: 0, items: [] };
	if (!allowed) {
		await auditEvent("bw.save", `deny items=${chosen.length}`, host.sessionLabel);
		return { ...details, denied: true };
	}
	const folderId = folder ? (await findBitwardenFolder(bw, host, folder, signal)).id : undefined;
	if (folderId) details.folderId = folderId;

	// A read the CLI wants confirmed is covered by the window above, which
	// named these entries. The answer is signed with the host secret, as for vault_run.
	const readFull = async (name: string): Promise<VaultItem> => {
		const base = ["get", name, ...tokenArgs(auth)];
		const opts = { ...callOpts(auth, signal), env: { AI_VAULT_NO_UI: "1" } };
		try {
			return await cli.json<VaultItem>(base, opts);
		} catch (error) {
			if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
			assertCurrent();
			const approval = cli.host.approve(auth.token ?? "", name, true);
			if (!approval) throw new Error("cannot relay the local read approval: no host secret for this session — run /vault unlock again");
			return await cli.json<VaultItem>([...base, "--answer-stdin", "--approval", approval], { stdin: "y\n", ...opts });
		}
	};

	for (const entry of chosen) {
		try {
			assertCurrent();
			const item = await readFull(entry.name);
			assertCurrent();
			if (item.name !== entry.name || item.type !== entry.type || item.updatedAt !== entry.updatedAt) {
				throw new Error("local entry changed after preview; retry the export");
			}
			const saved = await saveLocalItemToBitwarden(bw, host, item, auth.signal ?? signal, { folderId });
			const line: ExportLine = { name: entry.name, mode: saved.mode, id: saved.id, relinked: saved.relinked, savedName: saved.name };
			if (saved.mode === "created" || saved.relinked) {
				try {
					await link(auth, item, saved.id);
				} catch {
					line.warning = "Saved to Bitwarden. Local linking failed. Check the new item before retrying to avoid duplicates.";
				}
			}
			details.items.push(line);
			details[saved.mode]++;
		} catch (error) {
			await auditEvent("bw.save", `error item="${forDialog(entry.name, 60)}"`, host.sessionLabel);
			details.items.push({ name: entry.name, error: describe(error) });
			details.failed++;
		}
	}
	return details;
}

interface ImportResult {
	count: number;
	names: string[];
}

/** Native file import owns its dialog. Only relay a missing UI to the host. */
export async function importFile(auth: SettingsAuth, path: string, confirm: BwHost["confirm"], signal?: AbortSignal) {
	const file = path.trim();
	if (!file) throw new Error("a Bitwarden JSON export path is required");
	const cli = settingsCli();
	const args = ["import", file, ...tokenArgs(auth)];
	const opts = { ...callOpts(auth, signal), write: true };
	try {
		return await cli.json<ImportResult>(args, opts);
	} catch (error) {
		if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
	}
	const allowed = await confirm(
		tr("ai-vault · import from Bitwarden", "ai-vault · 从 Bitwarden 导入"),
		tr(
			`Import "${forDialog(file, 200)}" into the machine-wide encrypted store? Same-name entries are updated.`,
			`把「${forDialog(file, 200)}」导入全机共享的加密库？同名条目会被更新。`,
		), opts.signal,
	);
	if (!allowed) throw new CliError(EXIT.denied, undefined, "user denied the import", "");
	return cli.json<ImportResult>([...args, "--yes"], opts);
}

export async function importProviderEntries(
	auth: SettingsAuth, bw: BwState, host: BwHost, search?: string, signal?: AbortSignal,
): Promise<ImportResult> {
	const opts = callOpts(auth, signal);
	const meta = await queryBitwarden(bw, host, search, opts.signal, auth);
	if (!meta.length) throw new Error(search ? `no Bitwarden items match "${search}"` : "Bitwarden vault has no items");
	const epoch = bw.epoch;
	const assertCurrent = () => {
		if (!auth.current() || opts.signal?.aborted || epoch !== bw.epoch) {
			throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
		}
	};
	const shown = meta.slice(0, 15).map(item =>
		`• ${forDialog(item.name)} (${item.type})${item.username ? "  user:" + forDialog(item.username) : ""}${item.uri ? "  " + forDialog(item.uri) : ""}`
	).join("\n");
	const more = meta.length > 15 ? tr(`\n… and ${meta.length - 15} more`, `\n… 还有 ${meta.length - 15} 条`) : "";
	await approvalFor("import", host.sessionLabel, opts.signal);
	assertCurrent();
	const allowed = await host.confirm(
		tr("ai-vault · import from Bitwarden", "ai-vault · 从 Bitwarden 导入"),
		tr(
			`Import ${meta.length} Bitwarden entries into the local vault? Same-name entries are updated.\n\n${shown}${more}`,
			`将 ${meta.length} 条 Bitwarden 条目导入本地加密库？同名条目会被更新。\n\n${shown}${more}`,
		), opts.signal,
	);
	if (!allowed) throw new CliError(EXIT.denied, undefined, "user denied the Bitwarden import", "");
	assertCurrent();
	const drafts = await pullBitwardenItems(bw, host, search, opts.signal, auth, meta);
	assertCurrent();
	if (!drafts.length) throw new Error("nothing matched; nothing imported");
	return settingsCli().json<ImportResult>(["save", "--yes", ...tokenArgs(auth)], {
		...opts, stdin: JSON.stringify(drafts), write: true,
	});
}

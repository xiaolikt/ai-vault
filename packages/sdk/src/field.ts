import { CliError, EXIT } from "./cli.js";
import { ITEM_TYPES } from "./import-map.js";
import { confirmWindow, type PromptHost } from "./prompt.js";
import { callOpts, tokenArgs } from "./session.js";
import { settingsCli, type SettingsAuth } from "./settings.js";
import type { VaultItem } from "./types.js";

export const LOCAL_FIELD_RE = /^(password|notes|field:[\w.\- ]{1,64}|[A-Za-z][A-Za-z0-9_-]{0,63})$/;

/** One field of a local entry, by name. The value is never printed by the caller. */
function localSecretOf(item: VaultItem, field: string): string | undefined {
	const data = (item.data ?? {}) as Record<string, unknown>;
	const text = (value: unknown): string | undefined => (typeof value === "string" && value.length > 0 ? value : undefined);
	if (field === "password") {
		return text(item.password) ?? text(data.password) ?? text(data[ITEM_TYPES[item.type]?.primary ?? ""]);
	}
	if (field === "notes") return text(item.notes);
	if (field.startsWith("field:")) {
		const name = field.slice(6);
		return text(item.fields?.find((f) => f.name === name)?.value);
	}
	return text(data[field]);
}

export interface LocalSecretRead {
	name: string;
	field: string;
	reason?: string;
	/** Confirmation window the host shows when the CLI asks the host to confirm the read. */
	confirm: { title: string; message: string };
}

/** Keep the approved field in memory for an authorized sink. Never return it as a tool result. */
export async function readLocalField(auth: SettingsAuth, read: LocalSecretRead, dialogs: PromptHost,
	signal?: AbortSignal, onGranted?: () => void) {
	if (!LOCAL_FIELD_RE.test(read.field)) throw new Error("Invalid local field.");
	const cli = settingsCli();
	const base = ["get", read.name, ...(read.reason ? ["--reason", read.reason] : []), ...tokenArgs(auth), "--json"];
	const runRead = async (extra: string[] = [], stdin?: string): Promise<string> => {
		// AI_VAULT_NO_UI: the confirmation is the host's window, with this
		// caller's wording; the CLI's own window says the value enters the conversation.
		const run = await cli.run([...base, ...extra], {
			...callOpts(auth, signal),
			...(stdin !== undefined ? { stdin } : {}),
			env: { AI_VAULT_NO_UI: "1" },
		});
		if (!auth.current()) throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
		return run.stdout;
	};
	let stdout: string;
	try {
		stdout = await runRead();
	} catch (error) {
		if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
		const allowed = await confirmWindow(dialogs, read.confirm.title, read.confirm.message, auth.signal);
		if (!auth.current()) throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
		// Relaying is our privilege as the host: sign the answer under the
		// host secret so the CLI can tell us from the model's own bash.
		const token = auth.token ?? "";
		const approval = cli.host.approve(token, read.name, allowed);
		if (!approval) throw new Error("cannot relay an approval: no host secret for this session — run /vault unlock again");
		stdout = await runRead(["--answer-stdin", "--approval", approval], allowed ? "y\n" : "n\n");
		onGranted?.();
	}
	let item: VaultItem;
	try {
		item = JSON.parse(stdout) as VaultItem;
	} catch {
		throw new Error("ai-vault returned an unreadable entry");
	}
	const itemName = item.name ?? read.name;
	const value = localSecretOf(item, read.field);
	if (!value) throw new Error(`Field "${read.field}" is empty or missing on item "${itemName}".`);
	return { auth, itemName, value, uris: item.uris ?? [] };
}

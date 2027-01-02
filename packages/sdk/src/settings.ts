/**
 * Machine-wide settings, owned by the CLI (`ai-vault settings`), read here.
 *
 * The vault decides when to ask for its password; the Bitwarden side decides
 * separately whether its `bw` session key may live on disk, and whether a hit
 * may be imported into the vault without a window.
 */
import { unsupported, VaultCli } from "./cli.js";

export type UnlockModeName = "never" | "time";
export type ImportPolicy = "ask" | "always" | "never";

interface WriteSettings {
	confirmCreate?: boolean;
	confirmEdit?: boolean;
}

export interface Settings {
	vault: WriteSettings & { unlock: "never" | "time" | "every"; hours: number; confirm: boolean; auto: boolean };
	bitwarden: WriteSettings & {
		allowIds?: string[];
		unlock: UnlockModeName;
		hours: number;
		import: ImportPolicy;
		/** Ask before each direct Bitwarden secret use; reveal always asks. */
		confirm: boolean;
		persisted: boolean;
		expiresAt: number | null;
	};
	/** Ente's ENTE_CLI_VAULT_KEY: time expires the sealed key; never keeps it. */
	ente: { unlock: UnlockModeName; hours: number; confirm: boolean; persisted: boolean; expiresAt: number | null };
	/** The extension's own knobs, kept in the store so every host agrees. */
	extension: {
		autoLockMinutes: number;
		keepOnResume: boolean;
		clipboardClearSeconds: number;
		allowReveal: boolean;
		maxInjectedEnv: number;
	};
}

export const DEFAULT_SETTINGS: Settings = {
	vault: { unlock: "time", hours: 4, confirm: false, auto: false },
	bitwarden: { unlock: "time", hours: 8, import: "never", confirm: true, persisted: false, expiresAt: null },
	ente: { unlock: "time", hours: 8, confirm: true, persisted: false, expiresAt: null },
	extension: { autoLockMinutes: 0, keepOnResume: true, clipboardClearSeconds: 30, allowReveal: false, maxInjectedEnv: 12 },
};

export type ApprovalAction = "fill" | "run" | "inject" | "clipboard" | "reveal" | "delete" | "create" | "edit" | "fallback" | "ente.code" | "import" | "export";
type Decision = { effect: "ask" | "allow" | "metadata"; rule: string };

export async function approvalDecision(action: ApprovalAction, signal?: AbortSignal, itemId?: string, auth?: SettingsAuth): Promise<Decision> {
	const mandatory = action === "reveal" || action === "delete" || action === "import" || action === "export";
	const unavailable: Decision = mandatory
		? { effect: "ask", rule: "mandatory" }
		: { effect: action === "fallback" ? "metadata" : "ask", rule: "settings-unavailable" };
	try {
		const result = await settingsCli().json<Decision>(
			["approval", action, ...(itemId ? ["--item-id", itemId] : []), ...(auth?.token ? ["--token", auth.token] : [])],
			{ signal: auth?.signal ?? signal, password: auth?.password, current: auth?.current },
		);
		if (mandatory || !result || !["allow", "ask", "metadata"].includes(result.effect)
			|| (result.effect === "metadata" && action !== "fallback")
			|| typeof result.rule !== "string" || !/^[a-zA-Z0-9.=]+$/.test(result.rule)) return unavailable;
		return result;
	} catch (error) {
		if (mandatory || !unsupported(error, "unrecognized subcommand", "approval")) return unavailable;
	}

	// Only older CLIs need the complete settings document. Never retry a denied
	// or failed native decision using a second snapshot.
	const settings = await getSettingsSafe(signal, auth);
	if (settings === DEFAULT_SETTINGS) return unavailable;
	const bw = settings.bitwarden;
	switch (action) {
		case "fallback":
			if (bw.import === "always") return { effect: "allow", rule: "bitwarden.import=always" };
			if (bw.import === "ask") return { effect: "ask", rule: "bitwarden.import=ask" };
			return { effect: "metadata", rule: "bitwarden.import=never" };
		case "ente.code":
			return { effect: settings.ente.confirm === false ? "allow" : "ask", rule: "ente.confirm" };
		case "create":
			return { effect: bw.confirmCreate === false ? "allow" : "ask", rule: "bitwarden.confirmCreate" };
		case "edit":
			return { effect: bw.confirmEdit === false ? "allow" : "ask", rule: "bitwarden.confirmEdit" };
		case "fill":
		case "run":
		case "inject":
		case "clipboard":
			if (bw.confirm === false) return { effect: "allow", rule: "bitwarden.confirm" };
			if (itemId && Array.isArray(bw.allowIds) && bw.allowIds.includes(itemId.toLowerCase())) {
				return { effect: "allow", rule: "bitwarden.allowIds" };
			}
			return { effect: "ask", rule: "bitwarden.confirm" };
	}
}

/**
 * One CLI client for the whole extension. It carries the one `HostSecret`
 * every call must be signed under: a second instance would have its own
 * (empty) secret, and a call made through it would fail the session file's
 * HMAC and get it deleted — locking the binding out. Keep this the same
 * object the tools use.
 */
let cli: VaultCli | undefined;

export function settingsCli(): VaultCli {
	return (cli ??= new VaultCli());
}

export interface SettingsAuth {
	token?: string;
	password?: string;
	signal?: AbortSignal;
	current: () => boolean;
}

/** Read current policy, without retaining the caller's credentials or the result. */
export async function getSettings(signal?: AbortSignal, auth?: SettingsAuth): Promise<Settings> {
	return settingsCli().json<Settings>(
		["settings", ...(auth?.token ? ["--token", auth.token] : [])],
		{ signal: auth?.signal ?? signal, password: auth?.password, current: auth?.current },
	);
}

/** For paths that must keep working when the CLI is missing: defaults instead. */
export async function getSettingsSafe(signal?: AbortSignal, auth?: SettingsAuth): Promise<Settings> {
	try {
		return await getSettings(signal, auth);
	} catch {
		return DEFAULT_SETTINGS;
	}
}

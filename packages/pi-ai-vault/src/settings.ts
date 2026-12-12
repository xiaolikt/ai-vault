/**
 * Machine-wide settings, owned by the CLI (`ai-vault settings`), read here.
 *
 * The vault decides when to ask for its password; the Bitwarden side decides
 * separately whether its `bw` session key may live on disk, and whether a hit
 * may be imported into the vault without a window.
 */
import { VaultCli } from "./cli.js";

export type UnlockModeName = "never" | "time";
export type ImportPolicy = "ask" | "always" | "never";

export interface Settings {
	vault: { unlock: "never" | "time" | "every"; hours: number; confirm: boolean; auto: boolean };
	bitwarden: {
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
	bitwarden: { unlock: "time", hours: 8, import: "ask", confirm: true, persisted: false, expiresAt: null },
	ente: { unlock: "time", hours: 8, confirm: true, persisted: false, expiresAt: null },
	extension: { autoLockMinutes: 0, keepOnResume: true, clipboardClearSeconds: 30, allowReveal: false, maxInjectedEnv: 12 },
};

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

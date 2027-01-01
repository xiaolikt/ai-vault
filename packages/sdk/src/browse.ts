import { CliError, EXIT } from "./cli.js";
import { readLocalField } from "./field.js";
import { tr } from "./i18n.js";
import { forDialog, type PromptHost } from "./prompt.js";
import type { SettingsAuth } from "./settings.js";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { approveItem, auditEvent, exec, getItemById, rememberScrubValue, type BwHost, type BwState } from "./bw-core.js";
import { launchOf, type CliLaunch } from "./cli.js";

export interface BrowseTarget {
	tab: number;
	ref: string;
	origin: string;
}

/** Do not search PATH: /usr/bin/browse can be an unrelated desktop URL opener. */
export function browseLaunch(): CliLaunch | undefined {
	const file = process.env.AI_VAULT_BROWSE_BIN || join(homedir(), ".local", "bin", process.platform === "win32" ? "browse.exe" : "browse");
	return isAbsolute(file) ? launchOf(file) : undefined;
}

export function validTarget({ tab, ref, origin }: BrowseTarget): boolean {
	if (!Number.isSafeInteger(tab) || tab <= 0 || !/^[ea]\d+$/.test(ref)) return false;
	try {
		const url = new URL(origin);
		const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
		return url.origin === origin && (url.protocol === "https:" || (loopback && url.protocol === "http:"));
	} catch {
		return false;
	}
}

export function matchesOrigin(uri: string, origin: string): boolean {
	try {
		const url = new URL(uri);
		return (url.protocol === "https:" || url.protocol === "http:") && url.origin === origin;
	} catch {
		return false;
	}
}

// Browse eval defaults to an isolated world. Recheck the origin in the same synchronous
// operation as the write: navigation or a focus change must not redirect the password.
const expression = `(el, arg) => {
	if (window !== top || location.origin !== arg.origin) return "wrong-origin";
	if (!(el instanceof HTMLInputElement) || el.type !== "password" || el.readOnly || el.matches(":disabled") ||
		!el.isConnected || !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return "wrong-field";
	el.value = arg.password;
	el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
	el.dispatchEvent(new Event("change", { bubbles: true }));
	return el.value === arg.password ? "filled" : "rejected";
}`;

/** Pass the password only through stdin. Nested Pi tool calls would record their arguments. */
export async function fillPassword(
	launch: CliLaunch, { tab, ref, origin }: BrowseTarget, password: string, signal?: AbortSignal,
): Promise<void> {
	if (!password || /[\r\n]/.test(password)) throw new Error("Expected a non-empty, single-line login password.");
	const args = { ref, expression, arg: { origin, password } };
	const input = `if (!(await page.url()).startsWith(${JSON.stringify(origin + "/")})) return "wrong-origin";
		return await browse.eval(${JSON.stringify(args)});`;
	rememberScrubValue("BROWSE", password);
	const result = await exec(launch.program, [...launch.pre, "execute", "--tab", String(tab), "--file", "-"], {
		input, signal, timeout: 20_000,
	}).catch(() => undefined);
	// CLI diagnostics can include the full source. Only return fixed messages for known outcomes.
	if (signal?.aborted) throw new Error("Browser fill cancelled.");
	if (!result || result.code !== 0 || result.truncated) throw new Error("Browse failed. Check the relay, tab and snapshot ref.");
	const lines = result.stdout.trim().split(/\r?\n/);
	if (lines[0] !== `tab: ${tab}` || lines[1] !== "") throw new Error("Unexpected Browse response; check the tab.");
	if (lines[2] === "wrong-origin") throw new Error("Login origin mismatch or iframe; not filled.");
	if (lines[2] === "wrong-field") throw new Error("Expected a visible, editable password field; not filled.");
	if (lines[2] !== "filled") throw new Error("Could not confirm the password fill.");
}

export interface FillInput extends BrowseTarget {
	name: string;
	source?: string;
}

interface FillHost {
	requester: string;
	dialogs: PromptHost;
	unlock(): Promise<SettingsAuth | undefined>;
	onGranted?(): void;
}

function denied(message: string): never {
	throw new CliError(EXIT.denied, undefined, message, "");
}

/** Verify the target and the approved entry together. Only metadata leaves this operation. */
export async function fillLogin(input: FillInput, bw: BwState, host: BwHost, local: FillHost, signal?: AbortSignal) {
	const { tab, ref, origin, source = "local" } = input;
	const name = input.name.trim();
	if (!name || !validTarget(input) || (source !== "local" && source !== "bitwarden")) {
		throw new Error("Expected a login, numeric tab, password ref and exact HTTPS origin (HTTP only on loopback).");
	}
	const launch = browseLaunch();
	if (!launch) throw new Error("Browse CLI not found. Install browse or set AI_VAULT_BROWSE_BIN to its absolute path.");
	const target = `origin=${origin} tab=${tab} ref=${ref}`;
	let password: string;
	let uris: string[];
	let current: () => void;
	let fillSignal = signal;
	if (source === "bitwarden") {
		const approved = await approveItem(bw, host, "fill", tr("Bitwarden: fill in Browse", "Bitwarden：填入浏览器"),
			name, "password", `Browse: ${target}\nFill the password only; do not submit.`, signal);
		if (!approved) denied("User declined the browser fill — do not retry.");
		current = approved.assertCurrent;
		// Get the password and saved origins together, never from separate snapshots.
		const { login } = await getItemById(approved.session, approved.item.id, signal);
		if (!login?.password) throw new Error("No password on this Bitwarden login.");
		uris = (login.uris ?? []).map(u => u.uri ?? "");
		password = login.password;
	} else {
		const auth = await local.unlock();
		if (!auth) throw new Error("Local vault is locked.");
		const reason = `Browse ${target}`;
		const read = await readLocalField(auth, {
			name, field: "password", reason,
			confirm: {
				title: tr("ai-vault · fill in browser", "ai-vault · 填入浏览器"),
				message: tr(
					`Entry: ${forDialog(name)}\nRequester: ${forDialog(local.requester)}\nTab: ${tab}\nURL: ${origin}\nField: ${ref}\n\nAllowing lets this requester read it again for 5 minutes. The value is typed into the page, not shown in the conversation.`,
					`条目：${forDialog(name)}\n请求方：${forDialog(local.requester)}\n标签页：${tab}\n网址：${origin}\n字段：${ref}\n\n允许后 5 分钟内，同一请求方可再次读取。密码只会填入页面，不会进入对话。`,
				),
			},
		}, local.dialogs, signal, local.onGranted);
		fillSignal = auth.signal ?? signal;
		current = () => { if (!auth.current()) denied("Vault session changed."); };
		uris = read.uris;
		password = read.value;
	}
	current();
	if (uris.length && !uris.some(uri => matchesOrigin(uri, origin))) {
		throw new Error("The login origin does not match a saved URI. Password not sent to Browse.");
	}
	if (!uris.length) {
		const allowed = await host.confirm(tr("Confirm login origin", "确认登录网站"), tr(
			`No saved URI for ${forDialog(name)}. Fill its password once at ${origin} (tab ${tab}, ${ref})?`,
			`「${forDialog(name)}」没有保存网址。允许本次将密码填入 ${origin}（标签页 ${tab}，${ref}）吗？`,
		), fillSignal);
		if (!allowed) denied("Login origin not approved — do not retry.");
		current();
	}
	await fillPassword(launch, { tab, ref, origin }, password, fillSignal);
	await auditEvent("fill", `success source=${source} item="${forDialog(name)}" ${target}`, host.sessionLabel);
	return { name, source };
}

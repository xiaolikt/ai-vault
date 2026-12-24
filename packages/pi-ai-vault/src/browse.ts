import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { exec, rememberScrubValue } from "./bw-core.js";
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

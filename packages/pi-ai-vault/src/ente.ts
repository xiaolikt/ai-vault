import type { ExtensionAPI, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { listEnteCodes, readEnteCode } from "@xiaolikt/ai-vault-sdk/ente";
import { bitwardenHost } from "./bitwarden.js";
import { sessionLabel, withTier } from "./host.js";

type ToolOutcome = {
	content: { type: "text"; text: string }[];
	details: { ok?: boolean; denied?: boolean; item?: string; count?: number };
	isError?: boolean;
};

const fail = (text: string, denied = false): ToolOutcome => ({
	content: [{ type: "text" as const, text }],
	details: { ok: false, ...(denied ? { denied: true } : {}) },
	isError: true,
});

const describe = (error: unknown): string => (error instanceof Error ? error.message : String(error));

export function registerEnte(pi: ExtensionAPI): void {
	const listParams = Type.Object({});
	const listTool: ToolDefinition<typeof listParams, { ok?: boolean; count?: number }> = {
		name: "ente_list",
		label: "Ente: list Auth codes",
		description:
			"List the entries saved in Ente Auth through the `ente` CLI: name, issuer, account name, type (totp/hotp/steam). " +
			"NEVER returns codes or secrets. Use ente_code to read one; confirmation follows ente.confirm (default on). " +
			"Sessions come from `ente account login --app auth` (and optionally ENTE_CLI_VAULT_KEY), not from the master password of ai-vault.",
		promptSnippet: "List Ente Auth entries (metadata only).",
		parameters: listParams,
		async execute(_id, _params, signal, _onUpdate, ctx) {
			try {
				const items = await listEnteCodes(sessionLabel(ctx), signal);
				return {
					content: [{ type: "text" as const, text: JSON.stringify(items, null, 1) }],
					details: { count: items.length },
				};
			} catch (error) {
				return fail(describe(error));
			}
		},
	};

	const codeParams = Type.Object({
		name: Type.String({ description: "Entry name, or part of its name/issuer/account" }),
	});
	const codeTool: ToolDefinition<typeof codeParams, { ok?: boolean; denied?: boolean; item?: string }> = {
		name: "ente_code",
		label: "Ente: show a current code",
		description:
			"Return the current TOTP/Steam code for one Ente Auth entry. Confirmation follows ente.confirm (default on); the code is short-lived. " +
			"If the user denies, do not retry. Codes go into the conversation — prefer passing them on in the same turn.",
		promptSnippet: "Read one current Ente Auth code after the user approves a window.",
		parameters: codeParams,
		async execute(_id, params, signal, _onUpdate, ctx) {
			try {
				const code = await readEnteCode(params.name, bitwardenHost(ctx), signal);
				if (!code) return fail("user denied reading the code — do not retry", true);
				return {
					content: [
						{
							type: "text" as const,
							text: JSON.stringify(
								{ name: code.name, issuer: code.issuer, accountName: code.accountName, code: code.otp, validUntil: code.validUntil, via: "ente" },
								null,
								1,
							),
						},
					],
					details: { ok: true, item: code.name },
				};
			} catch (error) {
				if (signal?.aborted) return fail("cancelled", true);
				return fail(describe(error));
			}
		},
	};

	pi.registerTool(withTier(listTool, "read"));
	pi.registerTool(withTier(codeTool, "write"));
}

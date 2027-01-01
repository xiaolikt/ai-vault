// Run with the node_modules directory of a clean install of all three tarballs.
// The OpenCode process and pi have distinct JS runtimes and a shared test vault.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { answers, bind, cleanUpOnExit, makeCtx, passwordPrompts, setSetting, useMocks } from "./helpers.mjs";

const modules = resolve(process.argv[2]);
const dir = useMocks();
cleanUpOnExit(dir);
const { default: pi } = await import(pathToFileURL(join(modules, "pi-ai-vault/src/index.ts")).href);
const ctx = makeCtx().ctx;
const binding = bind(pi, false);
answers.master(dir, "correct horse battery", "correct horse battery");
await binding.cmd("init", ctx);
for (const key of ["vault.unlock", "bitwarden.unlock"]) {
	const run = setSetting(key, "never");
	assert.equal(run.status, 0, run.stderr);
}
const before = passwordPrompts(dir);
answers.master(dir, "testmaster");
function useOpenCode() {
	const child = spawnSync("bun", ["-e", `
		import plugin from "opencode-ai-vault";
		let list;
		const dispose = await plugin.setup({
			tool: {
				transform: async register => {
					let ns;
					register({ namespace: x => ns = x.name, add: t => {
						if (ns === "bw" && t.name === "list") list = t;
					} });
				},
				hook: async () => ({ dispose: async () => {} }),
			},
			command: { transform: async register => register({add() {}}) },
		});
		try {
			const result = await list.execute({ search: "TestService" }, { signal: new AbortController().signal, sessionID: "test" });
			if (result.isError || result.details.count !== 1) throw new Error("OpenCode lookup failed");
		} finally { await dispose(); }
	`], { cwd: resolve(modules, ".."), timeout: 30000, encoding: "utf8" });
	assert.equal(child.status, 0, child.stderr);
}
useOpenCode();
assert.equal(passwordPrompts(dir), before + 1);
const result = await binding.tool("bw_list", { search: "TestService" }, ctx);
assert.equal(result.details.count, 1);
await binding.fire("session_shutdown", { reason: "quit" }, ctx);
useOpenCode();
assert.equal(passwordPrompts(dir), before + 1, "reopening a host prompted for another password");
assert.doesNotMatch(readFileSync(join(dir, "bw.log"), "utf8"), /^lock --nointeraction/m);
console.log("OpenCode → pi → OpenCode: one prompt, no global lock");

// Check the tarballs rather than workspace symlinks. Run via npm run test:hosts.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const opencode = resolve(process.argv[2] ?? join(root, "../opencode-ai-vault"));
const temp = mkdtempSync(join(tmpdir(), "ai-vault-hosts-"));
const npm = (cwd, ...args) => execFileSync(process.execPath, [process.env.npm_execpath, ...args], { cwd, stdio: "inherit" });

try {
	const packs = [root, join(root, "packages/sdk"), join(root, "packages/pi-ai-vault"), opencode].map(cwd => {
		const { name, version } = JSON.parse(readFileSync(join(cwd, "package.json"), "utf8"));
		npm(cwd, "pack", "--silent", "--pack-destination", temp);
		return join(temp, name.replace(/^@/, "").replace("/", "-") + "-" + version + ".tgz");
	});
	writeFileSync(join(temp, "package.json"), JSON.stringify({ private: true, type: "module" }));
	npm(temp, "install", "--prefer-offline", "--no-audit", "--no-fund", "--ignore-scripts", ...packs);
	npm(temp, "ls", "@xiaolikt/ai-vault-sdk");
	execFileSync(process.execPath, ["--import", "tsx", "tests/packed-hosts.mjs", join(temp, "node_modules")], { cwd: root, stdio: "inherit" });
} finally {
	rmSync(temp, { recursive: true, force: true, maxRetries: 3 });
}

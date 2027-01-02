import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { answers, bind, cleanUpOnExit, makeCtx, textOf, useMocks } from "./helpers.mjs";

const dir = useMocks();
const { default: aiVault } = await import("../packages/pi-ai-vault/src/index.ts");
const { initializeStore, lockNow, newScope } = await import("@xiaolikt/ai-vault-sdk/session");
const { settingsCli } = await import("@xiaolikt/ai-vault-sdk/settings");
cleanUpOnExit(dir);

test("init rejects a mismatch before creating the store", async () => {
	const { ctx, last } = makeCtx();
	answers.master(dir, "first test pass", "other test pass");
	await bind(aiVault).cmd("init", ctx);
	assert.equal(last().type, "warning");
	assert.match(last().message, /do not match|不一致/);
	assert.equal(existsSync(join(process.env.AI_VAULT_DIR, "store.json")), false);
});

test("locking during init waits for creation and revokes the late token", async (t) => {
	const scope = newScope();
	const cli = settingsCli();
	const started = Promise.withResolvers();
	const created = Promise.withResolvers();
	t.mock.method(cli, "open", async () => {
		started.resolve();
		return created.promise;
	});
	const revoke = t.mock.method(cli, "run", async () => ({}));
	answers.master(dir, "test password", "test password");
	const pending = initializeStore(scope, { requester: "test", dialogs: makeCtx().ctx }, { nativeDialog: false });
	await started.promise;
	const locked = lockNow(scope);
	created.resolve({ token: "test-token", items: 1 });
	await locked;
	assert.equal(revoke.mock.callCount(), 1);
	assert.deepEqual(revoke.mock.calls[0].arguments[0], ["lock", "--token", "test-token"]);
	assert.equal(await pending, undefined);
	assert.equal(scope.token, undefined);
	assert.equal(scope.items, 0);
});

test("local commands respect removal denial and report only metadata and audit entries", async () => {
	const b = bind(aiVault);
	const { ctx, last } = makeCtx();
	answers.master(dir, "test password", "test password");
	await b.cmd("init", ctx);
	answers.questions(dir, "y");
	const added = await b.tool("vault_add", { name: "Sample", username: "demo", password: "synthetic-test-value" }, ctx);
	assert.equal(added.isError, undefined, textOf(added));
	answers.questions(dir, "n");
	await b.cmd("remove Sample", ctx);
	const found = await b.tool("vault_get", { name: " sample " }, ctx);
	assert.equal(found.details.via, "local");
	assert.equal(found.details.item, "Sample");
	assert.doesNotMatch(textOf(found), /synthetic-test-value/);
	await b.cmd("list", ctx);
	assert.match(last().message, /^Sample\tdemo/);
	answers.questions(dir, "y");
	await b.cmd("remove Sample", ctx);
	assert.equal(last().message, "removed");
	const list = await b.tool("vault_list", {}, ctx);
	assert.deepEqual(JSON.parse(textOf(list)), []);
	await b.cmd("audit 1", ctx);
	assert.equal(last().type, "info");
	assert.equal(last().message.split("\n").length, 1);
	assert.doesNotMatch(last().message, /synthetic-test-value|\(no entries\)/);
});

# @xiaolikt/ai-vault-sdk

Shared ESM runtime for pi, omp and OpenCode. Requires Node 22+ or Bun and the
ai-vault CLI. Install the CLI alongside the SDK or set `AI_VAULT_BIN`.

Each host owns its tool schemas, user interface, result format and lifecycle.
Create a separate local scope and Bitwarden state for each binding. Keep them
out of model-visible tool arguments and responses.

```ts
import { newScope, lockNow } from "@xiaolikt/ai-vault-sdk/session";
import { newBwState, searchItems, lock, type BwHost } from "@xiaolikt/ai-vault-sdk/bw-core";

export function bind(host: BwHost) {
    const scope = newScope();
    const bw = newBwState();
    return {
        search: (search: string, signal?: AbortSignal) => searchItems(bw, host, { search }, signal),
        lockBitwarden: () => lock(bw, "user", host, { explicit: true }),
        dispose: async () => {
            await Promise.all([lockNow(scope), lock(bw, "dispose", host)]);
        },
    };
}
```

Use `runLocalCommand` or `runBitwardenCommand` for scrubbed command output and `browse.fillLogin`
for a password fill. Only pass the approved field from `field.readLocalField`
to its intended destination. A normal shutdown drops local state. Only an
explicit user lock clears the machine's saved Bitwarden session.

The `transfer` module handles live imports, JSON file imports and exports.
Use `exportLocalEntries` for both single and batch copies. It asks before reading
full entries. Check each result for a warning before retrying a copy. The new
CLI links a successful export under the store lock. CLI 0.25 checks the
revision and saves the link in two separate calls.

Use `approvalDecision` for provider policy. The CLI evaluates
`ai-vault approval <action> [--item-id <resolved-id>] --json` against the
current store and returns only `effect` and `rule`. An `ask` decision requires
a user confirmation. A `metadata` decision permits only a fallback summary.
Only CLIs without this command use the older settings-based evaluation.

Build from the ai-vault repository with `npm run build:sdk`. Run `npm test`
for the SDK and pi adapter, and `npm run test:hosts` with the OpenCode repository
checked out next to ai-vault for the packaged integration test.

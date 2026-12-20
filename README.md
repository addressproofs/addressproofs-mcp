# AddressProofs MCP server

Lets an AI coding assistant (Claude Code, Claude Desktop, Cursor, any MCP
client) help a VASP integrate [AddressProofs](https://addressproofs.com):
self-hosted address ownership proofs for the EU Transfer of Funds Regulation.

## What it gives the assistant

**Tools: your account** (need `ADDRESSPROOFS_API_KEY`)

| Tool | Does |
|---|---|
| `create_verification` | Create a verification and get the signing link for the customer |
| `list_verifications`, `get_verification` | Look at verifications (filter by status or customer) |
| `get_evidence` | Download a verification's signed evidence bundle |
| `cancel_verification` | Stop a pending link |
| `review_verification` | Approve or reject one that needs review |
| `close_customer`, `reopen_customer` | Mark a customer relationship ended (retention) or undo it |
| `erase_customer`, `restore_customer` | Delete a customer's records (restorable for 30 days) |

Tools that change the account are marked as such, and the server tells the
assistant to confirm with you before using them.

**Use a read-only key.** An assistant reads text that customers wrote (wallet
names, statements, screenshot text, notes), and that text can try to steer it
into approving a verification or erasing a customer. A read-only key makes that
impossible: the API refuses every write tool with a 403 (`insufficient_scope`)
and the server tells the assistant to stop and ask you. Create a write key only
for a session where you want the assistant to create, cancel or review
verifications, and an admin key (owners only) only for customer erase, close,
reopen and restore. The server also wraps everything the API returns in a
block labelled as untrusted data and tells the model not to follow instructions
inside it, but that is a mitigation, not a guarantee: the key's scope is the
real control.

**Tools: integration help** (no key needed)

| Tool | Does |
|---|---|
| `integration_snippet` | Reference code in node, python, go or php for: creating a verification, the webhook handler, checking evidence, gating withdrawals |
| `check_webhook_signature` | Check an `AddressProofs-Signature` header against a raw body and your `whsec_` secret, and say what's wrong. Runs locally |
| `check_evidence_bundle` | Check an evidence bundle's digest and our Ed25519 signature against `/.well-known/jwks.json` |

**Resources**: an integration guide (`addressproofs://guide`) and the docs
pages. **Prompt**: `integrate` plans and writes the integration in your codebase.

## Set up

Needs Node.js 20 or later. Create an API key in the dashboard (Developers → API
keys) with **Read only** access unless you need more (see above). Keep it out of
your repository.

Claude Code:

```sh
claude mcp add addressproofs -e ADDRESSPROOFS_API_KEY=ap_live_… -- npx -y github:addressproofs/addressproofs-mcp#v0.1.0
```

Claude Desktop / Cursor (`mcpServers` in the client's config):

```json
{
  "mcpServers": {
    "addressproofs": {
      "command": "npx",
      "args": ["-y", "github:addressproofs/addressproofs-mcp#v0.1.0"],
      "env": { "ADDRESSPROOFS_API_KEY": "ap_live_…" }
    }
  }
}
```

Pin a release tag (as above) so an update never runs without you choosing it.
`ADDRESSPROOFS_URL` points it elsewhere (default `https://addressproofs.com`).
Leave the key out to use only the integration-help tools.

## Develop

```sh
npm install && npm run build && npm test
claude mcp add addressproofs -e ADDRESSPROOFS_API_KEY=ap_live_… -- node "$PWD/dist/index.js"
```

`dist/` is committed so `npx` can run a tag without building; rebuild it with
`npm run build` before tagging a release.

## Licence

Apache-2.0. Docs: <https://addressproofs.com/docs/mcp>.

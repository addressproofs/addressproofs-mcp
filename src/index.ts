#!/usr/bin/env node
// stdio entry: `addressproofs-mcp` (configure ADDRESSPROOFS_API_KEY, optionally ADDRESSPROOFS_URL).
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { AddressProofsClient } from "./client.js";
import { buildServer } from "./server.js";

const baseUrl = (
	process.env.ADDRESSPROOFS_URL ?? "https://addressproofs.com"
).replace(/\/+$/, "");
const client = new AddressProofsClient({
	apiKey: process.env.ADDRESSPROOFS_API_KEY,
	baseUrl,
});
const server = buildServer(client, baseUrl);
await server.connect(new StdioServerTransport());
// Logs go to stderr: stdout is the protocol.
console.error(
	`addressproofs-mcp connected (${baseUrl}${client.hasKey ? "" : ", no API key: account tools will ask for one"})`,
);

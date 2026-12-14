// Official TypeScript SDK client against the gateway. Usage: node client.mjs <url> [bearer-token]
// Prints one JSON object: protocol version, tool names, result of echo__add(2,3).
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const [url, token] = process.argv.slice(2);
const headers = token ? { Authorization: `Bearer ${token}` } : {};
const transport = new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers } });
const client = new Client({ name: "ts-check", version: "0.0.1" });
await client.connect(transport);
const tools = (await client.listTools()).tools.map((t) => t.name);
const sum = await client.callTool({ name: "echo__add", arguments: { a: 2, b: 3 } });
console.log(JSON.stringify({ protocol: transport.protocolVersion, tools, sum: sum.content[0].text }));
await client.close();

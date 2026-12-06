#!/usr/bin/env bun
// Exploit-DB search MCP server for agent-forge.
// Self-authored thin wrapper over the local `searchsploit` CLI (OffSec's exploitdb
// package). Offline: searches the local Exploit-DB copy only, never executes anything.
// Refresh the DB with `searchsploit -u`.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

async function searchsploit(query: string) {
  // --json gives structured output; split the query into separate search terms.
  const terms = query.trim().split(/\s+/).filter(Boolean);
  let out = "";
  try {
    const proc = Bun.spawn(["searchsploit", "--json", ...terms], { stdout: "pipe", stderr: "pipe" });
    out = await new Response(proc.stdout).text();
    await proc.exited;
  } catch (e: any) {
    return { query, error: `searchsploit is not available (${e?.message ?? e}). Enable it with a one-time Exploit-DB download: run './forge searchsploit-init' on the host (~1 GB, kept in ~/workspace).` };
  }
  try {
    const j = JSON.parse(out);
    const map = (r: any) => ({
      title: r.Title,
      edbId: r["EDB-ID"],
      type: r.Type,
      platform: r.Platform,
      path: r.Path,
      codes: r.Codes, // CVE refs when present
    });
    const exploits = (j.RESULTS_EXPLOIT ?? []).map(map);
    const shellcode = (j.RESULTS_SHELLCODE ?? []).map(map);
    return {
      query,
      exploitCount: exploits.length,
      exploits: exploits.slice(0, 25),
      shellcode: shellcode.slice(0, 10),
    };
  } catch {
    return { query, raw: out.slice(0, 4000) };
  }
}

// --- CLI self-test (no MCP handshake) ---
if (process.argv[2] === "--selftest") {
  console.log(JSON.stringify(await searchsploit(process.argv.slice(3).join(" ") || "openssh"), null, 2));
  process.exit(0);
}

// --- MCP stdio server ---
const server = new McpServer({ name: "searchsploit", version: "1.0.0" });

server.tool(
  "searchsploit",
  "Search the local Exploit-DB (OffSec) for public exploits and PoCs by keyword, product+version, or CVE (e.g. 'apache 2.4.49' or 'CVE-2021-41773'). Offline; searches only, never executes. Returns titles, EDB-IDs, and local paths.",
  { query: z.string().describe("keywords, product+version, or a CVE id") },
  async ({ query }) => ({ content: [{ type: "text", text: JSON.stringify(await searchsploit(query), null, 2) }] }),
);

await server.connect(new StdioServerTransport());

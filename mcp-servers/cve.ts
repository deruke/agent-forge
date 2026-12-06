#!/usr/bin/env bun
// CVE / NVD lookup MCP server for agent-forge.
// Self-authored thin wrapper over the NIST NVD REST API (api.nvd.nist.gov).
// Data provenance: CVE = MITRE, enrichment (CVSS/CWE) = NIST NVD. Keyless; set
// NVD_API_KEY in the environment for a higher rate limit.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0";

async function nvd(params: URLSearchParams): Promise<any> {
  const headers: Record<string, string> = { "User-Agent": "agent-forge-cve-mcp" };
  if (process.env.NVD_API_KEY) headers["apiKey"] = process.env.NVD_API_KEY;
  const res = await fetch(`${NVD}?${params.toString()}`, { headers });
  if (!res.ok) throw new Error(`NVD API returned ${res.status} ${res.statusText}`);
  return res.json();
}

function summarize(v: any) {
  const c = v.cve ?? {};
  const desc = (c.descriptions ?? []).find((d: any) => d.lang === "en")?.value ?? "";
  const m = c.metrics ?? {};
  const cvss = m.cvssMetricV31?.[0] ?? m.cvssMetricV30?.[0] ?? m.cvssMetricV2?.[0];
  return {
    id: c.id,
    published: c.published,
    lastModified: c.lastModified,
    status: c.vulnStatus,
    description: desc,
    cvss: cvss
      ? {
          version: cvss.cvssData?.version,
          baseScore: cvss.cvssData?.baseScore,
          severity: cvss.cvssData?.baseSeverity ?? cvss.baseSeverity,
          vector: cvss.cvssData?.vectorString,
        }
      : null,
    cwe: (c.weaknesses ?? []).flatMap((w: any) => (w.description ?? []).map((d: any) => d.value)),
    references: (c.references ?? []).slice(0, 10).map((r: any) => r.url),
  };
}

async function lookup(cveId: string) {
  const data = await nvd(new URLSearchParams({ cveId }));
  const v = data.vulnerabilities?.[0];
  return v ? summarize(v) : { error: `No NVD record for ${cveId}` };
}

async function search(keyword: string, limit = 10) {
  const data = await nvd(new URLSearchParams({ keywordSearch: keyword, resultsPerPage: String(limit) }));
  return (data.vulnerabilities ?? []).map(summarize);
}

// --- CLI self-test (no MCP handshake) ---
if (process.argv[2] === "--selftest") {
  const arg = process.argv[3] ?? "CVE-2024-3094";
  const out = /^CVE-/i.test(arg) ? await lookup(arg) : await search(arg);
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}

// --- MCP stdio server ---
const server = new McpServer({ name: "cve", version: "1.0.0" });

server.tool(
  "cve_lookup",
  "Look up a single NVD/CVE record by ID (e.g. CVE-2024-3094): description, CVSS score+vector, CWE, and references. Data from NIST NVD.",
  { cve_id: z.string().describe("CVE identifier, e.g. CVE-2024-3094") },
  async ({ cve_id }) => ({ content: [{ type: "text", text: JSON.stringify(await lookup(cve_id), null, 2) }] }),
);

server.tool(
  "cve_search",
  "Keyword-search NVD for CVEs (e.g. 'openssl heap overflow'). Returns up to 10 summaries with CVSS. Data from NIST NVD.",
  { keyword: z.string().describe("free-text keywords"), limit: z.number().optional().describe("max results, default 10") },
  async ({ keyword, limit }) => ({ content: [{ type: "text", text: JSON.stringify(await search(keyword, limit ?? 10), null, 2) }] }),
);

await server.connect(new StdioServerTransport());

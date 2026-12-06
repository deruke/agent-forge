#!/usr/bin/env bun
// agent-timeline: render a numbat agent-activity log (NDJSON) as a readable timeline.
//
//   bun scripts/agent-timeline.ts [LOG] [--full] [--session SID] [--agent NAME]
//
// LOG defaults to workspace/.agent-logs/opencode.ndjson. --full includes reasoning,
// file reads, and tool results; the default view shows prompts, assistant replies,
// tool calls, shell commands, and file writes. Sessions and subagents are labeled.
import { readFileSync } from "fs";

const args = process.argv.slice(2);
const flag = (n: string) => args.includes(n);
const opt = (n: string) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : null; };
const path = args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--session" && args[args.indexOf(a) - 1] !== "--agent")
  ?? "workspace/.agent-logs/opencode.ndjson";
const full = flag("--full");
const sessFilter = opt("--session");
const agentFilter = opt("--agent");

const events = readFileSync(path, "utf8").split("\n").filter(Boolean)
  .map((l) => { try { return JSON.parse(l); } catch { return null; } })
  .filter((e) => e && e.record_type === "event");
events.sort((a, b) => String(a.timestamp).localeCompare(String(b.timestamp)));

const hhmmss = (ts: string) => { try { return new Date(ts).toISOString().slice(11, 19); } catch { return "--:--:--"; } };
const clean = (s: string) => (s || "").replace(/\s+/g, " ").trim();
const trunc = (s: string, n: number) => { s = clean(s); return s.length > n ? s.slice(0, n) + "…" : s; };
const who = (e: any) => e.sub_agent || (e.model ? `main/${e.model}` : "main");

function render(e: any): string | null {
  const c = e.content_preview ?? e.content ?? "";
  switch (e.event_type) {
    case "session.start":    return `\n━━━ session ${e.session_id}  ${String(e.timestamp).slice(0, 16).replace("T", " ")}  (${e.model || "?"}) ━━━`;
    case "prompt.user":      return `▶  USER       ${trunc(c, full ? 500 : 180)}`;
    case "message.assistant":return `💬 ${who(e).padEnd(18)} ${trunc(c, full ? 400 : 140)}`;
    case "message.reasoning":return full ? `🧠 ${who(e).padEnd(18)} ${trunc(c, 300)}` : null;
    case "tool.call":        return `🔧 tool       ${e.tool_name}${c ? `  ${trunc(c, 110)}` : ""}`;
    case "command.exec":     return `$  cmd        ${trunc(c, 170)}`;
    case "file.write":       return `✏️  write      ${trunc(c, 130)}`;
    case "file.read":        return full ? `📄 read       ${trunc(c, 120)}` : null;
    case "tool.result":
    case "command.result":   return full ? `   └─ ${trunc(c, 140)}` : null;
    case "network.indicator":return null; // destinations are better read from Zeek / the indicator records
    default:                 return full ? `·  ${e.event_type}  ${trunc(c, 90)}` : null;
  }
}

let shown = 0;
for (const e of events) {
  if (sessFilter && e.session_id !== sessFilter) continue;
  if (agentFilter && (e.sub_agent || "main") !== agentFilter) continue;
  const line = render(e);
  if (line === null) continue;
  const stamp = e.event_type === "session.start" ? "" : hhmmss(e.timestamp) + "  ";
  console.log(stamp + line);
  shown++;
}
if (!shown) console.error(`No matching events in ${path}.`);

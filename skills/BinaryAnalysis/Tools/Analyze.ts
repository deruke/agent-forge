#!/usr/bin/env bun
/**
 * Analyze.ts - Binary Analysis CLI Tool
 *
 * Quick binary analysis and IOC extraction for Windows PE files.
 *
 * Usage:
 *   bun ~/.claude/skills/BinaryAnalysis/Tools/Analyze.ts <file> [options]
 *
 * Options:
 *   --hash          Calculate file hashes only
 *   --strings       Extract strings only
 *   --ioc           Extract IOCs only
 *   --full          Full analysis (default)
 *   --json          Output as JSON
 *   --help          Show this help
 *
 * @author PAI System
 * @version 1.0.0
 */

import { $ } from "bun";
import { existsSync, statSync } from "fs";
import { basename } from "path";

// ANSI colors
const colors = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
};

const c = colors;

function printHelp() {
  console.log(`
${c.bold}${c.cyan}Binary Analysis Tool${c.reset}

${c.bold}Usage:${c.reset}
  bun Analyze.ts <file> [options]

${c.bold}Options:${c.reset}
  --hash          Calculate file hashes only
  --strings       Extract strings only
  --ioc           Extract IOCs only
  --full          Full analysis (default)
  --json          Output as JSON
  --help          Show this help

${c.bold}Examples:${c.reset}
  bun Analyze.ts suspicious.dll --hash
  bun Analyze.ts malware.exe --ioc --json
  bun Analyze.ts sample.exe --full
`);
}

async function calculateHashes(filepath: string): Promise<{
  md5: string;
  sha1: string;
  sha256: string;
}> {
  const md5 = (await $`md5 -q ${filepath}`.text()).trim();
  const sha1 = (await $`shasum -a 1 ${filepath}`.text()).split(" ")[0];
  const sha256 = (await $`shasum -a 256 ${filepath}`.text()).split(" ")[0];
  return { md5, sha1, sha256 };
}

async function getFileInfo(filepath: string): Promise<{
  name: string;
  size: number;
  sizeHuman: string;
  type: string;
}> {
  const stats = statSync(filepath);
  const type = (await $`file -b ${filepath}`.text()).trim();
  const sizeHuman =
    stats.size > 1024 * 1024
      ? `${(stats.size / (1024 * 1024)).toFixed(2)} MB`
      : `${(stats.size / 1024).toFixed(2)} KB`;

  return {
    name: basename(filepath),
    size: stats.size,
    sizeHuman,
    type,
  };
}

async function extractStrings(
  filepath: string
): Promise<{ total: number; suspicious: string[]; dlls: string[] }> {
  const allStrings = (await $`strings -n 6 ${filepath}`.text()).split("\n");
  const total = allStrings.length;

  // Suspicious patterns
  const suspiciousPatterns =
    /http|password|admin|cmd|powershell|regsvr32|rundll32|certutil|mshta|wscript|cscript|VirtualAlloc|WriteProcessMemory|CreateRemoteThread|GetProcAddress|LoadLibrary/i;
  const suspicious = allStrings
    .filter((s) => suspiciousPatterns.test(s))
    .slice(0, 50);

  // DLL references
  const dlls = allStrings
    .filter((s) => /\.dll$/i.test(s))
    .filter((v, i, a) => a.indexOf(v) === i)
    .slice(0, 30);

  return { total, suspicious, dlls };
}

async function extractIOCs(filepath: string): Promise<{
  ips: string[];
  domains: string[];
  urls: string[];
  paths: string[];
  registry: string[];
}> {
  const allStrings = (await $`strings -n 6 ${filepath}`.text()).split("\n");

  // IP addresses (excluding private/reserved)
  const ipPattern = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
  const ips = allStrings
    .flatMap((s) => s.match(ipPattern) || [])
    .filter(
      (ip) =>
        !ip.startsWith("0.") &&
        !ip.startsWith("127.") &&
        !ip.startsWith("255.") &&
        !ip.startsWith("192.168.") &&
        !ip.startsWith("10.") &&
        !/^172\.(1[6-9]|2\d|3[01])\./.test(ip)
    )
    .filter((v, i, a) => a.indexOf(v) === i);

  // Domains
  const domainPattern =
    /\b[a-zA-Z0-9][-a-zA-Z0-9]*\.(com|net|org|io|ru|cn|tk|xyz|top|info|biz|cc|pw|ws|co|me)\b/gi;
  const domains = allStrings
    .flatMap((s) => s.match(domainPattern) || [])
    .filter((v, i, a) => a.indexOf(v) === i);

  // URLs
  const urlPattern = /(https?|ftp):\/\/[^\s"<>]+/gi;
  const urls = allStrings
    .flatMap((s) => s.match(urlPattern) || [])
    .filter((v, i, a) => a.indexOf(v) === i);

  // Windows paths
  const pathPattern = /[A-Za-z]:\\[^\s"<>:*?|]+/gi;
  const paths = allStrings
    .flatMap((s) => s.match(pathPattern) || [])
    .filter((v, i, a) => a.indexOf(v) === i)
    .slice(0, 20);

  // Registry
  const regPattern = /(HKEY_[A-Z_]+|HKLM|HKCU|HKU|HKCR)\\[^\s"]+/gi;
  const registry = allStrings
    .flatMap((s) => s.match(regPattern) || [])
    .filter((v, i, a) => a.indexOf(v) === i)
    .slice(0, 20);

  return { ips, domains, urls, paths, registry };
}

async function checkPEHeader(
  filepath: string
): Promise<{ isPE: boolean; magic: string }> {
  const header = await $`xxd -l 2 ${filepath}`.text();
  const magic = header.includes("4d5a") ? "MZ (PE)" : "Unknown";
  return { isPE: header.includes("4d5a"), magic };
}

async function main() {
  const args = process.argv.slice(2);

  if (args.includes("--help") || args.length === 0) {
    printHelp();
    process.exit(0);
  }

  // Parse arguments
  const filepath = args.find((a) => !a.startsWith("--"));
  const hashOnly = args.includes("--hash");
  const stringsOnly = args.includes("--strings");
  const iocOnly = args.includes("--ioc");
  const jsonOutput = args.includes("--json");

  if (!filepath) {
    console.error(`${c.red}Error: No file specified${c.reset}`);
    process.exit(1);
  }

  if (!existsSync(filepath)) {
    console.error(`${c.red}Error: File not found: ${filepath}${c.reset}`);
    process.exit(1);
  }

  const results: Record<string, unknown> = {};

  // File info
  const fileInfo = await getFileInfo(filepath);
  results.file = fileInfo;

  // Hashes
  const hashes = await calculateHashes(filepath);
  results.hashes = hashes;

  if (hashOnly) {
    if (jsonOutput) {
      console.log(JSON.stringify({ file: fileInfo, hashes }, null, 2));
    } else {
      console.log(`${c.bold}${c.cyan}File Hashes${c.reset}`);
      console.log(`${c.gray}File:${c.reset}   ${fileInfo.name}`);
      console.log(`${c.gray}MD5:${c.reset}    ${hashes.md5}`);
      console.log(`${c.gray}SHA1:${c.reset}   ${hashes.sha1}`);
      console.log(`${c.gray}SHA256:${c.reset} ${hashes.sha256}`);
    }
    process.exit(0);
  }

  // PE check
  const peInfo = await checkPEHeader(filepath);
  results.pe = peInfo;

  // Strings
  if (!iocOnly) {
    const strings = await extractStrings(filepath);
    results.strings = strings;
  }

  // IOCs
  const iocs = await extractIOCs(filepath);
  results.iocs = iocs;

  if (iocOnly) {
    if (jsonOutput) {
      console.log(JSON.stringify({ file: fileInfo, hashes, iocs }, null, 2));
    } else {
      console.log(`${c.bold}${c.cyan}IOC Extraction${c.reset}`);
      console.log(`${c.gray}File:${c.reset} ${fileInfo.name}\n`);
      console.log(`${c.bold}Hashes:${c.reset}`);
      console.log(`  MD5:    ${hashes.md5}`);
      console.log(`  SHA256: ${hashes.sha256}\n`);
      if (iocs.ips.length)
        console.log(`${c.bold}IPs:${c.reset}\n  ${iocs.ips.join("\n  ")}\n`);
      if (iocs.domains.length)
        console.log(
          `${c.bold}Domains:${c.reset}\n  ${iocs.domains.join("\n  ")}\n`
        );
      if (iocs.urls.length)
        console.log(`${c.bold}URLs:${c.reset}\n  ${iocs.urls.join("\n  ")}\n`);
      if (iocs.paths.length)
        console.log(`${c.bold}Paths:${c.reset}\n  ${iocs.paths.join("\n  ")}\n`);
      if (iocs.registry.length)
        console.log(
          `${c.bold}Registry:${c.reset}\n  ${iocs.registry.join("\n  ")}\n`
        );
    }
    process.exit(0);
  }

  if (stringsOnly) {
    const strings = await extractStrings(filepath);
    if (jsonOutput) {
      console.log(JSON.stringify({ file: fileInfo, strings }, null, 2));
    } else {
      console.log(`${c.bold}${c.cyan}String Analysis${c.reset}`);
      console.log(`${c.gray}File:${c.reset} ${fileInfo.name}`);
      console.log(`${c.gray}Total strings:${c.reset} ${strings.total}\n`);
      if (strings.dlls.length) {
        console.log(`${c.bold}DLL References:${c.reset}`);
        strings.dlls.forEach((d) => console.log(`  ${d}`));
      }
      if (strings.suspicious.length) {
        console.log(`\n${c.bold}${c.yellow}Suspicious Strings:${c.reset}`);
        strings.suspicious.slice(0, 30).forEach((s) => console.log(`  ${s}`));
      }
    }
    process.exit(0);
  }

  // Full analysis
  if (jsonOutput) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    console.log(
      `\n${c.bold}${c.cyan}═══════════════════════════════════════════════════════════${c.reset}`
    );
    console.log(`${c.bold}${c.cyan}  Binary Analysis Report${c.reset}`);
    console.log(
      `${c.bold}${c.cyan}═══════════════════════════════════════════════════════════${c.reset}\n`
    );

    console.log(`${c.bold}File Information${c.reset}`);
    console.log(`  Name: ${fileInfo.name}`);
    console.log(`  Size: ${fileInfo.sizeHuman} (${fileInfo.size} bytes)`);
    console.log(`  Type: ${fileInfo.type}`);
    console.log(`  PE:   ${peInfo.isPE ? c.green + "Yes" : c.yellow + "No"}${c.reset}\n`);

    console.log(`${c.bold}Hashes${c.reset}`);
    console.log(`  MD5:    ${hashes.md5}`);
    console.log(`  SHA1:   ${hashes.sha1}`);
    console.log(`  SHA256: ${hashes.sha256}\n`);

    const strings = results.strings as {
      total: number;
      suspicious: string[];
      dlls: string[];
    };
    console.log(`${c.bold}String Analysis${c.reset}`);
    console.log(`  Total strings: ${strings.total}`);
    console.log(`  Suspicious:    ${strings.suspicious.length}`);
    console.log(`  DLL refs:      ${strings.dlls.length}\n`);

    if (strings.dlls.length) {
      console.log(`${c.bold}DLL References${c.reset}`);
      strings.dlls.slice(0, 15).forEach((d) => console.log(`  ${d}`));
      if (strings.dlls.length > 15)
        console.log(`  ... and ${strings.dlls.length - 15} more`);
      console.log();
    }

    console.log(`${c.bold}IOC Summary${c.reset}`);
    console.log(`  IPs:      ${iocs.ips.length}`);
    console.log(`  Domains:  ${iocs.domains.length}`);
    console.log(`  URLs:     ${iocs.urls.length}`);
    console.log(`  Paths:    ${iocs.paths.length}`);
    console.log(`  Registry: ${iocs.registry.length}\n`);

    if (strings.suspicious.length) {
      console.log(`${c.bold}${c.yellow}Suspicious Strings (sample)${c.reset}`);
      strings.suspicious.slice(0, 20).forEach((s) => {
        const truncated = s.length > 80 ? s.substring(0, 77) + "..." : s;
        console.log(`  ${truncated}`);
      });
      console.log();
    }

    // Threat intel URLs
    console.log(`${c.bold}Threat Intel Lookup URLs${c.reset}`);
    console.log(
      `  VirusTotal:    https://www.virustotal.com/gui/file/${hashes.sha256}`
    );
    console.log(
      `  MalwareBazaar: https://bazaar.abuse.ch/browse.php?search=sha256:${hashes.sha256}`
    );
    console.log();
  }
}

main().catch((err) => {
  console.error(`${c.red}Error: ${err.message}${c.reset}`);
  process.exit(1);
});

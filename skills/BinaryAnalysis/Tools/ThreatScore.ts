#!/usr/bin/env bun
/**
 * ThreatScore.ts - Malware Indicator Scoring Tool
 *
 * Analyzes binaries for suspicious indicators and calculates a threat score.
 * Catches common evasion techniques that simple analysis might miss.
 *
 * Usage:
 *   bun ~/.claude/skills/BinaryAnalysis/Tools/ThreatScore.ts <file> [options]
 *
 * @author PAI System
 * @version 1.0.0
 */

import { existsSync, statSync, readFileSync } from "fs";
import { basename } from "path";
import { $ } from "bun";

// ANSI colors
const c = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
  magenta: "\x1b[35m",
  bgRed: "\x1b[41m",
  bgYellow: "\x1b[43m",
  bgGreen: "\x1b[42m",
};

interface Indicator {
  name: string;
  description: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  score: number;
  evidence: string;
  mitre?: string;
}

interface ThreatAssessment {
  file: {
    name: string;
    size: number;
    type: string;
  };
  timestamps: {
    peTimestamp: number;
    peDate: string;
    fileModified: Date;
    timestomped: boolean;
  };
  indicators: Indicator[];
  totalScore: number;
  riskLevel: string;
  dlls: string[];
  suspiciousStrings: string[];
}

function printHelp() {
  console.log(`
${c.bold}${c.cyan}Threat Score Calculator${c.reset}

${c.bold}Usage:${c.reset}
  bun ThreatScore.ts <file> [options]

${c.bold}Options:${c.reset}
  --json     Output as JSON
  --verbose  Show all evidence
  --help     Show this help

${c.bold}Scoring:${c.reset}
  0-20   LOW        Likely benign
  21-40  MEDIUM     Suspicious, investigate
  41-60  HIGH       Likely malicious
  61+    CRITICAL   Confirmed malicious indicators

${c.bold}Checks Performed:${c.reset}
  - Timestomping detection (file vs PE timestamp)
  - Suspicious protocol combinations (LDAP+Kerberos+NTLM)
  - Evasion technique detection
  - Obfuscation/junk data analysis
  - Companion module references
  - COM registration with network capabilities
`);
}

// Severity scores
const SEVERITY_SCORES = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 10,
  LOW: 5,
  INFO: 0,
};

async function checkTimestomping(filepath: string, buffer: Buffer): Promise<Indicator | null> {
  const stats = statSync(filepath);
  const fileModified = stats.mtime;

  // Parse PE timestamp
  const peOffset = buffer.readUInt32LE(0x3c);
  const peTimestamp = buffer.readUInt32LE(peOffset + 8);
  const peDate = new Date(peTimestamp * 1000);

  // Check for timestomping indicators
  const fileYear = fileModified.getFullYear();
  const peYear = peDate.getFullYear();

  // File date before PE format existed (1993) or before Windows (1985)
  if (fileYear < 1993) {
    return {
      name: "TIMESTOMPING DETECTED",
      description: `File modified date (${fileModified.toDateString()}) is impossibly old - before PE format existed`,
      severity: "HIGH",
      score: SEVERITY_SCORES.HIGH,
      evidence: `File mtime: ${fileModified.toISOString()}, PE timestamp: ${peDate.toISOString()}`,
      mitre: "T1070.006 - Timestomp",
    };
  }

  // Large discrepancy between PE compile time and file modified time (>1 year)
  const timeDiff = Math.abs(fileModified.getTime() - peDate.getTime());
  const oneYear = 365 * 24 * 60 * 60 * 1000;
  if (timeDiff > oneYear * 5) {
    return {
      name: "TIMESTAMP ANOMALY",
      description: `Large discrepancy between PE compile time and file modification time`,
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: `File mtime: ${fileModified.toDateString()}, PE compiled: ${peDate.toDateString()}`,
      mitre: "T1070.006 - Timestomp",
    };
  }

  // Future timestamp
  if (peDate.getTime() > Date.now() + 24 * 60 * 60 * 1000) {
    return {
      name: "FUTURE TIMESTAMP",
      description: `PE compile timestamp is in the future`,
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: `PE timestamp: ${peDate.toISOString()}`,
      mitre: "T1070.006 - Timestomp",
    };
  }

  return null;
}

async function checkSuspiciousDLLCombinations(dlls: string[]): Promise<Indicator[]> {
  const indicators: Indicator[] = [];
  const dllSet = new Set(dlls.map((d) => d.toLowerCase()));

  // AD targeting: LDAP + Kerberos indicators
  const hasLDAP = dllSet.has("wldap32.dll");
  const hasKerberos =
    dlls.some((d) => d.toLowerCase().includes("krb")) ||
    dlls.some((d) => d.toLowerCase().includes("secur32"));
  const hasNTLM = dlls.some((d) => d.toLowerCase().includes("ntlm"));
  const hasNetwork = dllSet.has("ws2_32.dll") || dllSet.has("wininet.dll") || dllSet.has("winhttp.dll");

  if (hasLDAP && hasNetwork) {
    indicators.push({
      name: "AD TARGETING CAPABILITY",
      description: "LDAP + Network APIs suggest Active Directory reconnaissance/attack capability",
      severity: "HIGH",
      score: SEVERITY_SCORES.HIGH,
      evidence: "WLDAP32.dll + WS2_32.dll present",
      mitre: "T1087 - Account Discovery",
    });
  }

  // Full protocol stack in single DLL (unusual)
  const protocolCount = [
    dllSet.has("ws2_32.dll"),
    dllSet.has("winhttp.dll"),
    dllSet.has("wininet.dll"),
    dllSet.has("wldap32.dll"),
    dlls.some((d) => d.toLowerCase().includes("ssh")),
  ].filter(Boolean).length;

  if (protocolCount >= 3) {
    indicators.push({
      name: "EXTENSIVE PROTOCOL STACK",
      description: "Multiple network protocols in single module (unusual for legitimate software)",
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: `${protocolCount} different protocol libraries detected`,
      mitre: "T1071 - Application Layer Protocol",
    });
  }

  // Crypto + Network (potential C2)
  const hasCrypto = dllSet.has("bcrypt.dll") || dllSet.has("crypt32.dll");
  if (hasCrypto && hasNetwork) {
    indicators.push({
      name: "ENCRYPTED COMMUNICATIONS",
      description: "Cryptography + Network APIs suggest encrypted C2 capability",
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: "Crypto DLLs + Network DLLs present",
      mitre: "T1573 - Encrypted Channel",
    });
  }

  return indicators;
}

async function checkCompanionModules(strings: string[]): Promise<Indicator[]> {
  const indicators: Indicator[] = [];

  // Look for references to other DLLs that might be companion modules
  const suspiciousDLLRefs = strings.filter(
    (s) =>
      /^(main|payload|loader|dropper|inject|shell|beacon|agent|implant|core|module)\.dll$/i.test(s)
  );

  if (suspiciousDLLRefs.length > 0) {
    indicators.push({
      name: "SUSPICIOUS MODULE REFERENCES",
      description: "References to DLLs with suspicious names (main.dll, payload.dll, etc.)",
      severity: "HIGH",
      score: SEVERITY_SCORES.HIGH,
      evidence: suspiciousDLLRefs.join(", "),
      mitre: "T1129 - Shared Modules",
    });
  }

  return indicators;
}

async function checkObfuscation(strings: string[], fileSize: number): Promise<Indicator[]> {
  const indicators: Indicator[] = [];

  // High string count relative to file size
  const stringsPerKB = strings.length / (fileSize / 1024);
  if (strings.length > 10000 && stringsPerKB > 5) {
    indicators.push({
      name: "HIGH STRING DENSITY",
      description: "Unusually high number of strings may indicate embedded data or obfuscation",
      severity: "LOW",
      score: SEVERITY_SCORES.LOW,
      evidence: `${strings.length} strings (${stringsPerKB.toFixed(1)} per KB)`,
    });
  }

  // Junk data patterns (long random-looking strings)
  const junkStrings = strings.filter((s) => {
    // Long strings with mixed content that look like padding/junk
    if (s.length > 100 && /^[a-zA-Z0-9\s]+$/.test(s)) {
      // Check entropy-like characteristics
      const uniqueChars = new Set(s).size;
      return uniqueChars > 20 && !s.includes("http") && !s.includes("://");
    }
    return false;
  });

  if (junkStrings.length > 50) {
    indicators.push({
      name: "EMBEDDED JUNK DATA",
      description: "Large amount of seemingly random/junk string data (obfuscation or padding)",
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: `${junkStrings.length} potential junk strings detected`,
      mitre: "T1027 - Obfuscated Files or Information",
    });
  }

  return indicators;
}

async function checkCOMWithNetwork(dlls: string[], strings: string[]): Promise<Indicator | null> {
  const hasCOMExports =
    strings.includes("DllGetClassObject") || strings.includes("DllCanUnloadNow");
  const hasNetwork =
    dlls.some((d) => d.toLowerCase() === "ws2_32.dll") ||
    strings.some((s) => s.toLowerCase().includes("socket"));

  if (hasCOMExports && hasNetwork) {
    return {
      name: "COM OBJECT WITH NETWORK",
      description: "COM component with network capabilities (unusual, potential for abuse)",
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: "DllGetClassObject/DllCanUnloadNow + WS2_32.dll",
      mitre: "T1559.001 - Component Object Model",
    };
  }

  return null;
}

async function checkSuspiciousProtocols(strings: string[]): Promise<Indicator[]> {
  const indicators: Indicator[] = [];

  // SOCKS proxy capability
  if (strings.some((s) => /socks[45]/i.test(s))) {
    indicators.push({
      name: "SOCKS PROXY SUPPORT",
      description: "SOCKS proxy capability (often used for tunneling/evasion)",
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: "SOCKS protocol strings detected",
      mitre: "T1090 - Proxy",
    });
  }

  // SSH capability in non-SSH tool
  if (strings.some((s) => /libssh|ssh-agent|\.ssh\/id_/i.test(s))) {
    indicators.push({
      name: "SSH CAPABILITY",
      description: "SSH protocol support (lateral movement potential)",
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: "SSH library/key references detected",
      mitre: "T1021.004 - SSH",
    });
  }

  // SMB capability
  if (strings.some((s) => /\\\\[a-z0-9]+\\|smb:|cifs/i.test(s))) {
    indicators.push({
      name: "SMB CAPABILITY",
      description: "SMB protocol support (lateral movement potential)",
      severity: "MEDIUM",
      score: SEVERITY_SCORES.MEDIUM,
      evidence: "SMB/CIFS references detected",
      mitre: "T1021.002 - SMB/Windows Admin Shares",
    });
  }

  return indicators;
}

async function checkAuthenticationCapabilities(strings: string[]): Promise<Indicator[]> {
  const indicators: Indicator[] = [];

  const hasNTLM = strings.some((s) => /ntlm/i.test(s));
  const hasKerberos = strings.some((s) => /kerberos|krb5|ticket/i.test(s));
  const hasBasic = strings.some((s) => /basic auth/i.test(s));

  if (hasNTLM && hasKerberos) {
    indicators.push({
      name: "MULTI-AUTH CAPABILITY",
      description: "NTLM + Kerberos authentication (Windows domain attack capability)",
      severity: "HIGH",
      score: SEVERITY_SCORES.HIGH,
      evidence: "NTLM and Kerberos protocol strings detected",
      mitre: "T1558 - Steal or Forge Kerberos Tickets",
    });
  }

  return indicators;
}

function calculateRiskLevel(score: number): string {
  if (score >= 61) return "CRITICAL";
  if (score >= 41) return "HIGH";
  if (score >= 21) return "MEDIUM";
  return "LOW";
}

function getRiskColor(level: string): string {
  switch (level) {
    case "CRITICAL":
      return c.bgRed + c.bold;
    case "HIGH":
      return c.red + c.bold;
    case "MEDIUM":
      return c.yellow + c.bold;
    default:
      return c.green + c.bold;
  }
}

async function main() {
  const args = process.argv.slice(2);

  if (args.includes("--help") || args.length === 0) {
    printHelp();
    process.exit(0);
  }

  const filepath = args.find((a) => !a.startsWith("--"));
  const jsonOutput = args.includes("--json");
  const verbose = args.includes("--verbose");

  if (!filepath) {
    console.error(`${c.red}Error: No file specified${c.reset}`);
    process.exit(1);
  }

  if (!existsSync(filepath)) {
    console.error(`${c.red}Error: File not found: ${filepath}${c.reset}`);
    process.exit(1);
  }

  const buffer = readFileSync(filepath);
  const stats = statSync(filepath);

  // Verify PE file
  if (buffer.readUInt16LE(0) !== 0x5a4d) {
    console.error(`${c.red}Error: Not a PE file${c.reset}`);
    process.exit(1);
  }

  // Get file type
  const fileType = (await $`file -b ${filepath}`.text()).trim();

  // Extract strings
  const allStrings = (await $`strings -n 6 ${filepath}`.text()).split("\n");

  // Extract DLL references
  const dlls = allStrings.filter((s) => /\.dll$/i.test(s) && s.length < 100);

  // Get timestamps
  const peOffset = buffer.readUInt32LE(0x3c);
  const peTimestamp = buffer.readUInt32LE(peOffset + 8);
  const peDate = new Date(peTimestamp * 1000);

  // Collect indicators
  const indicators: Indicator[] = [];

  // Check timestomping
  const timestompIndicator = await checkTimestomping(filepath, buffer);
  if (timestompIndicator) indicators.push(timestompIndicator);

  // Check DLL combinations
  const dllIndicators = await checkSuspiciousDLLCombinations(dlls);
  indicators.push(...dllIndicators);

  // Check companion modules
  const companionIndicators = await checkCompanionModules(allStrings);
  indicators.push(...companionIndicators);

  // Check obfuscation
  const obfuscationIndicators = await checkObfuscation(allStrings, stats.size);
  indicators.push(...obfuscationIndicators);

  // Check COM + Network
  const comIndicator = await checkCOMWithNetwork(dlls, allStrings);
  if (comIndicator) indicators.push(comIndicator);

  // Check suspicious protocols
  const protocolIndicators = await checkSuspiciousProtocols(allStrings);
  indicators.push(...protocolIndicators);

  // Check authentication
  const authIndicators = await checkAuthenticationCapabilities(allStrings);
  indicators.push(...authIndicators);

  // Calculate total score
  const totalScore = indicators.reduce((sum, ind) => sum + ind.score, 0);
  const riskLevel = calculateRiskLevel(totalScore);

  // Build assessment
  const assessment: ThreatAssessment = {
    file: {
      name: basename(filepath),
      size: stats.size,
      type: fileType,
    },
    timestamps: {
      peTimestamp,
      peDate: peDate.toISOString(),
      fileModified: stats.mtime,
      timestomped: !!timestompIndicator,
    },
    indicators,
    totalScore,
    riskLevel,
    dlls: [...new Set(dlls)].slice(0, 30),
    suspiciousStrings: allStrings
      .filter((s) =>
        /password|credential|token|inject|payload|beacon|shell|exploit/i.test(s)
      )
      .slice(0, 20),
  };

  if (jsonOutput) {
    console.log(JSON.stringify(assessment, null, 2));
    process.exit(0);
  }

  // Pretty output
  const riskColor = getRiskColor(riskLevel);

  console.log(`
${c.bold}${c.cyan}╔══════════════════════════════════════════════════════════════════╗${c.reset}
${c.bold}${c.cyan}║                    THREAT SCORE ANALYSIS                         ║${c.reset}
${c.bold}${c.cyan}╚══════════════════════════════════════════════════════════════════╝${c.reset}

${c.bold}File:${c.reset} ${assessment.file.name}
${c.bold}Size:${c.reset} ${(assessment.file.size / 1024 / 1024).toFixed(2)} MB
${c.bold}Type:${c.reset} ${assessment.file.type}

${c.bold}Timestamps:${c.reset}
  PE Compile:    ${peDate.toDateString()}
  File Modified: ${stats.mtime.toDateString()} ${assessment.timestamps.timestomped ? c.red + "⚠️ TIMESTOMPED" + c.reset : ""}

${c.bold}═══════════════════════════════════════════════════════════════════${c.reset}
${c.bold}                    THREAT SCORE: ${riskColor}${totalScore}${c.reset} ${c.bold}(${riskColor}${riskLevel}${c.reset}${c.bold})${c.reset}
${c.bold}═══════════════════════════════════════════════════════════════════${c.reset}
`);

  if (indicators.length === 0) {
    console.log(`${c.green}No suspicious indicators detected.${c.reset}\n`);
  } else {
    console.log(`${c.bold}Suspicious Indicators (${indicators.length}):${c.reset}\n`);

    // Sort by severity
    const severityOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    indicators.sort(
      (a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity)
    );

    for (const ind of indicators) {
      const sevColor =
        ind.severity === "CRITICAL"
          ? c.bgRed
          : ind.severity === "HIGH"
            ? c.red
            : ind.severity === "MEDIUM"
              ? c.yellow
              : c.gray;

      console.log(`  ${sevColor}[${ind.severity}]${c.reset} ${c.bold}${ind.name}${c.reset}`);
      console.log(`    ${ind.description}`);
      if (verbose || ind.severity === "CRITICAL" || ind.severity === "HIGH") {
        console.log(`    ${c.gray}Evidence: ${ind.evidence}${c.reset}`);
        if (ind.mitre) {
          console.log(`    ${c.cyan}MITRE: ${ind.mitre}${c.reset}`);
        }
      }
      console.log();
    }
  }

  // DLL summary
  if (dlls.length > 0) {
    console.log(`${c.bold}DLL References (${[...new Set(dlls)].length}):${c.reset}`);
    const uniqueDlls = [...new Set(dlls)].slice(0, 15);
    for (const dll of uniqueDlls) {
      const isSuspicious = /main\.dll|payload|inject|shell/i.test(dll);
      console.log(`  ${isSuspicious ? c.red + "⚠️ " : "  "}${dll}${c.reset}`);
    }
    if ([...new Set(dlls)].length > 15) {
      console.log(`  ${c.gray}... and ${[...new Set(dlls)].length - 15} more${c.reset}`);
    }
    console.log();
  }

  // Verdict
  console.log(`${c.bold}═══════════════════════════════════════════════════════════════════${c.reset}`);
  if (riskLevel === "CRITICAL" || riskLevel === "HIGH") {
    console.log(`${c.red}${c.bold}⚠️  VERDICT: This binary exhibits multiple malicious indicators.${c.reset}`);
    console.log(`${c.red}    Recommend sandbox analysis and threat intel lookup.${c.reset}`);
  } else if (riskLevel === "MEDIUM") {
    console.log(`${c.yellow}${c.bold}⚠️  VERDICT: This binary has suspicious characteristics.${c.reset}`);
    console.log(`${c.yellow}    Further investigation recommended.${c.reset}`);
  } else {
    console.log(`${c.green}${c.bold}✓  VERDICT: No strong malicious indicators detected.${c.reset}`);
    console.log(`${c.green}    May still warrant contextual review.${c.reset}`);
  }
  console.log(`${c.bold}═══════════════════════════════════════════════════════════════════${c.reset}\n`);
}

main().catch((err) => {
  console.error(`${c.red}Error: ${err.message}${c.reset}`);
  process.exit(1);
});

---
name: BinaryAnalysis
description: Windows binary reverse engineering and malware analysis. USE WHEN analyze binary, reverse engineer, malware analysis, suspicious executable, PE analysis, IOC extraction, static analysis, dynamic analysis, DLL analysis, EXE analysis, disassembly, decompilation, suspicious file.
---

# BinaryAnalysis

Defensive security skill for analyzing suspicious Windows binaries (PE files, DLLs, EXEs). Extracts IOCs, performs static/dynamic analysis, and integrates with threat intelligence.

## Safety Framework (CRITICAL)

**READ BEFORE ANY ANALYSIS:** `~/.claude/skills/BinaryAnalysis/SafetyFramework.md`

1. **NEVER execute binaries directly on host system**
2. **Analysis is DEFENSIVE ONLY** - understanding threats, not creating them
3. **No code modification** - analyze only, never improve or weaponize malware
4. **Sandboxed execution only** for dynamic analysis

## Workflow Routing

| Workflow | Trigger | File |
|----------|---------|------|
| **StaticAnalysis** | "static analysis", "PE structure", "examine", "analyze binary" | `Workflows/StaticAnalysis.md` |
| **IOCExtraction** | "extract IOCs", "indicators", "hashes", "network indicators" | `Workflows/IOCExtraction.md` |
| **ThreatIntel** | "threat intel", "lookup hash", "VirusTotal", "attribution" | `Workflows/ThreatIntel.md` |
| **FullAnalysis** | "full analysis", "complete", "comprehensive", default | `Workflows/FullAnalysis.md` |
| **ReportGeneration** | "generate report", "create report", "formal report" | `Workflows/ReportGeneration.md` |

## Quick Reference

**Available Tools (macOS):**
- `file` - File type identification
- `strings` - Extract ASCII/Unicode strings
- `xxd` - Hex dump analysis
- `objdump` - Disassembly (limited PE support)
- `otool` - Mach-O analysis (for comparison)

**PAI Tools:**
- `bun Tools/ThreatScore.ts <file>` - **RUN FIRST** - Malware indicator scoring (catches evasion!)
- `bun Tools/Analyze.ts <file>` - Full binary analysis with IOC extraction
- `bun Tools/Imphash.ts <file>` - Import hash calculation (PE fingerprinting)

**CRITICAL: Always run ThreatScore.ts first** - it catches timestomping, suspicious DLL combinations, and other evasion techniques that basic analysis misses.

**Optional Tools (enhance capability):**
- `radare2` / `rizin` - Full disassembly (`brew install radare2`)
- `yara` - Pattern matching (`brew install yara`)
- `pe-tree` - PE visualization (`pip install pe-tree`)

**Integration Skills:**
- **OSINT** - Threat actor research
- **Recon** - C2 infrastructure analysis
- **Research** - Malware family documentation

## Examples

**Example 1: Analyze suspicious DLL**
```
User: "Analyze this suspicious.dll file"
→ Invokes FullAnalysis workflow
→ File identification, PE parsing, string extraction
→ IOC extraction (hashes, network indicators)
→ Returns structured analysis report
```

**Example 2: Quick IOC extraction**
```
User: "Extract IOCs from malware.exe"
→ Invokes IOCExtraction workflow
→ Calculates file hashes (MD5, SHA1, SHA256)
→ Extracts IPs, domains, URLs, file paths
→ Returns IOC list in structured format
```

**Example 3: Threat intelligence lookup**
```
User: "Check if this hash is known malware"
→ Invokes ThreatIntel workflow
→ Searches VirusTotal, MalwareBazaar
→ Returns detection results and family info
```

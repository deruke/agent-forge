# FullAnalysis Workflow

Comprehensive binary analysis combining all analysis techniques for complete threat assessment.

## Prerequisites

- File path to the binary
- Safety framework acknowledged (`~/.claude/skills/BinaryAnalysis/SafetyFramework.md`)

## Procedure Overview

This workflow orchestrates:
1. Static Analysis
2. IOC Extraction
3. Threat Intelligence (if API available)
4. Report Generation

## Step 1: Threat Score Assessment (CRITICAL - RUN FIRST)

**Before any other analysis, run ThreatScore to check for evasion techniques:**

```bash
filepath="<FILEPATH>"
bun ~/.claude/skills/BinaryAnalysis/Tools/ThreatScore.ts "$filepath" --verbose
```

**This catches what basic analysis misses:**
- Timestomping (file dates before PE format existed)
- Suspicious DLL combinations (LDAP + Kerberos + NTLM = AD attack)
- Companion module references (main.dll, payload.dll)
- COM registration with network capabilities
- Multi-protocol stacks in single module

**If ThreatScore returns HIGH or CRITICAL, treat as likely malicious regardless of what other analysis suggests.**

## Step 2: Initial Triage

Quick assessment to determine file type and risk level:

```bash
filepath="<FILEPATH>"

echo "=== INITIAL TRIAGE ==="
echo "File: $filepath"
echo "Size: $(ls -lh "$filepath" | awk '{print $5}')"
echo "Type: $(file "$filepath")"
echo ""
echo "SHA256: $(shasum -a 256 "$filepath" | cut -d' ' -f1)"

# Check file timestamps (timestomping detection)
echo ""
echo "=== TIMESTAMP CHECK ==="
stat "$filepath" | grep -E "(Modify|Birth)"
```

**Triage Questions:**
- Is this a valid PE file?
- What's the file size? (unusually small/large?)
- Does the extension match the actual type?
- **Are the timestamps suspicious?** (dates before 1993, large discrepancies)

## Step 2: Execute Static Analysis

Follow `Workflows/StaticAnalysis.md` procedure:

```bash
filepath="<FILEPATH>"

echo "=== STATIC ANALYSIS ==="

# File hashes
echo "-- Hashes --"
echo "MD5:    $(md5 -q "$filepath")"
echo "SHA1:   $(shasum -a 1 "$filepath" | cut -d' ' -f1)"
echo "SHA256: $(shasum -a 256 "$filepath" | cut -d' ' -f1)"

# PE header check
echo ""
echo "-- PE Header --"
xxd -l 2 "$filepath" | head -1
# Check for MZ magic bytes

# Strings analysis
echo ""
echo "-- String Statistics --"
total_strings=$(strings -n 6 "$filepath" | wc -l)
echo "Total strings (6+ chars): $total_strings"

# Suspicious strings
echo ""
echo "-- Suspicious Strings --"
strings -n 6 "$filepath" | grep -iE "(http|password|admin|cmd|powershell|regsvr32|rundll32|certutil|mshta|wscript|cscript)" | head -30

# DLL imports
echo ""
echo "-- DLL References --"
strings -n 6 "$filepath" | grep -iE "\.dll$" | sort -u | head -20

# API calls
echo ""
echo "-- Suspicious API Patterns --"
strings -n 6 "$filepath" | grep -iE "(VirtualAlloc|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|GetProcAddress|LoadLibrary|WinExec|ShellExecute|URLDownload|InternetOpen|HttpSend|socket|connect|WSA)" | sort -u | head -20
```

## Step 3: Execute IOC Extraction

Follow `Workflows/IOCExtraction.md` procedure:

```bash
filepath="<FILEPATH>"

echo "=== IOC EXTRACTION ==="

# Network IOCs
echo "-- Network Indicators --"
echo "IPs:"
strings -n 6 "$filepath" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u | grep -v "^0\.\|^127\.\|^255\.\|^192\.168\.\|^10\.\|^172\.(1[6-9]|2[0-9]|3[01])\."

echo "Domains:"
strings -n 6 "$filepath" | grep -oE '\b[a-zA-Z0-9][-a-zA-Z0-9]*\.(com|net|org|io|ru|cn|tk|xyz|top|info|biz|cc|pw|ws|co|me)\b' | sort -u

echo "URLs:"
strings -n 6 "$filepath" | grep -oiE '(https?|ftp)://[^\s"<>]+' | sort -u

# File system IOCs
echo ""
echo "-- File System Indicators --"
echo "Paths:"
strings -n 6 "$filepath" | grep -oiE '[A-Za-z]:\\[^\s"<>:*?|]+' | sort -u | head -15

echo "Registry:"
strings -n 6 "$filepath" | grep -oiE '(HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s"]+' | sort -u | head -10
```

## Step 4: Capability Assessment

Assess what the binary can do based on imports and strings:

**Capability Matrix:**

| Capability | Indicators Found | Risk |
|------------|------------------|------|
| Network Communication | ws2_32, wininet, winhttp, socket APIs | |
| Process Injection | VirtualAllocEx, WriteProcessMemory, CreateRemoteThread | |
| Persistence | Registry APIs, schtasks, services | |
| Credential Access | Crypt APIs, lsass references, mimikatz strings | |
| Defense Evasion | IsDebuggerPresent, anti-VM checks, packing | |
| Data Exfiltration | HTTP POST, FTP, DNS tunneling indicators | |
| Encryption/Ransomware | CryptEncrypt, AES/RSA constants, .encrypted extensions | |

## Step 5: Threat Assessment

**CRITICAL ANALYSIS PRINCIPLES:**

1. **Don't trust individual indicators** - A library CAN do something doesn't mean it's malicious
2. **Look at combinations** - LDAP + Kerberos + NTLM + Network = AD attack capability
3. **Check for evasion** - Timestomping, obfuscation, packed code = trying to hide
4. **Context matters** - Legitimate libcurl doesn't have main.dll companion references
5. **When in doubt, it's suspicious** - Sophisticated malware mimics legitimate tools

**Red Flags That Override "Looks Legitimate" Assessment:**
- [ ] Timestomping (file date before ~1993 or large discrepancy)
- [ ] References to companion modules (main.dll, payload.dll, loader.dll)
- [ ] Full protocol stack + AD/Kerberos in single DLL
- [ ] COM object with extensive network capabilities
- [ ] High string count with junk/obfuscation data

Based on analysis, provide:

### Classification
- **Likely Type:** [Trojan/Ransomware/RAT/Dropper/Loader/Worm/PUP]
- **Confidence:** [Low/Medium/High]
- **Severity:** [Low/Medium/High/Critical]
- **ThreatScore Result:** [Include score from Step 1]

### MITRE ATT&CK Mapping
Map observed capabilities to ATT&CK techniques:
- Initial Access:
- Execution:
- Persistence:
- Defense Evasion:
- Collection:
- C2:
- Exfiltration:

## Step 6: Generate Report

Compile findings into structured report:

```markdown
# Binary Analysis Report

## Executive Summary
[1-2 sentence summary of what this binary is and its risk level]

## File Information
| Property | Value |
|----------|-------|
| Filename | |
| Size | |
| MD5 | |
| SHA1 | |
| SHA256 | |
| File Type | |
| Compile Time | |

## Key Findings
1. [Most important finding]
2. [Second finding]
3. [Third finding]

## Capabilities Identified
- [ ] Network Communication
- [ ] Process Manipulation
- [ ] Persistence Mechanism
- [ ] Credential Access
- [ ] Anti-Analysis

## Indicators of Compromise

### Network
| Type | Value (Defanged) |
|------|------------------|
| IP | |
| Domain | |
| URL | |

### Host
| Type | Value |
|------|-------|
| File Path | |
| Registry Key | |
| Mutex | |

## MITRE ATT&CK Mapping
| Tactic | Technique | Evidence |
|--------|-----------|----------|
| | | |

## Recommendations
1. [Defensive recommendation]
2. [Detection recommendation]
3. [Response recommendation]

## Appendix: Raw Analysis Data
[Include relevant strings, hex dumps, etc.]
```

## Next Steps

After full analysis:
1. **ThreatIntel** - Submit hash to VirusTotal/MalwareBazaar
2. **OSINT Skill** - Research threat actor if attribution possible
3. **Recon Skill** - Investigate C2 infrastructure
4. Share IOCs with security team/community

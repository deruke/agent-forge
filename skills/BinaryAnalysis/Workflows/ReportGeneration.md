# ReportGeneration Workflow

Generate a formal, shareable malware analysis report.

## Prerequisites

- Completed analysis (Static, IOC, ThreatIntel)
- Analysis findings compiled

## Report Templates

### Template 1: Executive Summary (1 page)

For non-technical stakeholders:

```markdown
# Malware Analysis Report - Executive Summary

**Date:** [DATE]
**Analyst:** [NAME]
**Sample:** [FILENAME]

## Threat Level: [CRITICAL/HIGH/MEDIUM/LOW]

## Summary
[2-3 sentences describing what the malware is and what it does]

## Business Impact
- [Impact 1]
- [Impact 2]

## Immediate Actions Required
1. [Action 1]
2. [Action 2]
3. [Action 3]

## Detection Status
- Antivirus Detection: [X/Y engines]
- Network Monitoring: [Detectable/Not Detectable]
- Endpoint Detection: [Signatures available/Not available]
```

### Template 2: Technical Report (Full)

For security teams and incident responders:

```markdown
# Technical Malware Analysis Report

## Document Information
| Field | Value |
|-------|-------|
| Report Date | [DATE] |
| Analyst | [NAME] |
| Classification | [TLP:WHITE/GREEN/AMBER/RED] |
| Report Version | 1.0 |

---

## 1. Executive Summary

[Brief overview of the malware, its capabilities, and threat level]

---

## 2. Sample Information

### 2.1 File Metadata
| Property | Value |
|----------|-------|
| Filename | |
| File Size | |
| File Type | |
| MD5 | `hash` |
| SHA1 | `hash` |
| SHA256 | `hash` |
| ssdeep | `hash` |
| Import Hash | `hash` |

### 2.2 PE Information (if applicable)
| Property | Value |
|----------|-------|
| Compile Time | |
| Architecture | |
| Subsystem | |
| Entry Point | |
| Sections | |
| Packer/Protector | |

---

## 3. Static Analysis

### 3.1 Strings Analysis
[Notable strings found and their significance]

### 3.2 Import Analysis
[Key imported DLLs and functions]

| DLL | Notable Functions | Purpose |
|-----|-------------------|---------|
| | | |

### 3.3 Resource Analysis
[Embedded resources, icons, version info]

### 3.4 Code Analysis
[Disassembly findings, interesting functions]

---

## 4. Behavioral Analysis

### 4.1 Execution Flow
[How the malware executes, unpacking stages]

### 4.2 Process Activity
[Child processes, process injection]

### 4.3 File System Activity
| Action | Path | Purpose |
|--------|------|---------|
| Create | | |
| Modify | | |
| Delete | | |

### 4.4 Registry Activity
| Action | Key | Value | Purpose |
|--------|-----|-------|---------|
| | | | |

### 4.5 Network Activity
| Protocol | Destination | Purpose |
|----------|-------------|---------|
| | | |

---

## 5. Indicators of Compromise

### 5.1 File Indicators
```
[SHA256 hashes, one per line]
```

### 5.2 Network Indicators
```
# IPs (defanged)
x[.]x[.]x[.]x

# Domains (defanged)
malicious[.]domain[.]com

# URLs (defanged)
hxxps://malicious[.]com/path
```

### 5.3 Host Indicators
```
# File paths
C:\path\to\malware

# Registry keys
HKLM\SOFTWARE\...

# Mutexes
Global\MutexName
```

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence |
|--------|--------------|----------------|----------|
| Initial Access | | | |
| Execution | | | |
| Persistence | | | |
| Privilege Escalation | | | |
| Defense Evasion | | | |
| Credential Access | | | |
| Discovery | | | |
| Lateral Movement | | | |
| Collection | | | |
| Command and Control | | | |
| Exfiltration | | | |
| Impact | | | |

---

## 7. Detection and Response

### 7.1 YARA Rule
```yara
rule Malware_[NAME] {
    meta:
        description = "[DESCRIPTION]"
        author = "[ANALYST]"
        date = "[DATE]"
        hash = "[SHA256]"

    strings:
        $s1 = "[string1]"
        $s2 = "[string2]"

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        any of ($s*)
}
```

### 7.2 Snort/Suricata Rule
```
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Malware [NAME] C2"; content:"[pattern]"; sid:1000001; rev:1;)
```

### 7.3 Sigma Rule
```yaml
title: [Malware Name] Detection
status: experimental
description: Detects [malware] activity
references:
    - [reference]
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
            - '[pattern]'
    condition: selection
falsepositives:
    - Unknown
level: high
```

---

## 8. Recommendations

### 8.1 Immediate Actions
1. [Action]
2. [Action]

### 8.2 Detection Improvements
1. [Recommendation]
2. [Recommendation]

### 8.3 Prevention Measures
1. [Measure]
2. [Measure]

---

## 9. References

- [Link to related analysis]
- [Link to threat intel]
- [Link to malware family info]

---

## Appendix A: Raw Strings

```
[Interesting strings dump]
```

## Appendix B: Disassembly Snippets

```asm
[Key assembly code]
```
```

### Template 3: IOC Sheet (Quick Reference)

For SOC teams and threat hunting:

```markdown
# IOC Quick Reference

**Sample:** [FILENAME]
**SHA256:** `[HASH]`
**Analysis Date:** [DATE]

## File Hashes
```
MD5:    [hash]
SHA1:   [hash]
SHA256: [hash]
```

## Network IOCs
```
# C2 Servers
x[.]x[.]x[.]x
domain[.]com

# URLs
hxxps://domain[.]com/path
```

## Host IOCs
```
# File Paths
C:\path\file.exe

# Registry
HKLM\SOFTWARE\Key

# Mutex
Global\MutexName
```

## YARA
```yara
rule Quick_[Name] {
    strings:
        $s1 = "[string]"
    condition:
        $s1
}
```
```

## Output Formats

Offer these formats:
1. **Markdown** - For documentation/wikis
2. **PDF** - For formal distribution (via pandoc)
3. **JSON** - For automation/SIEM ingestion
4. **STIX 2.1** - For threat intel platforms
5. **MISP** - For threat sharing

## Traffic Light Protocol (TLP)

Always include TLP classification:

| TLP | Sharing |
|-----|---------|
| TLP:RED | Named recipients only |
| TLP:AMBER | Limited distribution |
| TLP:GREEN | Community sharing |
| TLP:WHITE | Public |

Default to **TLP:AMBER** unless specified.

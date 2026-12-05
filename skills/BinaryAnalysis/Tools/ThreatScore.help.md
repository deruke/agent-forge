# ThreatScore - Malware Indicator Scoring Tool

Analyzes binaries for suspicious indicators and calculates a threat score. Catches common evasion techniques that simple analysis might miss.

## Why This Tool Exists

Standard binary analysis tools often miss malicious indicators because they focus on what a binary CAN do rather than what it LIKELY IS. This tool applies heuristics used by malware analysts to flag suspicious combinations and evasion techniques.

## Usage

```bash
bun ~/.claude/skills/BinaryAnalysis/Tools/ThreatScore.ts <file> [options]
```

## Options

| Option | Description |
|--------|-------------|
| `--json` | Output as JSON |
| `--verbose` | Show all evidence details |
| `--help` | Show help |

## Scoring System

| Score | Risk Level | Interpretation |
|-------|------------|----------------|
| 0-20 | LOW | Likely benign, minimal suspicious indicators |
| 21-40 | MEDIUM | Suspicious characteristics, investigate further |
| 41-60 | HIGH | Multiple malicious indicators, likely malware |
| 61+ | CRITICAL | Strong malicious indicators, confirmed threat |

## Checks Performed

### Evasion Detection

| Check | Severity | MITRE | Description |
|-------|----------|-------|-------------|
| Timestomping | HIGH | T1070.006 | File timestamp impossibly old (<1993) or mismatched |
| Obfuscation | MEDIUM | T1027 | Large amounts of junk/padding data |

### Capability Analysis

| Check | Severity | MITRE | Description |
|-------|----------|-------|-------------|
| AD Targeting | HIGH | T1087 | LDAP + Network APIs (domain recon) |
| Multi-Auth | HIGH | T1558 | NTLM + Kerberos (credential attacks) |
| Encrypted C2 | MEDIUM | T1573 | Crypto + Network APIs |
| SOCKS Proxy | MEDIUM | T1090 | Tunneling capability |
| SSH Capability | MEDIUM | T1021.004 | Lateral movement via SSH |
| SMB Capability | MEDIUM | T1021.002 | Lateral movement via SMB |

### Suspicious Patterns

| Check | Severity | MITRE | Description |
|-------|----------|-------|-------------|
| Companion Modules | HIGH | T1129 | References to main.dll, payload.dll, etc. |
| COM + Network | MEDIUM | T1559.001 | COM object with network capabilities |
| Protocol Stack | MEDIUM | T1071 | Multiple protocols in single module |

## Example Output

```
═══════════════════════════════════════════════════════════════════
                    THREAT SCORE: 115 (CRITICAL)
═══════════════════════════════════════════════════════════════════

Suspicious Indicators (10):

  [HIGH] TIMESTOMPING DETECTED
    File modified date (Fri Nov 30 1979) is impossibly old
    MITRE: T1070.006 - Timestomp

  [HIGH] AD TARGETING CAPABILITY
    LDAP + Network APIs suggest Active Directory attack capability
    MITRE: T1087 - Account Discovery
```

## Integration with Workflows

ThreatScore should be run as part of every binary analysis:

1. **StaticAnalysis** - Run ThreatScore first to establish risk level
2. **FullAnalysis** - Include ThreatScore results in report
3. **IOCExtraction** - If ThreatScore is HIGH/CRITICAL, prioritize IOC collection

## Best Practices

1. **Always run ThreatScore** before concluding a binary is benign
2. **Check file timestamps** - Timestomping is a strong malicious indicator
3. **Consider combinations** - Individual capabilities may be benign; combinations are suspicious
4. **MITRE mapping** - Use for threat intel correlation and reporting

## Limitations

- Requires PE files (Windows executables)
- Static analysis only - some indicators require dynamic analysis
- Heuristics may produce false positives on legitimate security tools
- Score thresholds are tuned for common malware; APT tools may score differently

## See Also

- `Analyze.ts` - Basic binary analysis with IOC extraction
- `Imphash.ts` - Import hash calculation

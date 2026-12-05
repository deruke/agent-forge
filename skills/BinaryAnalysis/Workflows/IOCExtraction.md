# IOCExtraction Workflow

Extract Indicators of Compromise (IOCs) from a binary for threat intelligence and detection.

## Prerequisites

- File path to the binary
- Safety framework acknowledged

## Procedure

### Step 1: File Hashes

```bash
filepath="<FILEPATH>"

echo "=== File Hashes ==="
echo "MD5:    $(md5 -q "$filepath")"
echo "SHA1:   $(shasum -a 1 "$filepath" | cut -d' ' -f1)"
echo "SHA256: $(shasum -a 256 "$filepath" | cut -d' ' -f1)"
```

### Step 2: Network Indicators

Extract IPs, domains, URLs:

```bash
filepath="<FILEPATH>"

echo "=== Network IOCs ==="

# IPv4 addresses
echo "-- IP Addresses --"
strings -n 6 "$filepath" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u | grep -v "^0\.\|^127\.\|^255\."

# Domain patterns
echo "-- Domains --"
strings -n 6 "$filepath" | grep -oE '\b[a-zA-Z0-9][-a-zA-Z0-9]*\.(com|net|org|io|ru|cn|tk|xyz|top|info|biz|cc|pw|ws)\b' | sort -u

# URLs
echo "-- URLs --"
strings -n 6 "$filepath" | grep -oiE '(https?|ftp)://[^\s"<>]+' | sort -u

# Email addresses
echo "-- Emails --"
strings -n 6 "$filepath" | grep -oiE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | sort -u
```

### Step 3: File System Indicators

```bash
filepath="<FILEPATH>"

echo "=== File System IOCs ==="

# Windows paths
echo "-- File Paths --"
strings -n 6 "$filepath" | grep -oiE '[A-Za-z]:\\[^\s"<>:*?|]+' | sort -u

# Executable references
echo "-- Executable References --"
strings -n 6 "$filepath" | grep -oiE '[a-zA-Z0-9_-]+\.(exe|dll|bat|cmd|ps1|vbs|js|scr|pif)' | sort -u

# Registry paths
echo "-- Registry Paths --"
strings -n 6 "$filepath" | grep -oiE '(HKEY_[A-Z_]+|HKLM|HKCU|HKU|HKCR)\\[^\s"]+' | sort -u
```

### Step 4: Mutex/Named Objects

```bash
filepath="<FILEPATH>"

echo "=== Mutex/Named Object Patterns ==="
# Common mutex patterns
strings -n 6 "$filepath" | grep -iE '(mutex|global\\|local\\|^[{][0-9a-f-]{36}[}]$)' | sort -u
```

### Step 5: Crypto Indicators

```bash
filepath="<FILEPATH>"

echo "=== Crypto Indicators ==="

# Potential encryption keys (high entropy hex strings)
echo "-- Hex Strings (potential keys) --"
strings -n 32 "$filepath" | grep -oE '^[0-9A-Fa-f]{32,64}$' | head -10

# Base64 encoded data
echo "-- Base64 Strings --"
strings -n 20 "$filepath" | grep -oE '^[A-Za-z0-9+/]{40,}={0,2}$' | head -5

# Bitcoin addresses
echo "-- Crypto Wallet Addresses --"
strings -n 6 "$filepath" | grep -oE '\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b' | sort -u
```

### Step 6: MITRE ATT&CK Indicators

Map strings to potential techniques:

| String Pattern | Potential Technique |
|----------------|---------------------|
| `schtasks`, `at.exe` | T1053 - Scheduled Task |
| `reg add`, `RegSetValue` | T1547 - Registry Run Keys |
| `net user`, `net group` | T1087 - Account Discovery |
| `powershell -enc` | T1059.001 - PowerShell |
| `certutil -decode` | T1140 - Deobfuscation |
| `wmic process` | T1047 - WMI |
| `vssadmin delete` | T1490 - Inhibit Recovery |

```bash
filepath="<FILEPATH>"

echo "=== ATT&CK Indicators ==="
strings -n 6 "$filepath" | grep -iE '(schtasks|at\.exe|reg\s+add|net\s+(user|group|localgroup)|powershell.*-enc|certutil|wmic|vssadmin|bcdedit|wevtutil)' | head -20
```

## Output Format

### IOC Report Structure

```markdown
## Indicators of Compromise

### File Hashes
| Type | Value |
|------|-------|
| MD5 | `hash` |
| SHA1 | `hash` |
| SHA256 | `hash` |

### Network Indicators
**IP Addresses:**
- `x.x.x.x` [defanged: x[.]x[.]x[.]x]

**Domains:**
- `domain.com` [defanged: domain[.]com]

**URLs:**
- `hxxps://malicious[.]com/path`

### File System Indicators
**Paths:**
- `C:\path\to\file`

**Registry:**
- `HKLM\SOFTWARE\...`

### Detection Signatures
**YARA Rule (basic):**
```yara
rule MalwareName {
    strings:
        $s1 = "string1"
        $s2 = "string2"
    condition:
        uint16(0) == 0x5A4D and any of them
}
```

### MITRE ATT&CK Mapping
- **T1053** - Scheduled Task/Job
- **T1059** - Command and Scripting Interpreter
```

## Defanging Rules

Always defang IOCs in reports:
- URLs: `http://` → `hxxp://`
- Domains: `evil.com` → `evil[.]com`
- IPs: `1.2.3.4` → `1[.]2[.]3[.]4`
- Emails: `@` → `[@]`

## Next Steps

After IOC extraction:
1. **ThreatIntel** - Look up hashes in threat databases
2. **ReportGeneration** - Create formal report
3. Feed IOCs into SIEM/detection systems

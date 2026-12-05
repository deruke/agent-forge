# StaticAnalysis Workflow

Perform comprehensive static analysis of a Windows binary without execution.

## Prerequisites

- File path to the binary
- Safety framework acknowledged

## Procedure

### Step 1: File Identification

```bash
# Identify file type
file "<filepath>"

# Get file size
ls -lh "<filepath>"

# Calculate hashes
md5 "<filepath>"
shasum -a 1 "<filepath>"
shasum -a 256 "<filepath>"
```

### Step 2: PE Header Analysis (if PE file)

For Windows PE files, extract header information:

```bash
# Check for MZ header (PE signature)
xxd -l 64 "<filepath>"

# Look for PE signature at offset specified by e_lfanew (offset 0x3C)
xxd -s 0x3C -l 4 "<filepath>"
```

**Key PE Information to Extract:**
- Machine type (x86, x64, ARM)
- Timestamp (compilation time)
- Number of sections
- Characteristics flags
- Optional header (subsystem, entry point)

### Step 3: String Extraction

```bash
# ASCII strings (minimum 6 chars)
strings -n 6 "<filepath>" > /tmp/strings_ascii.txt

# Count and preview
wc -l /tmp/strings_ascii.txt
head -100 /tmp/strings_ascii.txt

# Search for interesting patterns
strings -n 6 "<filepath>" | grep -iE "(http|https|ftp|\.exe|\.dll|\.bat|cmd|powershell|reg\s|password|admin|root|login|token|key|secret|api)" | head -50
```

### Step 4: Import/Export Analysis

Look for imported DLLs and functions that indicate capabilities:

**Suspicious Import Categories:**

| Category | DLLs/Functions | Indicates |
|----------|----------------|-----------|
| **Network** | ws2_32.dll, wininet.dll, winhttp.dll | Network communication |
| **Process** | CreateProcess, CreateRemoteThread | Process manipulation |
| **Registry** | RegCreateKey, RegSetValue | Persistence |
| **File** | CreateFile, WriteFile, DeleteFile | File operations |
| **Crypto** | CryptEncrypt, CryptDecrypt, advapi32 | Encryption/decryption |
| **Injection** | VirtualAllocEx, WriteProcessMemory | Code injection |
| **Evasion** | IsDebuggerPresent, CheckRemoteDebugger | Anti-analysis |

```bash
# Search for DLL references
strings -n 6 "<filepath>" | grep -iE "\.dll$" | sort -u

# Search for API patterns
strings -n 6 "<filepath>" | grep -iE "(GetProcAddress|LoadLibrary|VirtualAlloc|CreateThread|CreateProcess|RegSetValue|InternetOpen|WSAStartup|socket|connect|send|recv)"
```

### Step 5: Entropy Analysis

High entropy sections may indicate:
- Packed/compressed code
- Encrypted data
- Embedded payloads

```bash
# Quick entropy check using compression ratio
gzip -c "<filepath>" > /tmp/compressed.gz
original=$(wc -c < "<filepath>")
compressed=$(wc -c < /tmp/compressed.gz)
echo "Compression ratio: $compressed / $original"
# Ratio close to 1.0 = high entropy (already compressed/encrypted)
```

### Step 6: Embedded Resources

Look for embedded files, scripts, or data:

```bash
# Search for embedded PE files
strings -n 6 "<filepath>" | grep -E "^MZ|This program"

# Search for embedded scripts
strings -n 6 "<filepath>" | grep -iE "(powershell|cmd\.exe|/c\s|script|vbscript|wscript)"

# Search for base64 encoded data
strings -n 20 "<filepath>" | grep -E "^[A-Za-z0-9+/]{40,}={0,2}$" | head -10
```

## Output Format

Provide analysis in this structure:

```markdown
## Static Analysis Report

### File Information
- **Filename:**
- **Size:**
- **Type:**
- **MD5:**
- **SHA1:**
- **SHA256:**

### PE Analysis (if applicable)
- **Architecture:**
- **Compile Time:**
- **Subsystem:**
- **Entry Point:**

### Suspicious Indicators
- [List findings]

### Imported Capabilities
- **Network:** [yes/no] - [details]
- **Process Manipulation:** [yes/no] - [details]
- **Registry:** [yes/no] - [details]
- **Crypto:** [yes/no] - [details]

### Interesting Strings
- [Notable strings found]

### Entropy Assessment
- [Normal/High/Packed indicator]

### Preliminary Assessment
- [Initial classification and confidence]
```

## Next Steps

After static analysis, recommend:
1. **IOCExtraction** - If IOCs needed
2. **ThreatIntel** - If hash lookup desired
3. **FullAnalysis** - For complete picture

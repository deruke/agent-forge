# Analyze.ts - Binary Analysis CLI Tool

Quick binary analysis and IOC extraction for Windows PE files.

## Usage

```bash
bun ~/.claude/skills/BinaryAnalysis/Tools/Analyze.ts <file> [options]
```

## Options

| Option | Description |
|--------|-------------|
| `--hash` | Calculate file hashes only (MD5, SHA1, SHA256) |
| `--strings` | Extract and analyze strings only |
| `--ioc` | Extract IOCs only (IPs, domains, URLs, paths, registry) |
| `--full` | Full analysis (default behavior) |
| `--json` | Output results as JSON |
| `--help` | Show help message |

## Examples

### Quick hash calculation
```bash
bun Analyze.ts suspicious.dll --hash
```
Output:
```
File Hashes
File:   suspicious.dll
MD5:    d41d8cd98f00b204e9800998ecf8427e
SHA1:   da39a3ee5e6b4b0d3255bfef95601890afd80709
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

### IOC extraction
```bash
bun Analyze.ts malware.exe --ioc
```

### Full analysis with JSON output
```bash
bun Analyze.ts sample.exe --json > analysis.json
```

### Pipe to threat intel lookup
```bash
bun Analyze.ts sample.exe --hash --json | jq -r '.hashes.sha256'
```

## Output Fields

### Full Analysis Output

| Section | Contents |
|---------|----------|
| File Information | Name, size, type, PE detection |
| Hashes | MD5, SHA1, SHA256 |
| String Analysis | Total count, suspicious count, DLL refs |
| DLL References | Imported DLLs found in strings |
| IOC Summary | Count of IPs, domains, URLs, paths, registry keys |
| Suspicious Strings | Sample of strings matching threat patterns |
| Threat Intel URLs | Pre-built lookup URLs for VirusTotal, MalwareBazaar |

### JSON Schema

```json
{
  "file": {
    "name": "string",
    "size": "number",
    "sizeHuman": "string",
    "type": "string"
  },
  "hashes": {
    "md5": "string",
    "sha1": "string",
    "sha256": "string"
  },
  "pe": {
    "isPE": "boolean",
    "magic": "string"
  },
  "strings": {
    "total": "number",
    "suspicious": ["string"],
    "dlls": ["string"]
  },
  "iocs": {
    "ips": ["string"],
    "domains": ["string"],
    "urls": ["string"],
    "paths": ["string"],
    "registry": ["string"]
  }
}
```

## Integration

### With jq for specific fields
```bash
bun Analyze.ts sample.exe --json | jq '.iocs.ips'
```

### Generate YARA hash rule
```bash
hash=$(bun Analyze.ts sample.exe --hash --json | jq -r '.hashes.sha256')
echo "rule Sample { condition: hash.sha256(0, filesize) == \"$hash\" }"
```

## Dependencies

- macOS built-in tools: `file`, `strings`, `xxd`, `md5`, `shasum`
- Bun runtime

## See Also

- `~/.claude/skills/BinaryAnalysis/SKILL.md` - Main skill documentation
- `~/.claude/skills/BinaryAnalysis/Workflows/` - Detailed analysis workflows

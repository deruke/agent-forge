# Imphash - Import Table Hash Calculator

Computes the import hash (imphash) of a PE executable for malware classification and threat intelligence.

## What is Imphash?

Import hash is a fingerprint of a PE executable based on its import table. The algorithm:

1. Parses the PE import directory
2. Extracts `library.function` pairs (lowercase, extension removed)
3. Concatenates in order with commas
4. Computes MD5 hash of the result

Malware families often share the same imphash because they use the same libraries and functions in the same order, making it useful for:

- **Malware classification** - Identify malware family
- **Threat intelligence** - Correlate samples across campaigns
- **IOC generation** - Create Indicators of Compromise
- **Hunting** - Find similar samples in VirusTotal, YARA, etc.

## Usage

```bash
bun ~/.claude/skills/BinaryAnalysis/Tools/Imphash.ts <file> [options]
```

## Options

| Option | Description |
|--------|-------------|
| `--json` | Output as JSON (for scripting) |
| `--verbose` | Show full import table |
| `--help` | Show help |

## Examples

### Basic imphash calculation

```bash
bun Imphash.ts malware.exe
```

Output:
```
╔══════════════════════════════════════════════════════════════════╗
║                     IMPORT HASH (IMPHASH)                        ║
╚══════════════════════════════════════════════════════════════════╝

File:       malware.exe
Size:       45.00 KB
Format:     PE (x86)

═══════════════════════════════════════════════════════════════════

  IMPHASH: f34d5f2d4577ed6d9ceec516c1f5a744

═══════════════════════════════════════════════════════════════════

Statistics:
  Libraries:  3
  Functions:  24
```

### JSON output for scripting

```bash
bun Imphash.ts sample.dll --json
```

```json
{
  "file": {
    "name": "sample.dll",
    "size": 45056,
    "format": "PE",
    "arch": "x64"
  },
  "imphash": "f34d5f2d4577ed6d9ceec516c1f5a744",
  "importCount": 24,
  "libraryCount": 3
}
```

### Verbose with import details

```bash
bun Imphash.ts suspicious.exe --verbose
```

Shows full import table grouped by library.

## Practical Applications

### VirusTotal Search

```
imphash:f34d5f2d4577ed6d9ceec516c1f5a744
```

### YARA Rule

```yara
rule MalwareFamily {
    condition:
        pe.imphash() == "f34d5f2d4577ed6d9ceec516c1f5a744"
}
```

### Bulk Analysis

```bash
for f in samples/*.exe; do
  bun Imphash.ts "$f" --json
done | jq -s 'group_by(.imphash) | map({imphash: .[0].imphash, count: length, files: [.[].file.name]})'
```

## Supported Formats

- PE32 executables (.exe, .dll, .ocx)
- PE32+ (64-bit) executables

## Limitations

- Only works with PE files (Windows executables)
- Packed/encrypted binaries may show obfuscated imports
- UPX-packed binaries should be unpacked first for accurate results

## Integration with BinaryAnalysis

Imphash is part of the analysis toolkit and can be used alongside:

- `Analyze.ts` - Full binary analysis with IOC extraction

## See Also

- [Mandiant Imphash Blog](https://www.mandiant.com/resources/tracking-malware-import-hashing)
- [pefile Python library](https://github.com/erocarrera/pefile)
- [YARA pe.imphash()](https://yara.readthedocs.io/en/stable/modules/pe.html)

# ThreatIntel Workflow

Look up binary hashes and IOCs against threat intelligence sources.

## Prerequisites

- File hash (MD5, SHA1, or SHA256) OR file path
- Optional: VirusTotal API key for detailed results

## Procedure

### Step 1: Calculate Hashes (if file provided)

```bash
filepath="<FILEPATH>"

md5_hash=$(md5 -q "$filepath")
sha1_hash=$(shasum -a 1 "$filepath" | cut -d' ' -f1)
sha256_hash=$(shasum -a 256 "$filepath" | cut -d' ' -f1)

echo "MD5:    $md5_hash"
echo "SHA1:   $sha1_hash"
echo "SHA256: $sha256_hash"
```

### Step 2: Online Lookup Sources

**Free Sources (No API Required):**

| Source | URL Pattern | Notes |
|--------|-------------|-------|
| VirusTotal | `https://www.virustotal.com/gui/file/{sha256}` | Best coverage |
| MalwareBazaar | `https://bazaar.abuse.ch/browse.php?search=sha256:{sha256}` | Malware samples |
| Hybrid Analysis | `https://www.hybrid-analysis.com/search?query={sha256}` | Sandbox reports |
| Any.Run | `https://any.run/report/{sha256}` | Interactive sandbox |
| AlienVault OTX | `https://otx.alienvault.com/indicator/file/{sha256}` | Threat intel |
| Maltiverse | `https://maltiverse.com/search?query={sha256}` | IOC enrichment |

**Construct URLs:**
```bash
sha256="<SHA256_HASH>"

echo "=== Lookup URLs ==="
echo "VirusTotal:     https://www.virustotal.com/gui/file/$sha256"
echo "MalwareBazaar:  https://bazaar.abuse.ch/browse.php?search=sha256:$sha256"
echo "Hybrid Analysis: https://www.hybrid-analysis.com/search?query=$sha256"
echo "AlienVault OTX: https://otx.alienvault.com/indicator/file/$sha256"
```

### Step 3: VirusTotal API Lookup (if API key available)

```bash
# Check for VT API key
VT_API_KEY="${VIRUSTOTAL_API_KEY:-}"

if [ -n "$VT_API_KEY" ]; then
    sha256="<SHA256_HASH>"

    # Get file report
    curl -s --request GET \
        --url "https://www.virustotal.com/api/v3/files/$sha256" \
        --header "x-apikey: $VT_API_KEY" | jq '.data.attributes | {
            meaningful_name: .meaningful_name,
            type_description: .type_description,
            creation_date: .creation_date,
            last_analysis_stats: .last_analysis_stats,
            popular_threat_classification: .popular_threat_classification
        }'
else
    echo "No VT API key found. Set VIRUSTOTAL_API_KEY environment variable."
    echo "Using manual lookup URLs instead."
fi
```

### Step 4: MalwareBazaar API Lookup

```bash
sha256="<SHA256_HASH>"

# MalwareBazaar is free, no API key required
curl -s --request POST \
    --url "https://mb-api.abuse.ch/api/v1/" \
    --data "query=get_info" \
    --data "hash=$sha256" | jq '.'
```

### Step 5: Network IOC Lookups

For IPs and domains found in the binary:

**IP Reputation Sources:**
```bash
ip="<IP_ADDRESS>"

echo "=== IP Lookup URLs ==="
echo "AbuseIPDB:      https://www.abuseipdb.com/check/$ip"
echo "VirusTotal:     https://www.virustotal.com/gui/ip-address/$ip"
echo "Shodan:         https://www.shodan.io/host/$ip"
echo "GreyNoise:      https://viz.greynoise.io/ip/$ip"
echo "ThreatCrowd:    https://www.threatcrowd.org/ip.php?ip=$ip"
```

**Domain Reputation Sources:**
```bash
domain="<DOMAIN>"

echo "=== Domain Lookup URLs ==="
echo "VirusTotal:     https://www.virustotal.com/gui/domain/$domain"
echo "URLhaus:        https://urlhaus.abuse.ch/browse.php?search=$domain"
echo "ThreatCrowd:    https://www.threatcrowd.org/domain.php?domain=$domain"
echo "URLScan:        https://urlscan.io/search/#domain:$domain"
```

### Step 6: YARA Rule Search

Search for existing YARA rules that might match:

```bash
sha256="<SHA256_HASH>"

echo "=== YARA Rule Sources ==="
echo "Malpedia:       https://malpedia.caad.fkie.fraunhofer.de/search?q=$sha256"
echo "YARA-Rules:     https://github.com/Yara-Rules/rules (search repo)"
echo "Awesome YARA:   https://github.com/InQuest/awesome-yara"
```

## Output Format

```markdown
## Threat Intelligence Report

### File Identification
| Hash Type | Value |
|-----------|-------|
| SHA256 | `{hash}` |
| MD5 | `{hash}` |

### VirusTotal Results
- **Detection Ratio:** X/Y engines
- **First Seen:** YYYY-MM-DD
- **Classification:** [Malware family]
- **Tags:** [tags]

### Known Associations
- **Malware Family:**
- **Threat Actor:**
- **Campaign:**
- **First Seen Wild:**

### Related Samples
| SHA256 | Similarity | Family |
|--------|------------|--------|
| | | |

### Network Infrastructure
| IOC | Type | Reputation |
|-----|------|------------|
| | IP | Malicious/Clean/Unknown |
| | Domain | Malicious/Clean/Unknown |

### References
- [Link to analysis reports]
- [Link to blog posts]
- [Link to threat intel]
```

## Integration with Other Skills

**After Threat Intel:**
- **OSINT** → Research threat actor behind the malware
- **Recon** → Map C2 infrastructure
- **Research** → Find academic papers on malware family

## Rate Limiting Notes

| Service | Rate Limit | Notes |
|---------|------------|-------|
| VirusTotal (free) | 4 req/min | Daily quota |
| MalwareBazaar | Reasonable use | No hard limit |
| AbuseIPDB | 1000/day free | API key required |

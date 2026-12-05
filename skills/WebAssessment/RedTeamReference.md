# Red Team Stealth Reference

Quick-reference data for covert web application security assessments. Used by `Workflows/RedTeamStealth.md` and other assessment workflows when operating in stealth mode.

---

## Pre-Engagement OPSEC Checklist

Complete all items before sending any traffic to the target.

| # | Category | Item | Details |
|---|----------|------|---------|
| 1 | Infrastructure | VPN active and verified | Confirm VPN is connected, no DNS/WebRTC leaks. Test at ipleak.net and dnsleaktest.com |
| 2 | Infrastructure | Proxy chain configured | SOCKS5 or HTTPS proxy chain operational. Verify exit IP is not blacklisted |
| 3 | Infrastructure | Clean VM or container | Fresh OS image with no prior target artifacts. Snapshot taken for rollback |
| 4 | Infrastructure | Clean browser profile | New browser profile with no extensions except required. Clear all storage |
| 5 | Infrastructure | DNS configuration | DNS requests routed through VPN/proxy. No ISP DNS leakage. Consider DNS-over-HTTPS |
| 6 | Tool Prep | Scanner signatures removed | Default User-Agents changed. Default file paths modified. Banner strings removed |
| 7 | Tool Prep | Custom User-Agents loaded | 3-5 User-Agents matching target visitor demographics loaded into rotation |
| 8 | Tool Prep | Rate limiting configured | All tools configured per selected timing profile. No tool uses default rates |
| 9 | Tool Prep | TLS fingerprint verified | Confirm JA3/JA4 hash matches a real browser. Use curl-impersonate if needed |
| 10 | Tool Prep | Wordlists customized | Wordlists trimmed to target technology stack. Shuffled. No sequential ordering |
| 11 | Communication | Secure channel established | Encrypted team communication (Signal, Matrix) tested and operational |
| 12 | Communication | Reporting pipeline ready | Encrypted note-taking and evidence collection system initialized |
| 13 | Communication | Incident response plan | Procedures defined for: detection event, compromise of red team infra, scope violation |
| 14 | Communication | Emergency contacts documented | Client POC, legal counsel, and red team lead contact info accessible offline |
| 15 | Communication | Status reporting schedule | Agreed check-in frequency with client (daily, every 2 days, weekly) |
| 16 | Verification | Source IP reputation clean | All source IPs checked against AbuseIPDB, VirusTotal, Shodan, GreyNoise |
| 17 | Verification | Scope boundaries confirmed | Target domains, IPs, and application paths verified in writing. Out-of-scope items listed |
| 18 | Verification | Legal authorization on hand | Signed rules of engagement, scope document, and get-out-of-jail letter accessible |
| 19 | Verification | Testing windows confirmed | Approved testing hours documented. Emergency maintenance blackout dates known |
| 20 | Verification | Rollback procedures tested | Can revert all infrastructure changes. VM snapshots verified. Evidence backup confirmed |

---

## Detection Rule Catalog

Comprehensive catalog of detection rules to understand and evade during red team engagements.

### Web Scanning Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| Web Scanning | Sequential Path Enumeration | Alphabetically ordered requests to non-existent paths | Shuffle wordlists, randomize request order, pre-validate paths via passive recon |
| Web Scanning | High 404 Rate | > 20 requests returning 404 in 60 seconds from single IP | Pre-validate with Wayback Machine, JS parsing, sitemap analysis. Keep 404s < 5/min |
| Web Scanning | Known Scanner UA | User-Agent matches Nikto, sqlmap, Nessus, Acunetix, w3af | Use real browser User-Agents from rotation list below |
| Web Scanning | Missing Browser Headers | Requests lack Sec-Fetch-*, Accept-Language, or have minimal headers | Include complete header set per HTTP Header Templates section |
| Web Scanning | TLS Fingerprint Mismatch | JA3/JA4 hash does not match claimed User-Agent browser | Use curl-impersonate, or drive a real browser via Playwright/Selenium |

### SQL Injection Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| SQLi | UNION-Based Pattern | `UNION\s+(ALL\s+)?SELECT` in any parameter | Inline comments: `UN/**/ION+SEL/**/ECT`, case alternation, whitespace alternatives (`%09`, `%0a`) |
| SQLi | Tautology Detection | `OR\s+\d+=\d+`, `OR\s+'[^']*'='[^']*'` in parameters | Use `OR 'abc'='a'+'bc'` (concatenation), subqueries, or `HAVING`-based injection |
| SQLi | Error-Based Fingerprint | Known error functions: `extractvalue`, `updatexml`, `xmltype` | Use less common functions: `json_extract` (MySQL 5.7+), `crypt` (PostgreSQL) |
| SQLi | Stacked Query Detection | Semicolon followed by SQL keyword (`;\s*(SELECT\|INSERT\|UPDATE\|DROP)`) | Avoid stacked queries entirely. Use subqueries, `CASE WHEN`, or `IF()` constructs |
| SQLi | Time-Based Anomaly | Response time deviation > 3 seconds from baseline | Use `BENCHMARK(10000000,SHA1('x'))` for shorter delays, or boolean-based instead of time-based |

### XSS Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| XSS | Script Tag Injection | `<script` or `</script>` in input | Use event handlers: `<img src=x onerror=>`, `<svg onload=>`, `<body onpageshow=>` |
| XSS | Event Handler Detection | `on(error\|load\|click\|mouseover)\s*=` in input | Use less monitored events: `onfocusin`, `onanimationend`, `ontransitionend`, `onpointerenter` |
| XSS | JavaScript URI | `javascript:` protocol in href, src, or action attributes | Use `data:text/html` URIs, `vbscript:` on legacy IE, or DOM clobbering techniques |

### Command Injection Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| CMDi | Shell Metacharacters | `;`, `\|`, `&&`, `\|\|`, backticks in input parameters | Use `$()` substitution, `${IFS}` for spaces, `$'\x0a'` for newlines, `\` line continuation |
| CMDi | Known Command Names | `whoami`, `id`, `uname`, `cat /etc/passwd` in input | Use variable expansion, base64 encoding: `$(echo d2hvYW1p \| base64 -d)` |
| CMDi | Outbound Connection Attempt | `curl`, `wget`, `nc`, `ncat` in input triggering outbound traffic | Use built-in commands only (`echo`, `printf`), DNS-based exfil, or file write + read |

### Path Traversal Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| Traversal | Dot-Dot-Slash | `../` or `..\` or URL-encoded variants in path or parameter | Double encoding (`%252e%252e%252f`), overlong UTF-8 (`%c0%ae`), or `....//` nested traversal |
| Traversal | Sensitive File Names | Request for `/etc/passwd`, `/etc/shadow`, `web.config`, `.env` | Target application-specific config files not in default rule sets |
| Traversal | Null Byte Injection | `%00` in file path parameter | Modern systems patch this. Use path normalization differences between WAF and backend instead |

### Brute Force Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| Brute Force | Login Velocity | > 5 failed logins per account in 5 minutes | Spread attempts: max 3 per account per 10 minutes. Target many accounts slowly (password spray) |
| Brute Force | Credential Stuffing Pattern | Many unique usernames from single IP in short window | Distribute across residential proxies. Max 1 attempt per IP per minute |
| Brute Force | Account Lockout Trigger | N failed attempts triggers lockout | Identify lockout threshold first with test account. Stay 1-2 attempts below threshold |

### Credential Stuffing Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| Credential Stuffing | Multiple Accounts Same IP | > 10 unique usernames from same IP in 1 hour | Rotate IPs per attempt. Use residential proxy pool with 1000+ IPs |
| Credential Stuffing | Impossible Travel | Same account accessed from geographically distant IPs | Use proxies in the same geographic region as the target's user base |
| Credential Stuffing | Automation Fingerprint | Missing CSRF tokens, no prior page load, direct POST to login | Always GET the login page first, extract CSRF token, maintain full cookie state |

### Data Exfiltration Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| Exfiltration | Large Response Bodies | Response size anomaly from API endpoints | Chunk requests. Pull small data sets over extended time periods |
| Exfiltration | DNS Tunneling | High DNS query volume, long subdomain labels, high entropy | Limit DNS queries to < 20/min, use dictionary words in labels, low-entropy encoding |
| Exfiltration | Unusual Upload Volume | POST request body size anomaly to external endpoints | Compress and encrypt data. Use application-native upload features at normal volumes |

### Anomalous Behavior Detection

| Category | Rule Name | Detection Logic | Evasion Technique |
|----------|-----------|----------------|-------------------|
| Anomaly | After-Hours Access | Authentication or API access outside business hours | Operate during target's business hours (9-17 local time). Verify timezone |
| Anomaly | Privilege Escalation Pattern | Accessing admin endpoints after authenticating as regular user | Map authorization model passively first. Test escalation paths one at a time with delays |
| Anomaly | API Enumeration | Sequential or systematic access to API endpoints not linked from UI | Discover endpoints from JS files and documentation. Access in realistic navigation order |

---

## Tool Stealth Configuration Reference

### sqlmap

```bash
sqlmap -u "https://target.example.com/api?id=1" \
  --random-agent \
  --delay=15 \
  --timeout=30 \
  --retries=1 \
  --tamper=between,randomcase,space2comment \
  --technique=T \
  --time-sec=3 \
  --threads=1 \
  --level=2 \
  --risk=1 \
  --safe-url="https://target.example.com/" \
  --safe-freq=3 \
  --crawl=0 \
  --batch \
  --output-dir=/tmp/sqlmap-output
```

Key flags:
- `--delay=15`: 15-second delay between requests (stealth profile)
- `--tamper=between,randomcase,space2comment`: WAF evasion tamper scripts
- `--technique=T`: Time-based only (least noisy technique)
- `--safe-url` + `--safe-freq`: Visit safe URL every 3 requests to blend traffic
- `--threads=1`: Never use multiple threads in stealth mode

### nuclei

```bash
nuclei -u "https://target.example.com" \
  -rl 5 \
  -c 1 \
  -timeout 15 \
  -retries 1 \
  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
  -H "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" \
  -H "Accept-Language: en-US,en;q=0.9" \
  -severity medium,high,critical \
  -silent \
  -no-color \
  -o /tmp/nuclei-output.txt
```

Key flags:
- `-rl 5`: Rate limit to 5 requests per second (adjust down for ultra-stealth)
- `-c 1`: Single concurrent template
- Custom headers override nuclei's default header set

### ffuf

```bash
ffuf -u "https://target.example.com/FUZZ" \
  -w /path/to/shuffled-wordlist.txt \
  -rate 5 \
  -t 1 \
  -p "10-30" \
  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
  -H "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" \
  -H "Accept-Language: en-US,en;q=0.9" \
  -H "Accept-Encoding: gzip, deflate, br" \
  -H "Sec-Fetch-Dest: document" \
  -H "Sec-Fetch-Mode: navigate" \
  -H "Sec-Fetch-Site: same-origin" \
  -H "Referer: https://target.example.com/" \
  -H "Connection: keep-alive" \
  -mc 200,301,302,307,401,403 \
  -fc 404 \
  -o /tmp/ffuf-output.json \
  -of json
```

Key flags:
- `-rate 5`: Maximum 5 requests per second
- `-t 1`: Single thread
- `-p "10-30"`: Random delay between 10-30 seconds per request
- `-fc 404`: Filter 404s from output (still sent but not displayed)

### nmap

```bash
nmap -sS -T2 \
  --scan-delay 5s \
  --max-retries 1 \
  --max-rate 10 \
  --randomize-hosts \
  -f \
  --mtu 24 \
  --data-length 50 \
  -D RND:5 \
  --source-port 53 \
  -oA /tmp/nmap-stealth \
  target.example.com
```

Key flags:
- `-T2`: Polite timing template
- `--scan-delay 5s`: Minimum 5 seconds between probes
- `-f --mtu 24`: Fragment packets to evade IDS
- `--data-length 50`: Pad packets to obscure signature
- `-D RND:5`: Decoy scan with 5 random source addresses
- `--source-port 53`: Use DNS source port (often allowed through firewalls)

### Burp Suite

Manual configuration steps:
1. **Throttle**: Project Options > Connections > Throttle (ms): 10000-30000 between requests
2. **Proxy rotation**: User Options > Upstream Proxy Servers > Add SOCKS proxy chain
3. **Session handling**: Project Options > Sessions > Add session handling rule for automatic cookie refresh
4. **User-Agent**: Use "Custom Header" extension for User-Agent rotation per request
5. **TLS**: Use "Burp Bounty" or custom extension to modify TLS fingerprint
6. **Scan speed**: Scanner > Scan configuration > Audit optimization > Minimize scan speed
7. **Active scan areas**: Disable noisy checks (LDAP injection, OS command injection) if not needed

### curl

```bash
# Stealth curl wrapper function
stealth_curl() {
  local url="$1"
  shift
  curl -s -k "$url" \
    -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
    -H "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7" \
    -H "Accept-Language: en-US,en;q=0.9" \
    -H "Accept-Encoding: gzip, deflate, br, zstd" \
    -H "Cache-Control: max-age=0" \
    -H "Sec-Fetch-Dest: document" \
    -H "Sec-Fetch-Mode: navigate" \
    -H "Sec-Fetch-Site: none" \
    -H "Sec-Fetch-User: ?1" \
    -H 'Sec-CH-UA: "Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"' \
    -H "Sec-CH-UA-Mobile: ?0" \
    -H 'Sec-CH-UA-Platform: "Windows"' \
    -H "Upgrade-Insecure-Requests: 1" \
    -H "Connection: keep-alive" \
    -H "Priority: u=0, i" \
    "$@"
}
```

### gobuster

```bash
gobuster dir \
  -u "https://target.example.com" \
  -w /path/to/shuffled-wordlist.txt \
  --delay 15s \
  --threads 1 \
  --timeout 30s \
  -a "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
  --no-error \
  --hide-length \
  -s "200,301,302,307,401,403" \
  -o /tmp/gobuster-output.txt
```

Key flags:
- `--delay 15s`: 15-second delay between requests
- `--threads 1`: Single thread only
- `--no-error`: Suppress error output to avoid cluttering logs
- `-s`: Only show interesting status codes

---

## User-Agent Rotation Lists

Current as of Q1 2026. Update quarterly.

### Chrome Windows (5)
```
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0
```

### Chrome Mac (3)
```
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
```

### Chrome Linux (2)
```
Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36
```

### Firefox Windows (3)
```
Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0
Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0
Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0
```

### Firefox Mac (2)
```
Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:134.0) Gecko/20100101 Firefox/134.0
Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0
```

### Safari Mac (3)
```
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15
```

### Safari iOS (3)
```
Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1
Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1
Mozilla/5.0 (iPad; CPU OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1
```

### Edge Windows (3)
```
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.86
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.2849.80
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 Edg/129.0.2792.89
```

### Android Chrome (3)
```
Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36
Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36
Mozilla/5.0 (Linux; Android 13; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.102 Mobile Safari/537.36
```

### Other Mobile (3)
```
Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.6261.105 Mobile Safari/537.36
Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.134 Mobile/15E148 Safari/604.1
Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/134.0 Mobile/15E148 Safari/605.1.15
```

---

## Timing Profiles

| Profile | Req/Min | Jitter (seconds) | Daily Window | Session Duration | Session Rotation | Best For |
|---------|---------|-------------------|--------------|------------------|------------------|----------|
| Ultra-Stealth | 1-3 | 30-60 (gaussian) | 2 hours max | 20-30 min | After every session | Mature SOC, active threat hunting, high-value targets |
| Stealth | 5-10 | 10-30 (gaussian) | 4-8 hours | 45-90 min | Every 60 min | Standard SOC, moderate monitoring, initial reconnaissance |
| Moderate | 20-50 | 2-5 (uniform) | Continuous | 2-4 hours | Every 2 hours | After-hours testing, minimal monitoring, known weak detection |
| Aggressive | Unlimited | None | Continuous | Unlimited | None | Explicit permission for noisy testing, time-constrained assessments |
| Burst | 50-100 | 0.5-2 (uniform) | 30 min windows | 15-30 min | After every burst | Specific windows of opportunity (maintenance, high traffic events) |
| Passive | 0 (no active requests) | N/A | Continuous | N/A | N/A | OSINT, traffic analysis, DNS enumeration only |

---

## HTTP Header Templates

### Chrome 131 on Windows 11

Complete header set for navigation requests:

```
GET /target-page HTTP/2
Host: target.example.com
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Accept-Encoding: gzip, deflate, br, zstd
Accept-Language: en-US,en;q=0.9
Cache-Control: max-age=0
Connection: keep-alive
Sec-CH-UA: "Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"
Sec-CH-UA-Mobile: ?0
Sec-CH-UA-Platform: "Windows"
Sec-Fetch-Dest: document
Sec-Fetch-Mode: navigate
Sec-Fetch-Site: none
Sec-Fetch-User: ?1
Upgrade-Insecure-Requests: 1
Priority: u=0, i
```

For XHR/fetch requests from same origin:
```
GET /api/data HTTP/2
Host: target.example.com
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
Accept: application/json, text/plain, */*
Accept-Encoding: gzip, deflate, br, zstd
Accept-Language: en-US,en;q=0.9
Connection: keep-alive
Referer: https://target.example.com/page
Sec-CH-UA: "Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"
Sec-CH-UA-Mobile: ?0
Sec-CH-UA-Platform: "Windows"
Sec-Fetch-Dest: empty
Sec-Fetch-Mode: cors
Sec-Fetch-Site: same-origin
Priority: u=1, i
```

### Firefox 134 on Windows 11

```
GET /target-page HTTP/2
Host: target.example.com
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
Accept-Language: en-US,en;q=0.5
Accept-Encoding: gzip, deflate, br, zstd
Connection: keep-alive
Upgrade-Insecure-Requests: 1
Sec-Fetch-Dest: document
Sec-Fetch-Mode: navigate
Sec-Fetch-Site: none
Sec-Fetch-User: ?1
Priority: u=0, i
TE: trailers
```

Note: Firefox does NOT send `Sec-CH-UA*` headers. Including them with a Firefox UA is a fingerprint.

### Safari 18 on macOS

```
GET /target-page HTTP/2
Host: target.example.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
Accept-Language: en-US,en;q=0.9
Accept-Encoding: gzip, deflate, br
Connection: keep-alive
Sec-Fetch-Dest: document
Sec-Fetch-Mode: navigate
Sec-Fetch-Site: none
```

Note: Safari does NOT send `Sec-CH-UA*`, `Sec-Fetch-User`, `Priority`, or `Upgrade-Insecure-Requests` on all request types. Safari also does NOT support `zstd` encoding. Including these with a Safari UA is a fingerprint.

### Chrome on Android

```
GET /target-page HTTP/2
Host: target.example.com
User-Agent: Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Accept-Encoding: gzip, deflate, br, zstd
Accept-Language: en-US,en;q=0.9
Cache-Control: max-age=0
Connection: keep-alive
Sec-CH-UA: "Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"
Sec-CH-UA-Mobile: ?1
Sec-CH-UA-Platform: "Android"
Sec-Fetch-Dest: document
Sec-Fetch-Mode: navigate
Sec-Fetch-Site: none
Sec-Fetch-User: ?1
Upgrade-Insecure-Requests: 1
```

Note: `Sec-CH-UA-Mobile` is `?1` (not `?0`). `Sec-CH-UA-Platform` is `"Android"`.

### Safari on iOS

```
GET /target-page HTTP/2
Host: target.example.com
User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
Accept-Language: en-US,en;q=0.9
Accept-Encoding: gzip, deflate, br
Connection: keep-alive
Sec-Fetch-Dest: document
Sec-Fetch-Mode: navigate
Sec-Fetch-Site: none
```

Note: iOS Safari has the same header omissions as macOS Safari. No `Sec-CH-UA*`, no `zstd` encoding. The `Safari/604.1` version stays fixed on iOS regardless of OS version.

---

## SIGMA Rule References

Relevant SIGMA rules for web attack detection. Understanding these helps red teams anticipate what a mature SOC will detect.

| SIGMA Rule ID | Title | Description | Relevance |
|---------------|-------|-------------|-----------|
| `sigma/web/web_cve_2021_44228_log4j` | Log4Shell Exploitation Attempt | Detects `${jndi:` patterns in web request fields | Avoid Log4j payloads in headers; use obfuscated variants if testing |
| `sigma/web/web_sql_injection_attempt` | SQL Injection Attempt | Detects common SQLi patterns in URL parameters and POST bodies | Use encoding and tamper techniques from Detection Rule Catalog |
| `sigma/web/web_xss_in_url` | Cross-Site Scripting in URL | Detects `<script>`, `javascript:`, event handlers in URL | Use DOM-based XSS or less common event handlers |
| `sigma/web/web_path_traversal` | Path Traversal Attempt | Detects `../` sequences and known sensitive file paths | Use double encoding or application-specific file targets |
| `sigma/web/web_scanner_useragent` | Known Web Scanner User-Agent | Matches User-Agent against database of known scanners | Always use real browser User-Agents |
| `sigma/web/web_multiple_404` | Multiple 404 Errors | Threshold-based detection on 404 response rate | Pre-validate paths, keep 404 rate below threshold |
| `sigma/web/web_brute_force_login` | Brute Force Login Attempt | Multiple failed authentications from same source | Use password spraying across many accounts slowly |
| `sigma/web/web_command_injection` | Command Injection Attempt | Detects shell metacharacters and known command patterns in parameters | Use encoding, variable expansion, base64 wrapping |
| `sigma/web/web_directory_listing` | Directory Listing Enabled | Detects access to directory indexes | Not evasion-relevant; useful for recon |
| `sigma/web/web_cve_generic_exploit` | Generic Web Exploit Attempt | Broad detection for known CVE exploit patterns | Use modified PoC code, not public exploit strings |
| `sigma/web/web_access_suspicious_ext` | Suspicious File Extension Access | Detects requests for `.bak`, `.sql`, `.conf`, `.env`, `.git` | Target less common backup extensions specific to the technology stack |
| `sigma/proxy/proxy_download_susp_tld` | Suspicious TLD in Proxy Logs | Outbound connections to unusual TLDs | Use `.com`, `.net`, `.org` for C2 domains |
| `sigma/proxy/proxy_ua_mismatch` | User-Agent OS Mismatch | OS in User-Agent does not match TLS or TCP fingerprint | Ensure JA3/JA4 matches claimed browser. Use curl-impersonate |
| `sigma/network/net_dns_high_entropy` | High Entropy DNS Queries | DNS subdomain labels with high Shannon entropy | Use dictionary-word encoding for DNS exfil, not raw base64 |
| `sigma/network/net_dns_high_frequency` | High Frequency DNS Queries | Unusual volume of DNS queries to single domain | Throttle DNS exfil to < 20 queries/min, use multiple domains |
| `sigma/web/web_credential_stuffing` | Credential Stuffing Pattern | Many unique usernames, few passwords, from rotating IPs | Slow down attempts, use realistic session behavior |
| `sigma/web/web_api_enumeration` | API Endpoint Enumeration | Sequential access to API paths not linked from application | Discover endpoints passively from JS, access in realistic order |
| `sigma/web/web_ssrf_attempt` | Server-Side Request Forgery | Internal IP addresses or cloud metadata URLs in parameters | Use DNS rebinding or URL shorteners instead of direct internal IPs |
| `sigma/web/web_file_upload_suspicious` | Suspicious File Upload | Upload of executable, script, or polyglot files | Use allowed file extensions with embedded payloads |
| `sigma/web/web_jwt_none_algorithm` | JWT None Algorithm Attack | JWT tokens with `"alg": "none"` | Use algorithm confusion (RS256 to HS256) instead of none |

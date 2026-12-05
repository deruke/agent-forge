# Red Team Stealth Assessment Workflow

Provides operational security methodology for covert web application security assessments, minimizing detection while maintaining effectiveness.

## Trigger Phrases
- "red team"
- "stealth testing"
- "covert assessment"
- "avoid detection"
- "OPSEC"
- "stealthy pentest"

## Purpose
1. Plan operational security posture
2. Configure tools and traffic to blend with legitimate users
3. Maintain awareness of detection capabilities and thresholds
4. Execute testing within stealth constraints
5. Document detection avoidance methodology

## Prerequisites
- Authorized security assessment with red team scope
- Target application identified
- Detection avoidance goals defined (ultra-stealth / stealth / moderate / aggressive)

---


---

## Step 2: OPSEC Planning

### 2.1 Map Detection Surface
Enumerate the target's defensive posture before sending a single request:

| Layer | Questions to Answer |
|-------|-------------------|
| **Logging** | What access log format? Centralized or local? Retention period? |
| **WAF** | Product (Cloudflare, AWS WAF, Akamai, ModSecurity)? Mode (block vs. detect)? Custom rules? |
| **IDS/IPS** | Network-based (Suricata, Snort)? Host-based (OSSEC, Wazuh)? Signature or anomaly? |
| **SIEM** | Platform (Splunk, Sentinel, Elastic)? Correlation rules? Alert fatigue level? |
| **SOC** | Coverage hours? Analyst tier? Escalation thresholds? Mean time to investigate? |

### 2.2 Define Noise Levels

| Level | Criteria | Use When |
|-------|----------|----------|
| **Ultra-Stealth** | Indistinguishable from a single normal user. No automated tools. Manual testing only. | Active SOC with low alert fatigue, mature detection engineering |
| **Stealth** | Low-volume automated testing blended with legitimate traffic patterns. | SOC present but moderate alert fatigue, standard WAF rules |
| **Moderate** | Controlled automated scanning with rate limits and rotation. | After-hours testing, limited monitoring, or after initial stealth recon |
| **Aggressive** | Full-speed scanning, no evasion. | Explicit permission for noisy testing, or after red team objectives achieved |

### 2.3 Communication & Infrastructure
- **Communication channels**: Use pre-agreed encrypted channels (Signal, Matrix) for team coordination
- **User-Agent strategy**: Select 2-3 User-Agents matching the target's actual visitor demographics (check analytics leaks, technology stack)
- **IP reputation checks**: Verify source IPs against AbuseIPDB, VirusTotal, and Shodan before use. Avoid IPs flagged in threat intel feeds
- **Infrastructure separation**: Dedicate separate IPs for reconnaissance vs. exploitation. Never mix passive and active operations on the same source

---

## Step 3: Traffic Blending

### 3.1 Behavioral Mimicry
- **Navigation patterns**: Follow realistic browse paths. Start at the homepage, navigate through menus, visit expected pages before testing deep endpoints
- **Click timing**: Introduce 2-5 second delays between requests to simulate human reading and interaction time
- **Referer headers**: Always include a valid Referer matching the previous page in the navigation flow. Never send a deep page request with no Referer
- **Cookie state**: Maintain full cookie jars. Accept and replay all cookies including analytics trackers (GA, Hotjar, etc.) to appear as a real browser session
- **Scroll and interaction signals**: If JavaScript execution is possible, trigger scroll events, mouse movements, and focus/blur events

### 3.2 Header Authenticity
Every request must include the complete header set a real browser sends. Missing headers are the #1 fingerprint for automated tools.

Required headers for Chrome-based testing:
- `Accept` (varies by resource type)
- `Accept-Language` with quality weights
- `Accept-Encoding: gzip, deflate, br, zstd`
- `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, `Sec-Fetch-User`
- `Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`
- `Upgrade-Insecure-Requests: 1` (for navigation requests)
- `Connection: keep-alive`
- `Priority` header (newer Chrome versions)

### 3.3 Request Distribution
- **Working hours**: Align testing with the target's business hours and timezone. Traffic at 3 AM local time is anomalous
- **Noise padding**: Intersperse testing requests with benign requests to static assets (CSS, JS, images) at a 3:1 ratio (benign:test)
- **Gaussian intervals**: Use normally distributed delays centered on the target interval rather than fixed delays. A fixed 5-second delay is itself a fingerprint
- **Randomized wordlists**: Shuffle wordlists before use. Sequential alphabetical directory enumeration is trivially detectable

### 3.4 Full Realistic Header Example

```bash
curl -s -k "https://target.example.com/api/v2/users" \
  -H "Host: target.example.com" \
  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
  -H "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8" \
  -H "Accept-Language: en-US,en;q=0.9" \
  -H "Accept-Encoding: gzip, deflate, br, zstd" \
  -H "Sec-Fetch-Dest: document" \
  -H "Sec-Fetch-Mode: navigate" \
  -H "Sec-Fetch-Site: same-origin" \
  -H "Sec-Fetch-User: ?1" \
  -H "Sec-CH-UA: \"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"" \
  -H "Sec-CH-UA-Mobile: ?0" \
  -H "Sec-CH-UA-Platform: \"Windows\"" \
  -H "Upgrade-Insecure-Requests: 1" \
  -H "Referer: https://target.example.com/dashboard" \
  -H "Connection: keep-alive" \
  -H "Cookie: session=<valid_session>; _ga=GA1.2.123456789.1700000000" \
  -H "Priority: u=0, i"
```

---

## Step 4: Timing-Based Evasion

### 4.1 Testing Window Selection
- Identify peak traffic hours from passive reconnaissance (search engine cache, Wayback Machine, social media posting patterns)
- Schedule active testing during peak hours when additional requests are least anomalous
- Avoid testing during maintenance windows when staff may be actively monitoring logs
- Consider timezone differences between the red team and target organization

### 4.2 Scan Rate Profiles

| Profile | Requests/Min | Jitter Range | Max Daily Window | Session Duration | Notes |
|---------|-------------|--------------|------------------|-----------------|-------|
| **Ultra-Stealth** | 1-3 | 30-60s gaussian | 2 hours | 20-30 min | Manual-equivalent. Single browser session. No parallel connections. |
| **Stealth** | 5-10 | 10-30s gaussian | 4-8 hours | 45-90 min | Low-volume automation. Rotate sessions every 60 min. |
| **Moderate** | 20-50 | 2-5s uniform | Continuous | 2-4 hours | Standard assessment pace. Rotate IPs every 2 hours. |
| **Aggressive** | No limit | None | Continuous | Unlimited | Full-speed. Only when detection is irrelevant. |

### 4.3 Session Management
- **Session rotation**: Create new sessions at profile-defined intervals. Let old sessions expire naturally (do not explicitly log out)
- **Duration limits**: No single session should exceed the profile's session duration. Longer sessions increase correlation risk
- **Parallel sessions**: Ultra-stealth allows 1 session only. Stealth allows 2. Moderate allows 3-5. Aggressive is unlimited
- **IP rotation**: Rotate source IPs on session boundaries, not mid-session. Mid-session IP changes are a strong anomaly signal
- **Cookie refresh**: On session rotation, clear all cookies and re-establish from a clean navigation flow

---

## Step 5: Log Awareness

### 5.1 What Gets Logged

| Log Source | Typically Captures | Risk Level |
|------------|-------------------|------------|
| **Web server access logs** | IP, timestamp, method, URI, status, User-Agent, Referer, response size | Medium -- reviewed on incident |
| **WAF logs** | All access log fields + rule matches, block decisions, anomaly scores | High -- actively monitored |
| **Application logs** | Authentication events, authorization failures, input validation errors, business logic events | High -- often feeds SIEM |
| **SIEM** | Correlated events from all sources, enriched with threat intel | Critical -- triggers investigations |
| **CDN/Load balancer** | Full request metadata, TLS fingerprints, geographic data | Medium -- often overlooked by defenders |

### 5.2 Minimize Footprint
- **Avoid 404s**: Pre-validate paths using passive reconnaissance (sitemaps, JS files, Wayback Machine) before requesting them. Every 404 is a log entry with no return
- **Prefer POST body over URL parameters**: URL parameters are logged in access logs by default. POST bodies typically are not
- **Use HEAD requests sparingly**: HEAD requests to non-static resources are unusual for browsers and flag as scanner activity
- **Limit response size probing**: Avoid requesting the same resource repeatedly with different parameters. Use a single well-crafted request
- **Clean up artifacts**: If you create test accounts, files, or data during testing, track them for removal

### 5.3 Log Injection Testing
Test whether log entries can be manipulated (useful for covering tracks or as an attack vector):
- **User-Agent injection**: Insert CRLF sequences (`%0d%0a`) in User-Agent to create fake log entries
- **Format string injection**: Test `%s`, `%x`, `%n` in logged fields if the application uses C-based logging
- **Log forging**: Inject fake timestamps or IP addresses in headers that may be logged (X-Forwarded-For)
- **SIEM evasion**: Test whether multi-line log entries break SIEM parsing

### 5.4 Alert Thresholds (Common Defaults)
Know these to stay under them:

| Detection | Common Threshold | Stay Under |
|-----------|-----------------|------------|
| WAF block rate | 5-10 blocks/min triggers escalation | < 2 blocks/min |
| Failed login rate | 5-10 failures/5 min per account | < 3 failures/5 min |
| 404 rate | 20-50/min flags scanning | < 5/min |
| SIEM correlation | 3+ rule matches in 10 min | < 2 matches/10 min |
| Anomaly score | Cumulative score > threshold | Reset by rotating sessions |
| Geographic anomaly | Login from new country | Use IPs in expected geography |

---

## Step 6: Detection Engineering Awareness

For each attack class, understand the detection logic AND the corresponding evasion. Never use an attack without understanding how it is detected.

### 6.1 SQL Injection Detection & Evasion

| # | Detection Rule | Detection Logic | Evasion Technique |
|---|---------------|----------------|-------------------|
| 1 | Keyword matching | Regex for `UNION SELECT`, `OR 1=1`, `DROP TABLE` | Use case variation (`uNiOn SeLeCt`), inline comments (`UN/**/ION`), equivalent functions |
| 2 | Single-quote anomaly | Count of `'` characters in parameter exceeds baseline | Use double-quote contexts, numeric injection without quotes, `CHAR()` function |
| 3 | Stacked query detection | Presence of `;` followed by SQL keyword | Use `IF()`, `CASE WHEN`, subqueries instead of stacked queries |
| 4 | Time-based detection | Response time anomaly from `SLEEP()`, `WAITFOR` | Use `BENCHMARK(10000000,SHA1('x'))`, heavy computation queries, or conditional errors instead of time delays |
| 5 | WAF signature match | Known sqlmap tamper patterns, common payloads | Write custom payloads. Use database-specific syntax. Encode with uncommon schemes (double URL, Unicode) |

### 6.2 XSS Detection & Evasion

| # | Detection Rule | Detection Logic | Evasion Technique |
|---|---------------|----------------|-------------------|
| 1 | Script tag detection | Regex for `<script`, `javascript:`, `on\w+=` | Use SVG elements (`<svg onload=>`), `<img src=x onerror=>`, `<details open ontoggle=>` |
| 2 | Encoding detection | Blocks HTML entities, URL encoding of XSS patterns | Use double encoding, mixed encoding, or polyglot payloads that bypass normalization order |
| 3 | CSP violation monitoring | Reports on inline script execution attempts | Use CSP-compatible vectors: existing script gadgets, JSONP endpoints, Angular template injection |

### 6.3 Scanner Fingerprint Detection & Evasion

| # | Detection Rule | Detection Logic | Evasion Technique |
|---|---------------|----------------|-------------------|
| 1 | Known User-Agent strings | Match against database of scanner UAs (sqlmap, Nikto, Nessus) | Use current real browser User-Agent strings. Never use default tool UAs |
| 2 | Request pattern analysis | Sequential path enumeration, fixed timing, missing headers | Randomize wordlists, use gaussian timing, include full browser header set |
| 3 | TLS fingerprinting (JA3/JA4) | Match TLS handshake against known tool fingerprints | Use `curl-impersonate` or a real browser via Playwright/Puppeteer. Standard curl has a distinct JA3 |

### 6.4 Directory Traversal Detection & Evasion

| # | Detection Rule | Detection Logic | Evasion Technique |
|---|---------------|----------------|-------------------|
| 1 | Dot-dot-slash detection | Regex for `../`, `..\`, URL-encoded variants | Use absolute paths, `....//` (double encoding), or null byte injection on legacy systems |
| 2 | Sensitive file access | Requests for `/etc/passwd`, `web.config`, `.env` | Target application-specific files that are not in default rule sets |
| 3 | Path normalization bypass | Block after URL decoding | Use overlong UTF-8 encoding, double URL encoding, or OS-specific path syntax (`..%c0%af`) |

### 6.5 Rate-Based Detection & Evasion

| # | Detection Rule | Detection Logic | Evasion Technique |
|---|---------------|----------------|-------------------|
| 1 | Requests per second | Count requests from single IP exceeding threshold | Distribute across multiple IPs. Use residential proxies for realistic IP reputation |
| 2 | Unique path count | Distinct URIs from single IP in time window | Pad with repeated requests to known-good paths. Keep unique path ratio low |
| 3 | Error rate spike | 4xx/5xx responses exceeding percentage threshold | Pre-validate paths passively. Test only confirmed-existing endpoints. Accept lower coverage for lower noise |

---

## Step 7: C2 Considerations

### 7.1 Communication Channels

| Channel | Stealth Level | Bandwidth | Detection Risk |
|---------|--------------|-----------|----------------|
| **DNS tunneling** | High | Low (< 1 KB/s) | Detected by DNS analytics (query length, entropy, frequency) |
| **HTTPS to CDN** | Very High | High | Blends with normal traffic. Use domain fronting or legitimate CDN domains |
| **WebSocket** | High | Medium-High | Persistent connections may flag if target doesn't normally use WebSocket |
| **Application endpoints** | Very High | Medium | Abuse existing API endpoints for data transport. Highest blend potential |
| **Cloud storage** | High | High | Use legitimate cloud services (S3, Azure Blob) as dead drops |

### 7.2 Data Exfiltration Methods
- **DNS encoding**: Base32/Base64 encode data in DNS subdomain labels. Keep queries under 253 chars total, labels under 63 chars. Use legitimate-looking domain names
- **HTTPS exfiltration**: POST to attacker-controlled endpoints disguised as analytics, telemetry, or CDN requests
- **Steganography**: Embed data in images uploaded through legitimate application features. Use LSB encoding for minimal visual change
- **Chunked transfer**: Break large data sets into small chunks (< 500 bytes) transmitted over extended periods
- **Application-native**: Use the target application's own features (email, file sharing, messaging) if available

### 7.3 Beaconing Configuration
- **Jitter**: Always add 20-50% jitter to beacon intervals. Fixed intervals are trivially detected
- **Working hours mode**: Beacon only during target's business hours. Silent nights and weekends
- **Low frequency**: 30-60 minute intervals for persistent access. Shorter intervals only during active operations
- **Protocol rotation**: Alternate between DNS and HTTPS beacons to avoid pattern detection
- **Kill switch**: Pre-configure an abort signal to immediately cease all beaconing if compromised

---

## Step 8: Social Engineering Pretexts

### 8.1 Pretext Development
- Research the target organization's culture, terminology, and communication style
- Develop pretexts aligned with red team scope authorization:
  - IT support requesting credential verification
  - Vendor onboarding requiring portal access
  - New employee needing system access setup
  - External auditor requesting documentation
- Validate pretexts against OSINT findings (LinkedIn, company website, job postings)
- Prepare supporting materials (fake email signatures, company templates, reference names from OSINT)

### 8.2 Credential Management
- Store acquired credentials in an encrypted vault (KeePassXC, not plaintext)
- Document credential source, acquisition method, and timestamp
- Track credential usage to avoid triggering impossible-travel or anomalous-login alerts
- Never reuse credentials across unrelated targets
- Securely destroy credentials at engagement end per rules of engagement

### 8.3 Operational Timeline
- Phase 1 (Days 1-3): Passive reconnaissance and pretext preparation
- Phase 2 (Days 4-7): Initial access attempts using lowest-noise methods first
- Phase 3 (Days 8-14): Escalation and lateral movement within stealth constraints
- Phase 4 (Days 15-20): Objective execution and data staging
- Phase 5 (Days 21+): Cleanup, artifact removal, and reporting

---

## Integration Notes

- When RunAssessment goal is "red team", this workflow wraps all assessment phases with stealth controls
- Tool configurations defined here override defaults in ReconWorkflow, TestingWorkflow, and ExploitWorkflow
- All User-Agent strings, timing profiles, and header templates reference `RedTeamReference.md` for current values
- Stealth level cascades: if a detection event occurs, automatically step down one noise level
- All findings must be documented with the stealth level active at time of discovery

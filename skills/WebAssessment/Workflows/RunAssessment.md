# RunAssessment Workflow

Master orchestrator for a full web application security assessment. Chains understanding, threat modeling, and multi-phase penetration testing using parallel agent delegation.

## Trigger Phrases

- "full assessment"
- "run web assessment"
- "complete security assessment"
- "full web app pentest"
- "end-to-end assessment"

## Purpose

Orchestrate a complete web application security assessment by:
1. Establishing scope and authorization
2. Running parallel reconnaissance
3. Building application understanding
4. Generating a prioritized threat model
5. Executing targeted vulnerability testing with parallel agents
6. Conditionally testing advanced attack surfaces (cloud, AI/ML, WAF)
7. Generating a comprehensive report


## Audit Logging Standard

All agents spawned during this assessment MUST log significant tool executions and findings. Each agent writes a summary file to its output directory upon completion.

Format for audit entries (append to `{ENGAGEMENT_DIR}/audit.jsonl`):
```json
{"timestamp": "ISO-8601", "phase": "N", "agent": "name", "tool": "tool_name", "command": "exact command", "target": "target", "result": "brief result", "output_file": "relative path"}
```

## Step 2: Resolve Scope Input

Determine the scope. Scope may be provided as:

**Option A: Direct URL(s)**
User provided target URLs inline. Collect them.

**Option B: Scope file**
User referenced a file. Read and extract all target URLs/domains.

**Option C: Client name only**
Note that scope details will be collected during the authorization gate.

Normalize scope into a structured list:
```
Target URL: https://app.example.com
Additional URLs: https://api.example.com, https://admin.example.com
Credentials: [if provided for authenticated testing]
```

## Step 3: Authorization Gate

**HARD STOP. Do not proceed without explicit user confirmation.**

Use AskUserQuestion to present:

"Before starting any active testing, I need to confirm authorization and collect engagement details.

1. Do you have written authorization to test these targets? (SOW, pentest agreement, or documented asset ownership)
2. What is the client name for this engagement?
3. What is today's engagement date? (or confirm: {current date})
4. Is the scope you provided complete?
5. Are there any targets explicitly OUT of scope?
6. Do you have credentials for authenticated testing? (username/password, API keys, tokens)
7. Are there any testing restrictions? (hours, rate limits, no active exploitation)
8. Assessment goal: standard pentest OR red team (stealth)?
9. Any prior engagement data to resume from?

Confirm authorization and provide any missing details to proceed."

Do not continue until user provides explicit authorization. Record:
- `CLIENT_NAME` — sanitized for filesystem (lowercase, hyphens)
- `ENGAGEMENT_DATE` — YYYY-MM-DD
- `TARGET_URLS` — list of in-scope URLs
- `CREDENTIALS` — authentication details (if any)
- `OUT_OF_SCOPE` — excluded targets
- `RESTRICTIONS` — timing, rate, or methodology restrictions
- `ASSESSMENT_GOAL` — "standard" or "redteam"
- `RESUME_PHASE` — which phase to start from (default: 1)

## Step 4: Initialize Engagement Directory

Create the engagement directory structure:

```bash
ENGAGEMENT_DIR=~/.claude/skills/WebAssessment/Data/{CLIENT_NAME}-{ENGAGEMENT_DATE}
mkdir -p "$ENGAGEMENT_DIR"/{recon,understanding,threat-model,testing/{auth,injection,access-control,api,advanced},findings,report}
```

Write scope to engagement directory:
```bash
cat > "$ENGAGEMENT_DIR/scope.md" << 'SCOPE'
# Engagement Scope
- Client: {CLIENT_NAME}
- Date: {ENGAGEMENT_DATE}
- Targets: {TARGET_URLS}
- Credentials: {CREDENTIALS or "None provided"}
- Out of Scope: {OUT_OF_SCOPE or "None"}
- Restrictions: {RESTRICTIONS or "None"}
- Goal: {ASSESSMENT_GOAL}
SCOPE
```

Initialize audit log:
```bash
echo '{"timestamp": "'$(date -u +%Y-%m-%dT%H:%M:%SZ)'", "phase": "0", "agent": "orchestrator", "tool": "init", "command": "mkdir engagement dir", "target": "'$ENGAGEMENT_DIR'", "result": "initialized", "output_file": "scope.md"}' >> "$ENGAGEMENT_DIR/audit.jsonl"
```

Send progress notification:

## Step 5: Determine Starting Phase

If user indicated resume in Step 3, skip to that phase. Check for existing output:
- If `recon/` has files → Phase 1 may be complete
- If `understanding/` has files → Phase 2 may be complete
- If `threat-model/` has files → Phase 3 may be complete
- If `testing/` has files → Phase 4 may be complete
- If `findings/` has files → Phase 5 may be complete

If resuming, inform user which phases will be skipped.

---

## Phase 1: Reconnaissance (Fan-Out, 3 Parallel Agents)

If assessment goal is "redteam", apply stealth controls from RedTeamStealth workflow throughout all phases.

Launch all three Phase 1 agents simultaneously:

**Phase 1, Agent A: Subdomain Enumeration + DNS (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 1 subdomain and DNS reconnaissance for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/recon/
> Target: {TARGET_URLS}
>
> Execute the following using Recon skill tools at ~/.claude/skills/Recon/Tools/:
>
> 1. For each domain in scope, run SubdomainEnum.ts to enumerate subdomains via certificate transparency and wordlist. Save to recon/subdomains.txt.
>
> 2. For each domain, run DnsUtils.ts to collect A, AAAA, MX, NS, TXT, CNAME, SOA records. Save to recon/dns-results.md.
>
> 3. Check for email security misconfigurations (SPF, DMARC, DKIM). Save to recon/email-security.md.
>
> 4. Run PortScan.ts against all resolved hosts for web ports (80, 443, 8080, 8443, 8000, 3000). Save to recon/port-scan.txt.
>
> If a tool is not installed, log "TOOL NOT AVAILABLE: {tool}" to recon/errors.log and continue.
>
> After completion, write recon/phase1-dns-summary.md with key findings.

**Phase 1, Agent B: Content Discovery + JavaScript Analysis (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 1 content discovery and JavaScript analysis for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/recon/
> Target: {TARGET_URLS}
>
> Execute the following:
>
> 1. Run EndpointDiscovery.ts at ~/.claude/skills/Recon/Tools/EndpointDiscovery.ts against each target URL to extract JavaScript endpoints. Save to recon/js-endpoints.txt.
>
> 2. Run PathDiscovery.ts at ~/.claude/skills/Recon/Tools/PathDiscovery.ts against each target for directory/file discovery. Save to recon/paths.txt.
>
> 3. Manually check for common sensitive paths:
>    - /.git, /.env, /robots.txt, /sitemap.xml, /.well-known/
>    - /api, /swagger, /api-docs, /graphql, /graphiql
>    - /admin, /dashboard, /wp-admin, /phpmyadmin
>    Save found paths to recon/sensitive-paths.md.
>
> 4. Download and analyze main JavaScript bundles for:
>    - API endpoints and routes
>    - Hardcoded credentials or API keys
>    - Authentication logic
>    - Hidden functionality
>    Save to recon/js-analysis.md.
>
> After completion, write recon/phase1-content-summary.md.

**Phase 1, Agent C: OSINT + Technology Fingerprinting (Intern)**

Spawn an Intern agent with this instruction:

> You are performing Phase 1 OSINT and technology fingerprinting for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/recon/
> Target: {TARGET_URLS}
> Client name: {CLIENT_NAME}
>
> Execute the following:
>
> 1. Technology detection: Visit each target URL and identify:
>    - Frontend framework (React, Vue, Angular, etc.)
>    - Backend technology (response headers, cookies, error pages)
>    - Web server (Apache, Nginx, IIS, etc.)
>    - CDN/WAF (CloudFlare, Akamai, AWS WAF, etc.)
>    - Authentication method (session cookies, JWT, OAuth, SAML)
>    - Third-party services (analytics, payment, chat)
>    Save to recon/technology-stack.md.
>
> 2. WAF detection: Check for WAF presence using response headers and behavior.
>    If WAF detected, note the vendor and version in recon/waf-detected.md.
>    This will trigger the WafEvasion workflow in later phases.
>
> 3. Cloud provider detection: Check if the target is hosted on AWS, Azure, GCP, etc.
>    If cloud-native indicators found, note in recon/cloud-detected.md.
>    This will trigger CloudNativeTesting in Phase 5.
>
> 4. AI/ML component detection: Check for chatbots, AI features, LLM integrations.
>    If AI features detected, note in recon/ai-detected.md.
>    This will trigger AiMlTesting in Phase 5.
>
> 5. Google dorking for the target domain:
>    - site:{domain} filetype:pdf OR filetype:docx
>    - site:{domain} inurl:admin OR inurl:login
>    - site:{domain} ext:sql OR ext:bak OR ext:conf
>    Save results to recon/google-dorks.md.
>
> After completion, write recon/phase1-osint-summary.md.

### Wait for Phase 1

Wait for all three agents to complete. Log completion status. If an agent fails, log and continue.


---

## Phase 2: Application Understanding (Sequential, Depends on Phase 1)

**Phase 2, Agent: Application Understanding (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 2 application understanding for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/understanding/
>
> Read the Phase 1 reconnaissance output from {ENGAGEMENT_DIR}/recon/ to build context.
>
> Execute the UnderstandApplication workflow from ~/.claude/skills/WebAssessment/Workflows/UnderstandApplication.md against the target application.
>
> Use the reconnaissance data to inform your analysis. Include:
> - Executive summary (purpose, industry, user base, critical functions)
> - Technology stack (from recon/technology-stack.md + your analysis)
> - User roles and access levels
> - User flows with sensitive data handling
> - Attack surface mapping (entry points, APIs, file uploads, websockets)
> - Authentication and session management analysis
>
> If credentials were provided ({CREDENTIALS}), use them for authenticated analysis.
>
> Save the complete application understanding to understanding/understanding.md.
> Write a brief summary to understanding/phase2-summary.md.

Wait for Phase 2 agent to complete.


---

## Phase 3: Threat Model (Sequential, Depends on Phase 2)

**Phase 3, Agent: Threat Model Generation (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 3 threat modeling for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/threat-model/
>
> Read the application understanding from {ENGAGEMENT_DIR}/understanding/understanding.md.
>
> Execute the CreateThreatModel workflow from ~/.claude/skills/WebAssessment/Workflows/CreateThreatModel.md.
>
> Generate a prioritized threat model including:
> - Executive summary with threat counts by severity
> - Attack paths (multi-step scenarios)
> - Prioritized test plan ordered by risk score
> - Tool suggestions per threat
> - OWASP/CWE mappings for each threat
>
> Save to threat-model/threat-model.md.
> Write a brief summary to threat-model/phase3-summary.md including total threat count and top 5 threats.

Wait for Phase 3 agent to complete.

---

## Phase 3→4 Gate: Authorization for Active Testing

**HARD STOP before active vulnerability testing.**

Use AskUserQuestion:

"Threat model complete. {N} threats identified ({critical} Critical, {high} High, {medium} Medium, {low} Low).

Top threats:
1. {threat 1}
2. {threat 2}
3. {threat 3}

The threat model is saved at: {ENGAGEMENT_DIR}/threat-model/threat-model.md

Ready to begin active vulnerability testing against {TARGET_URLS}?
- This will send potentially malicious payloads to the target
- Confirm you want to proceed with active testing"

Do not proceed until user confirms.


---

## Phase 4: Vulnerability Testing (Fan-Out, 4 Parallel Agents)

Read the threat model from {ENGAGEMENT_DIR}/threat-model/threat-model.md to inform testing prioritization.

If WAF was detected in Phase 1 (recon/waf-detected.md exists), read the WafEvasion workflow at ~/.claude/skills/WebAssessment/Workflows/WafEvasion.md and instruct all Phase 4 agents to apply WAF bypass techniques.

If assessment goal is "redteam", instruct all agents to apply stealth controls from RedTeamStealth workflow.

Launch all four Phase 4 agents simultaneously:

**Phase 4, Agent A: Authentication + Session Testing (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 4 authentication and session security testing for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/testing/auth/
> Target: {TARGET_URLS}
> Credentials: {CREDENTIALS}
> Threat model: {ENGAGEMENT_DIR}/threat-model/threat-model.md
> {IF WAF DETECTED: Apply WAF evasion techniques from ~/.claude/skills/WebAssessment/Workflows/WafEvasion.md. WAF type: {WAF_TYPE}}
> {IF REDTEAM: Apply stealth controls from ~/.claude/skills/WebAssessment/Workflows/RedTeamStealth.md}
>
> Read the threat model and focus on authentication and session-related threats. Test:
>
> 1. Username enumeration (login error message differences, timing attacks)
> 2. Password policy assessment (minimum length, complexity, common passwords)
> 3. Brute force protection (account lockout, rate limiting, CAPTCHA)
> 4. Session management:
>    - Session token randomness and entropy
>    - Session fixation
>    - Session hijacking (cookie flags: HttpOnly, Secure, SameSite)
>    - Session timeout and invalidation
>    - Concurrent session handling
> 5. Authentication bypass:
>    - Default credentials
>    - SQL injection in login
>    - Authentication logic flaws
>    - Password reset vulnerabilities
>    - MFA bypass (if MFA present)
> 6. JWT analysis (if JWT used):
>    - Algorithm confusion (none, HS256 vs RS256)
>    - Key brute force
>    - Token expiration
>    - Claim manipulation
> 7. OAuth/SAML (if present):
>    - Redirect URI manipulation
>    - State parameter validation
>    - Token leakage
>
> For each finding, create a file in {ENGAGEMENT_DIR}/findings/ named {Severity}-{NN}-{short-title}.md with:
> - Title, Severity, CVSS score
> - CWE/OWASP reference
> - Affected endpoint(s)
> - Observation (what was found)
> - Evidence (exact requests/responses)
> - Reproduction steps
> - Recommendation
>
> Write testing/auth/phase4-auth-summary.md when complete.

**Phase 4, Agent B: Injection Testing (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 4 injection vulnerability testing for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/testing/injection/
> Target: {TARGET_URLS}
> Credentials: {CREDENTIALS}
> Threat model: {ENGAGEMENT_DIR}/threat-model/threat-model.md
> {IF WAF DETECTED: Apply WAF evasion. WAF type: {WAF_TYPE}}
> {IF REDTEAM: Apply stealth controls}
>
> Read the threat model and focus on injection-related threats. Test:
>
> 1. SQL Injection:
>    - Error-based, UNION-based, blind boolean, blind time-based
>    - All input parameters (GET, POST, headers, cookies)
>    - Tool: sqlmap with appropriate tamper scripts
> 2. Cross-Site Scripting (XSS):
>    - Reflected, stored, DOM-based
>    - All input fields, URL parameters, headers
>    - Tool: manual testing + XSStrike/Dalfox if available
> 3. Cross-Site Request Forgery (CSRF):
>    - Token presence and validation
>    - State-changing operations without CSRF protection
> 4. Server-Side Request Forgery (SSRF):
>    - URL input parameters
>    - File import/fetch features
>    - Webhook configurations
> 5. Server-Side Template Injection (SSTI):
>    - Template syntax in inputs ({{7*7}}, ${7*7}, #{7*7})
>    - Identify template engine
> 6. Command Injection:
>    - OS command injection in all parameters
>    - Blind command injection (time-based)
> 7. XML External Entity (XXE):
>    - If XML input accepted
>    - File upload with XML (SVG, DOCX)
> 8. Local File Inclusion / Path Traversal:
>    - File path parameters
>    - Directory traversal sequences
>
> For each finding, create a file in {ENGAGEMENT_DIR}/findings/ named {Severity}-{NN}-{short-title}.md.
> Write testing/injection/phase4-injection-summary.md when complete.

**Phase 4, Agent C: Access Control + Business Logic (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 4 access control and business logic testing for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/testing/access-control/
> Target: {TARGET_URLS}
> Credentials: {CREDENTIALS}
> Threat model: {ENGAGEMENT_DIR}/threat-model/threat-model.md
>
> Read the threat model and focus on access control and business logic threats. Test:
>
> 1. Horizontal Privilege Escalation:
>    - IDOR (Insecure Direct Object References) on all object IDs
>    - Access other users' data by manipulating IDs, UUIDs, filenames
> 2. Vertical Privilege Escalation:
>    - Access admin functions as regular user
>    - Forced browsing to admin endpoints
>    - Role parameter manipulation
> 3. Missing Function-Level Access Control:
>    - API endpoints without authorization checks
>    - Admin API accessible to regular users
> 4. Business Logic Flaws:
>    - Workflow bypass (skip steps in multi-step processes)
>    - Price manipulation (modify prices client-side)
>    - Race conditions (simultaneous requests for one-time operations)
>    - Negative quantity/amount handling
> 5. File Upload:
>    - Unrestricted file types (upload .php, .jsp, .aspx)
>    - Content-Type bypass
>    - Filename manipulation (path traversal in filename)
>    - File size limits
>    - Uploaded file execution
> 6. Security Headers:
>    - Content-Security-Policy
>    - X-Frame-Options / Clickjacking
>    - HSTS
>    - X-Content-Type-Options
>    - CORS misconfiguration
> 7. Information Disclosure:
>    - Verbose error messages
>    - Stack traces
>    - Debug endpoints
>    - Comments in HTML/JS source
>    - Version disclosure in headers
>
> For each finding, create a file in {ENGAGEMENT_DIR}/findings/.
> Write testing/access-control/phase4-access-summary.md when complete.

**Phase 4, Agent D: API Security Testing (Pentester)**

Spawn a Pentester agent with this instruction:

> You are performing Phase 4 API security testing for an authorized web application security assessment against {CLIENT_NAME}.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Output directory: {ENGAGEMENT_DIR}/testing/api/
> Target: {TARGET_URLS}
> Credentials: {CREDENTIALS}
> Threat model: {ENGAGEMENT_DIR}/threat-model/threat-model.md
> JS endpoints: {ENGAGEMENT_DIR}/recon/js-endpoints.txt
> Discovered paths: {ENGAGEMENT_DIR}/recon/paths.txt
>
> Read the threat model and recon data. Focus on API-specific threats. Test:
>
> 1. API Authentication:
>    - Missing authentication on endpoints
>    - Broken authentication (token validation, expiration)
>    - API key exposure and validation
> 2. BOLA (Broken Object-Level Authorization):
>    - Manipulate object IDs in API requests
>    - Access other users' resources via API
> 3. Excessive Data Exposure:
>    - API responses returning more data than needed
>    - Sensitive fields in responses (passwords, tokens, PII)
> 4. Mass Assignment:
>    - Add extra fields to POST/PUT requests (role, isAdmin, price)
>    - Check if server processes unexpected fields
> 5. Rate Limiting:
>    - API rate limiting presence and effectiveness
>    - Brute force via API
> 6. GraphQL (if detected):
>    - Introspection query enabled
>    - Query depth attacks
>    - Batching attacks
>    - Field suggestion enumeration
>    - Authorization bypass via nested queries
> 7. WebSocket (if detected):
>    - Authentication on WebSocket connections
>    - Input validation on WebSocket messages
>    - Cross-Site WebSocket Hijacking
> 8. API Documentation Exposure:
>    - Swagger/OpenAPI specs accessible
>    - API documentation revealing internal endpoints
>
> For each finding, create a file in {ENGAGEMENT_DIR}/findings/.
> Write testing/api/phase4-api-summary.md when complete.

### Wait for Phase 4

Wait for all four agents. Log completion.


---

## Phase 5: Advanced Testing (Conditional Fan-Out)

Check Phase 1 detection files to determine which advanced testing workflows to invoke:

### 5.1 Cloud-Native Testing (Conditional)
If `{ENGAGEMENT_DIR}/recon/cloud-detected.md` exists:

Spawn a Pentester agent:
> Execute the CloudNativeTesting workflow from ~/.claude/skills/WebAssessment/Workflows/CloudNativeTesting.md against {TARGET_URLS}.
> Read the cloud detection data from {ENGAGEMENT_DIR}/recon/cloud-detected.md.
> Output findings to {ENGAGEMENT_DIR}/testing/advanced/cloud-native/.
> Create finding files in {ENGAGEMENT_DIR}/findings/.

### 5.2 AI/ML Testing (Conditional)
If `{ENGAGEMENT_DIR}/recon/ai-detected.md` exists:

Spawn a Pentester agent:
> Execute the AiMlTesting workflow from ~/.claude/skills/WebAssessment/Workflows/AiMlTesting.md against {TARGET_URLS}.
> Read the AI detection data from {ENGAGEMENT_DIR}/recon/ai-detected.md.
> Output findings to {ENGAGEMENT_DIR}/testing/advanced/ai-ml/.
> Create finding files in {ENGAGEMENT_DIR}/findings/.
> For deep prompt injection testing, delegate to ~/.claude/skills/PromptInjection/SKILL.md.

### 5.3 WAF Deep Testing (Conditional)
If `{ENGAGEMENT_DIR}/recon/waf-detected.md` exists AND Phase 4 agents reported WAF blocking:

Spawn a Pentester agent:
> Execute the WafEvasion workflow from ~/.claude/skills/WebAssessment/Workflows/WafEvasion.md.
> Systematically test bypass techniques against the detected WAF.
> Document which bypasses work for which payload types.
> Output to {ENGAGEMENT_DIR}/testing/advanced/waf-evasion/.
> Re-test any Phase 4 findings that were blocked by the WAF using discovered bypasses.

If none of the detection files exist, skip Phase 5 and proceed to Phase 6.

Wait for any Phase 5 agents to complete.


---

## Phase 6: Report Generation (Pipeline)

Spawn an Intern agent:

> Execute the GenerateWebReport workflow from ~/.claude/skills/WebAssessment/Workflows/GenerateWebReport.md.
>
> Engagement directory: {ENGAGEMENT_DIR}
> Client name: {CLIENT_NAME}
> Engagement date: {ENGAGEMENT_DATE}
>
> Read all findings from {ENGAGEMENT_DIR}/findings/.
> Read all phase summaries from the engagement directory.
> Generate the complete assessment report at {ENGAGEMENT_DIR}/report/report.md.

Wait for report generation to complete.

---

## Completion

Send final notification:


Report to user:
```
Assessment complete for {CLIENT_NAME}.

Findings summary:
- Critical: {N}
- High: {N}
- Medium: {N}
- Low: {N}
- Informational: {N}

Report: {ENGAGEMENT_DIR}/report/report.md
Findings: {ENGAGEMENT_DIR}/findings/
Full engagement data: {ENGAGEMENT_DIR}/
```

---

## Error Handling

- **Tool not installed:** Log to phase errors.log, continue with alternatives
- **Agent failure/timeout:** Log failure, continue with downstream phases if enough data exists
- **WAF blocking all testing:** Invoke WafEvasion workflow, retry blocked tests with bypasses
- **No credentials for authenticated testing:** Test unauthenticated attack surface only, note limitation in report
- **Empty upstream output:** Wait up to 5 minutes, then proceed with available data

## Resuming a Partial Assessment

- **Resume from Phase 2:** Read existing recon/ data
- **Resume from Phase 3:** Read existing understanding/ data
- **Resume from Phase 4:** Re-run authorization gate, read threat model
- **Resume from Phase 5:** Read existing testing/ and findings/ data
- **Resume from Phase 6:** Go directly to report generation

Always re-run the authorization gate when resuming. Never skip it.

## Progress Reporting

Report at each milestone:
```
Phase {N} complete: {summary}
- Key findings: {count and highlights}
- Output: {directory}
Next: {what starts next}
```

## Integration Notes

- Reads workflows: UnderstandApplication, CreateThreatModel, WafEvasion, CloudNativeTesting, AiMlTesting, RedTeamStealth, GenerateWebReport
- Uses Recon skill tools: SubdomainEnum, DnsUtils, PortScan, EndpointDiscovery, PathDiscovery
- Delegates to PromptInjection skill when AI/ML testing is triggered
- All findings use standardized format in {ENGAGEMENT_DIR}/findings/

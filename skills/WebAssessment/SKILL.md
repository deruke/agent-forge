---
name: WebAssessment
description: Web security assessment. USE WHEN web assessment, pentest, security testing, vulnerability scan.
---

# WebAssessment Skill

Security assessment infrastructure integrating reconnaissance, threat modeling, and vulnerability testing.


## Workflow Routing

| Trigger | Workflow |
|---------|----------|
| "full assessment", "run web assessment", "complete security assessment" | RunAssessment |
| "understand application", "what does this app do", "map the application" | UnderstandApplication |
| "threat model", "attack scenarios", "how would I attack" | CreateThreatModel |
| "pentest", "security assessment", "test for vulnerabilities" | Pentest/MasterMethodology |
| "WAF bypass", "WAF evasion", "bypass the WAF", "evade detection" | WafEvasion |
| "cloud security", "kubernetes testing", "container security", "cloud native" | CloudNativeTesting |
| "AI security", "LLM testing", "ML testing", "test AI features" | AiMlTesting |
| "red team", "stealth testing", "covert assessment", "OPSEC" | RedTeamStealth |
| "generate report", "web assessment report", "produce report" | GenerateWebReport |
| "fuzz with ffuf", "directory fuzzing", "content discovery" | Ffuf/FfufGuide |
| "OSINT", "reconnaissance", "open source intelligence" | Osint/MasterGuide |
| "test web app", "Playwright", "browser automation" | Webapp/TestingGuide |
| "bug bounty", "bounty programs" | BugBounty/Programs |
| "vulnerability analysis with AI", "Gemini analysis" | VulnerabilityAnalysisGemini3 |

## Skill Integration

WebAssessment coordinates with specialized skills:

| Phase | Skill | Purpose |
|-------|-------|---------|
| Scope Definition | **Recon** | Corporate structure, domain enumeration |
| Target Discovery | **Recon** | Subdomains, endpoints, ports |
| Understanding | **WebAssessment** | App narrative, user flows, sensitive data |
| Threat Modeling | **WebAssessment** | Attack scenarios, test prioritization |
| WAF Bypass | **WebAssessment** | WAF fingerprinting, payload evasion |
| Cloud-Native | **WebAssessment** | K8s, containers, cloud storage, serverless |
| AI/ML Testing | **WebAssessment** + **PromptInjection** | LLM attacks, RAG poisoning, agent abuse |
| Red Team/Stealth | **WebAssessment** | OPSEC, traffic blending, detection evasion |
| Intelligence | **OSINT** | People, companies, social media |
| Reporting | **WebAssessment** | Finding compilation, risk assessment |

## Assessment Workflow

**Full automated assessment** (trigger: "full assessment" or "run web assessment"):
```
RunAssessment orchestrator spawns parallel agents across 6 phases:
Phase 1: Recon (3 parallel agents: subdomain/DNS, content/JS, OSINT/tech)
Phase 2: Application Understanding (sequential)
Phase 3: Threat Model (sequential)
  ── Authorization Gate ──
Phase 4: Vulnerability Testing (4 parallel agents: auth, injection, access control, API)
Phase 5: Advanced Testing (conditional: cloud-native, AI/ML, WAF bypass)
Phase 6: Report Generation
```

**Manual step-by-step assessment:**
```
1. Corporate Structure (Recon) → Define scope and targets
2. Subdomain Enumeration (Recon) → Find all domains
3. Endpoint Discovery (Recon) → Extract JS endpoints
4. Understand Application → Build app narrative
5. Create Threat Model → Prioritize attack scenarios
6. Execute Testing → Test against identified threats
7. Generate Report → Compile findings with PoCs
```

## Agent Delegation Pattern

RunAssessment uses the same orchestration pattern as ExternalPentest:
- **Fan-out**: Independent work spawns parallel Pentester/Intern agents
- **Pipeline**: Dependent phases run sequentially
- **Gates**: AskUserQuestion before active testing
- **File-based handoff**: Each phase writes to engagement directory, next phase reads
- **Audit trail**: All tool executions logged to `audit.jsonl`

## Engagement Data Structure

Engagement output goes under `~/workspace` (mounted to the host `./workspace`, persistent across rebuilds, host-visible, and gitignored). Never write engagement data inside the skill directory: that path is baked into the image, ephemeral, and not meant for client data.

```
~/workspace/{client}-{YYYY-MM-DD}/
├── audit.jsonl           # Tool execution audit trail
├── scope.md              # Engagement scope
├── recon/                # Phase 1: Reconnaissance
├── understanding/        # Phase 2: App narrative
├── threat-model/         # Phase 3: Prioritized threats
├── testing/              # Phase 4: Vulnerability testing
│   ├── auth/
│   ├── injection/
│   ├── access-control/
│   └── api/
├── findings/             # Normalized findings ({Severity}-{NN}.md)
└── report/               # Phase 6: Final report
```

## Recon Skill Tools

WebAssessment uses tools from the Recon skill:

```bash
# Corporate structure for scope
bun ~/.claude/skills/Recon/Tools/CorporateStructure.ts target.com

# Subdomain enumeration
bun ~/.claude/skills/Recon/Tools/SubdomainEnum.ts target.com

# Endpoint discovery from JavaScript
bun ~/.claude/skills/Recon/Tools/EndpointDiscovery.ts https://target.com

# Port scanning
bun ~/.claude/skills/Recon/Tools/PortScan.ts target.com

# Path discovery
bun ~/.claude/skills/Recon/Tools/PathDiscovery.ts https://target.com
```

## UnderstandApplication Output

Produces structured narrative including:
- **Summary**: Purpose, industry, user base, critical functions
- **User Roles**: Access levels and capabilities
- **User Flows**: Step-by-step processes with sensitive data
- **Technology Stack**: Frontend, backend, auth, third-party
- **Attack Surface**: Entry points, inputs, file uploads, websockets

## CreateThreatModel Output

Generates prioritized attack plan:
- **Threats**: OWASP/CWE mapped with risk scores
- **Attack Paths**: Multi-step attack scenarios
- **Test Plan**: Prioritized with tool suggestions
- **Effort Estimates**: Quick/medium/extensive per threat

## Threat Categories

| Category | Triggers On |
|----------|-------------|
| Authentication | Auth mechanisms detected |
| Access Control | Multiple user roles |
| Injection | All web apps |
| Data Exposure | Sensitive data identified |
| File Upload | Upload functionality |
| API Security | API endpoints |
| WebSocket | WebSocket detected |
| Business Logic | All web apps |
| Payment Security | Payment flows |

## 6-Phase Pentest Methodology

**Phase 0**: Scoping & Preparation
**Phase 1**: Reconnaissance (Recon skill)
**Phase 2**: Mapping (content discovery)
**Phase 3**: Vulnerability Analysis
**Phase 4**: Exploitation
**Phase 5**: Reporting

## Key Principles

1. **Authorization first** - Never test without explicit permission
2. **Understand before testing** - Build app narrative first
3. **Threat model guides testing** - Don't test blindly
4. **Breadth then depth** - Wide recon, focused exploitation
5. **Document everything** - Notes, screenshots, commands

## Workflow Index

**Orchestration:**
- `Workflows/RunAssessment.md` - Full automated assessment orchestrator (parallel agents)
- `Workflows/GenerateWebReport.md` - Report compilation and generation

**Core Assessment:**
- `Workflows/UnderstandApplication.md` - Application reconnaissance
- `Workflows/CreateThreatModel.md` - Attack scenario generation

**Specialized Testing:**
- `Workflows/WafEvasion.md` - WAF fingerprinting and bypass techniques
- `Workflows/CloudNativeTesting.md` - K8s, containers, cloud storage, serverless, CI/CD
- `Workflows/AiMlTesting.md` - LLM attacks, RAG poisoning, agent tool abuse
- `Workflows/RedTeamStealth.md` - OPSEC, traffic blending, detection evasion

**Penetration Testing:**
- `Workflows/Pentest/MasterMethodology.md` - 6-phase methodology
- `Workflows/Pentest/ToolInventory.md` - Security tools reference
- `Workflows/Pentest/Reconnaissance.md` - Asset discovery
- `Workflows/Pentest/Exploitation.md` - Vulnerability testing

**Web Fuzzing:**
- `Workflows/Ffuf/FfufGuide.md` - FFUF fuzzing guide
- `Workflows/Ffuf/FfufHelper.md` - Automated fuzzing helper

**Bug Bounty:**
- `Workflows/BugBounty/Programs.md` - Program tracking
- `Workflows/BugBounty/AutomationTool.md` - Bounty automation

**Web App Testing:**
- `Workflows/Webapp/TestingGuide.md` - Playwright testing
- `Workflows/Webapp/Examples.md` - Testing patterns

**OSINT:**
- `Workflows/Osint/MasterGuide.md` - OSINT methodology
- `Workflows/Osint/Reconnaissance.md` - Domain recon
- `Workflows/Osint/SocialMediaIntel.md` - SOCMINT
- `Workflows/Osint/Automation.md` - SpiderFoot/Maltego
- `Workflows/Osint/MetadataAnalysis.md` - ExifTool analysis

**AI-Powered:**
- `Workflows/VulnerabilityAnalysisGemini3.md` - Gemini deep analysis

**Reference Documents (skill root):**
- `WafEvasionReference.md` - WAF bypass payloads and detection signatures
- `CloudNativeReference.md` - CIS benchmarks, cloud misconfigs, default creds
- `AiMlTestingReference.md` - OWASP LLM Top 10, injection payloads, model signatures
- `RedTeamReference.md` - OPSEC checklist, detection rules, stealth tool configs
- `WebReportTemplate.md` - Report structure template

## Examples

**Example 1: Full automated assessment**
```
User: "Run a full web assessment on app.example.com"
→ RunAssessment orchestrator launches
→ Phase 1: 3 parallel recon agents (subdomains, content, OSINT)
→ Phase 2: Application understanding
→ Phase 3: Threat model → Authorization gate
→ Phase 4: 4 parallel testing agents (auth, injection, access control, API)
→ Phase 5: Conditional advanced testing (cloud, AI, WAF)
→ Phase 6: Report generation
```

**Example 2: Stealth red team assessment**
```
User: "Red team assessment on app.example.com, avoid detection"
→ RunAssessment with goal=redteam
→ RedTeamStealth controls applied to all phases
→ Slow scanning, traffic blending, log awareness
→ Report includes detection avoidance methodology
```

**Example 3: WAF bypass for blocked testing**
```
User: "Bypass the WAF on app.example.com"
→ WafEvasion workflow: fingerprint → encode → configure tools → verify
→ Provides tamper scripts for sqlmap, rate configs for ffuf
→ Documents which bypasses work for which payload types
```

**Example 4: Cloud-native assessment**
```
User: "Test the cloud security of app.example.com"
→ CloudNativeTesting: provider detection → K8s → containers → storage → serverless → CI/CD
→ Checks for exposed dashboards, misconfigured buckets, SSRF to metadata
```

**Example 5: AI/ML security testing**
```
User: "Test the AI features of app.example.com"
→ AiMlTesting: component detection → prompt injection → RAG poisoning → agent abuse
→ Delegates deep injection testing to PromptInjection skill
```

**Example 6: Quick threat model**
```
User: "How would I attack this app?"
→ CreateThreatModel on target
→ Prioritized attack paths with OWASP/CWE mappings
→ Test plan with tool suggestions
```

**Example 7: Generate report from existing data**
```
User: "Generate report for the client-2026-03-25 engagement"
→ GenerateWebReport: collect findings, deduplicate, normalize severity
→ Executive summary + technical findings + risk matrix
→ Output: report/report.md
```

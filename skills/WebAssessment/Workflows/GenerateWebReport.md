# Generate Web Assessment Report Workflow

Compiles all engagement findings, phase outputs, and audit data into a comprehensive web application security assessment report.

## Trigger Phrases

- "generate report"
- "web assessment report"
- "produce report"
- "compile findings"
- "write assessment report"

## Purpose

1. Collect and deduplicate all findings from the engagement directory
2. Normalize severity ratings and CVSS scores
3. Generate executive summary for non-technical stakeholders
4. Generate detailed technical findings with evidence and reproduction steps
5. Create risk matrix visualization
6. Optionally map findings to compliance frameworks
7. Compile methodology appendix with audit trail

## Prerequisites

- Completed assessment phases (findings in engagement directory)
- Engagement directory at `~/.claude/skills/WebAssessment/Data/{client}-{date}/`
- At minimum, findings/ directory must contain finding files


## Step 2: Load Report Template

Read the report template from `~/.claude/skills/WebAssessment/WebReportTemplate.md` to understand the required report structure.

## Step 3: Collect Engagement Data

Read all data from the engagement directory:

1. **Scope**: Read `scope.md` for engagement parameters
2. **Reconnaissance**: Read all `recon/*-summary.md` files for discovery findings
3. **Understanding**: Read `understanding/understanding.md` for application context
4. **Threat Model**: Read `threat-model/threat-model.md` for threat context
5. **Testing Summaries**: Read all `testing/*/phase*-summary.md` files
6. **Findings**: Read ALL files in `findings/` directory — these are the primary input
7. **Audit Trail**: Read `audit.jsonl` for methodology documentation

## Step 4: Finding Deduplication

Apply deduplication logic:

1. **Same vulnerability type + same endpoint** → Merge into one finding (combine all evidence)
2. **Same vulnerability type + different endpoints** → Keep as separate findings
3. **Informational finding that duplicates a higher-severity finding** → Remove the informational
4. **Related findings that form an attack chain** → Keep separate but cross-reference

For each merged finding, preserve ALL evidence from both originals.

## Step 5: Severity Normalization

Ensure all findings have consistent severity ratings:

| Severity | CVSS Range | Criteria |
|----------|-----------|----------|
| Critical | 9.0-10.0 | Remote code execution, authentication bypass, full data breach |
| High | 7.0-8.9 | Significant data exposure, privilege escalation, stored XSS |
| Medium | 4.0-6.9 | Reflected XSS, CSRF, information disclosure with impact |
| Low | 0.1-3.9 | Minor information disclosure, missing headers, weak configs |
| Informational | 0.0 | Best practice recommendations, observations |

If a finding has a severity label but no CVSS score, calculate one.
If a finding has a CVSS score but no severity label, assign one from the table above.
Resolve any conflicts (e.g., CVSS 8.5 labeled "Medium" → correct to "High").

## Step 6: Generate Executive Summary

Write for a non-technical audience (C-suite, board members):

### 6.1 Engagement Overview
- Client name, assessment dates, scope
- Assessment type (standard pentest vs red team)
- Methodology used

### 6.2 Overall Risk Rating
Assign one of:
- **Critical Risk**: Critical findings present, immediate action required
- **High Risk**: High findings present, urgent remediation needed
- **Moderate Risk**: Medium findings, prioritized remediation recommended
- **Low Risk**: Only low/informational findings
- **Acceptable Risk**: No significant findings (rare)

Justify the rating in 2-3 sentences.

### 6.3 Key Risk Areas
Top 3-5 findings by business impact (not just CVSS). Describe in business terms:
- What an attacker could achieve
- What data/systems are at risk
- What the business impact would be

### 6.4 Positive Findings
Security controls that worked well:
- Strong authentication if found
- Effective WAF blocking
- Good session management
- Proper access controls
- Security headers present

### 6.5 Strategic Recommendations
3-5 organizational improvements:
- Quick wins (can fix in days)
- Medium-term improvements (weeks)
- Long-term strategic changes (months)

## Step 7: Generate Technical Findings

For each finding, ordered by severity (Critical → Informational):

### Finding Template

```markdown
### {SEVERITY}-{NN}: {Finding Title}

**CVSS v3.1 Score:** {score} ({vector string})
**CWE:** CWE-{id} — {name}
**OWASP:** {category}

**Affected Endpoint(s):**
- {URL/endpoint 1}
- {URL/endpoint 2}

#### Observation

{Factual description of what was found. What is the vulnerability? Where does it exist?}

#### Evidence / Proof of Concept

{Exact HTTP requests and responses demonstrating the vulnerability}

```http
{Request}
```

```http
{Response}
```

{Screenshots or additional evidence if available}

#### Reproduction Steps

1. {Step 1}
2. {Step 2}
3. {Step 3}

#### Impact

{What an attacker could achieve by exploiting this vulnerability. Business impact.}

#### Recommendation

{Specific remediation steps. Include code examples where helpful.}

#### References

- {CVE link if applicable}
- {OWASP reference}
- {CWE reference}
- {Vendor documentation}
```

## Step 8: Generate Risk Matrix

Create a Likelihood vs Impact matrix:

```markdown
## Risk Matrix

|              | Low Impact | Medium Impact | High Impact | Critical Impact |
|--------------|-----------|---------------|-------------|-----------------|
| **High Likelihood**   | {findings} | {findings} | {findings} | {findings} |
| **Medium Likelihood**  | {findings} | {findings} | {findings} | {findings} |
| **Low Likelihood**     | {findings} | {findings} | {findings} | {findings} |
```

Place each finding ID in the appropriate cell based on:
- **Likelihood**: How easy is it to exploit? (skill required, access needed, automation available)
- **Impact**: What happens if exploited? (data loss, system compromise, business disruption)

## Step 9: Compliance Mapping (Optional)

If compliance frameworks are relevant to the engagement, map findings:

### OWASP ASVS Mapping
| ASVS Requirement | Status | Finding Reference |
|-----------------|--------|-------------------|
| V2.1 Password Security | Pass/Fail | {finding ID or N/A} |
| ... | ... | ... |

### PCI DSS Mapping (if payment processing)
| Requirement | Status | Finding Reference |
|------------|--------|-------------------|
| 6.5.1 Injection flaws | Pass/Fail | {finding ID} |
| ... | ... | ... |

Only include compliance sections relevant to the client's industry and the engagement scope.

## Step 10: Methodology Appendix

### 10.1 Assessment Methodology
Describe the assessment approach:
- Phase 1: Reconnaissance (tools, techniques)
- Phase 2: Application Understanding
- Phase 3: Threat Modeling
- Phase 4: Vulnerability Testing (categories tested)
- Phase 5: Advanced Testing (if applicable)

### 10.2 Tools Used
List all tools used during the assessment with versions.

### 10.3 Audit Trail
If `audit.jsonl` exists, include a chronological summary of key tool executions:

| Timestamp | Phase | Tool | Target | Result |
|-----------|-------|------|--------|--------|
| {time} | {phase} | {tool} | {target} | {brief result} |

### 10.4 Null Results
Document attack categories that were tested but found no vulnerabilities. This demonstrates thoroughness and provides assurance.

## Step 11: Compile and Write

1. Assemble all sections following the WebReportTemplate.md structure
2. Write the complete report to `{ENGAGEMENT_DIR}/report/report.md`
3. Generate a findings summary table at the top for quick reference
4. If pandoc is available, convert to HTML:
   ```bash
   pandoc report.md -o report.html --standalone --toc --toc-depth=3
   ```

## Step 12: Post-Generation Verification

After writing the report, verify:
1. All findings from `findings/` directory are included in the report
2. Finding count matches the summary table
3. No placeholder text remains (no `{variables}` in output)
4. CVSS scores match severity labels
5. All cross-references resolve

Report the final output location and finding summary to the orchestrator.

## Integration Notes

- Invoked by RunAssessment Phase 6 or standalone
- Reads WebReportTemplate.md for structure
- Input: engagement directory with findings/ and phase summaries
- Output: report/report.md (and optionally report.html)

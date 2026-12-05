# Web Application Security Assessment Report Template

Template structure for web application security assessment reports. Used by the GenerateWebReport workflow.

---

## Report Structure

### 1. Cover Page

```markdown
# Web Application Security Assessment Report

**Client:** {CLIENT_NAME}
**Assessment Date:** {START_DATE} — {END_DATE}
**Report Date:** {REPORT_DATE}
**Assessor:** {ASSESSOR_NAME}
**Classification:** CONFIDENTIAL

**Document Version:** 1.0
```

### 2. Table of Contents

Auto-generated from section headings.

### 3. Executive Summary

#### 3.1 Engagement Overview
| Detail | Value |
|--------|-------|
| Client | {CLIENT_NAME} |
| Assessment Type | Web Application Penetration Test |
| Target Application(s) | {TARGET_URLS} |
| Assessment Period | {START_DATE} to {END_DATE} |
| Methodology | OWASP Testing Guide v4.2, PTES, TBHM v4 |
| Assessment Goal | {standard / red team} |

#### 3.2 Overall Risk Rating

**{CRITICAL RISK / HIGH RISK / MODERATE RISK / LOW RISK / ACCEPTABLE RISK}**

{2-3 sentence justification}

#### 3.3 Findings Summary

| Severity | Count | Remediation Priority |
|----------|-------|---------------------|
| Critical | {N} | Immediate (24-48 hours) |
| High | {N} | Urgent (1-2 weeks) |
| Medium | {N} | Prioritized (1-3 months) |
| Low | {N} | Scheduled (3-6 months) |
| Informational | {N} | Best practice |
| **Total** | **{N}** | |

#### 3.4 Key Risk Areas

1. **{Risk Area 1}** — {Business impact description}
2. **{Risk Area 2}** — {Business impact description}
3. **{Risk Area 3}** — {Business impact description}

#### 3.5 Positive Findings

- {Security control that worked well}
- {Security control that worked well}

#### 3.6 Strategic Recommendations

| Priority | Recommendation | Timeline | Effort |
|----------|---------------|----------|--------|
| Quick Win | {recommendation} | Days | Low |
| Medium-Term | {recommendation} | Weeks | Medium |
| Long-Term | {recommendation} | Months | High |

### 4. Risk Matrix

|              | Low Impact | Medium Impact | High Impact | Critical Impact |
|--------------|-----------|---------------|-------------|-----------------|
| **High Likelihood**   | | | | |
| **Medium Likelihood**  | | | | |
| **Low Likelihood**     | | | | |

### 5. Compliance Summary (Optional)

Include only if relevant compliance frameworks were assessed.

### 6. Severity Definitions

| Severity | CVSS Range | Description |
|----------|-----------|-------------|
| Critical | 9.0-10.0 | Vulnerabilities that allow remote code execution, full system compromise, or mass data breach with minimal skill required. Immediate remediation required. |
| High | 7.0-8.9 | Vulnerabilities enabling significant data exposure, privilege escalation, or substantial impact to confidentiality/integrity. Urgent remediation needed. |
| Medium | 4.0-6.9 | Vulnerabilities with moderate impact requiring some user interaction or specific conditions. Prioritized remediation recommended. |
| Low | 0.1-3.9 | Minor vulnerabilities with limited impact. Scheduled remediation acceptable. |
| Informational | 0.0 | Best practice recommendations and observations that do not represent direct security risk. |

### 7. Detailed Findings

#### {SEVERITY}-{NN}: {Finding Title}

**CVSS v3.1 Score:** {score} ({vector_string})
**CWE:** CWE-{id} — {name}
**OWASP:** {Top 10 category}

**Affected Endpoint(s):**
- {endpoint}

##### Observation
{Factual description of the vulnerability}

##### Evidence / Proof of Concept
{HTTP requests/responses, screenshots, tool output}

##### Reproduction Steps
1. {step}
2. {step}

##### Impact
{Business and technical impact}

##### Recommendation
{Specific remediation guidance}

##### References
- {links}

---

*Repeat for each finding, ordered Critical → Informational*

### 8. Appendix A: Methodology

#### Assessment Phases
1. **Reconnaissance** — Subdomain enumeration, content discovery, technology fingerprinting, OSINT
2. **Application Understanding** — Application narrative, user flows, attack surface mapping
3. **Threat Modeling** — Prioritized attack scenarios with OWASP/CWE mapping
4. **Vulnerability Testing** — Authentication, injection, access control, API security testing
5. **Advanced Testing** — Cloud-native, AI/ML, WAF bypass (conditional)
6. **Reporting** — Finding compilation, risk assessment, remediation guidance

#### Testing Standards
- OWASP Testing Guide v4.2
- OWASP Application Security Verification Standard (ASVS) v4.0
- Penetration Testing Execution Standard (PTES)
- The Bug Hunters Methodology (TBHM) v4

### 9. Appendix B: Scope & Contacts

| Role | Name | Contact |
|------|------|---------|
| Client Contact | {name} | {email} |
| Assessment Lead | {name} | {email} |

**In-Scope Targets:**
- {target list}

**Out-of-Scope:**
- {exclusion list}

**Testing Restrictions:**
- {any restrictions}

### 10. Appendix C: Tool Execution Audit Log

| Timestamp | Phase | Tool | Target | Result |
|-----------|-------|------|--------|--------|
| {entries from audit.jsonl} |

---

**End of Report**

*This report is confidential and intended solely for {CLIENT_NAME}. Distribution outside the authorized audience requires written approval.*

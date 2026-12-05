# Safety Framework - BinaryAnalysis Skill

## Core Principles

This skill exists for **DEFENSIVE SECURITY ONLY**. The purpose is to understand threats, not create or enhance them.

## Mandatory Safety Rules

### 1. No Direct Execution
**NEVER execute suspicious binaries directly on the host system.**

- Static analysis only by default
- Dynamic analysis requires explicit sandbox (Docker, VM, online sandbox)
- If user requests "run it", clarify sandbox requirements first

### 2. Analysis Only - No Modification
**NEVER modify, improve, or "fix" malware code.**

Allowed:
- Describe what code does
- Extract IOCs and indicators
- Identify techniques and capabilities
- Generate defensive signatures
- Write detection rules

Forbidden:
- Suggest improvements to malware
- Help evade detection
- Enhance capabilities
- Remove security checks from malware

### 3. Responsible Disclosure
**Follow responsible disclosure for any findings.**

- Don't publish active C2 infrastructure without coordination
- Report to appropriate authorities if required
- Consider victim notification

### 4. Sandbox Requirements for Dynamic Analysis

**Acceptable Sandboxes:**
- Docker container (isolated, no network by default)
- Virtual machine (snapshot before, destroy after)
- Online sandboxes: Any.Run, Hybrid Analysis, Joe Sandbox
- Dedicated analysis VM (air-gapped preferred)

**Sandbox Checklist:**
- [ ] Network isolated or monitored
- [ ] Snapshot taken before execution
- [ ] No access to sensitive data/credentials
- [ ] Can be destroyed after analysis

## Authorization Verification

Before analyzing any binary, confirm:

1. **User owns or has authorization** to analyze the file
2. **File source is understood** (where did it come from?)
3. **Purpose is defensive** (threat analysis, incident response, research)

## Output Guidelines

### Safe to Include in Reports:
- File hashes (MD5, SHA1, SHA256)
- YARA rules for detection
- Network IOCs (IPs, domains) with context
- Behavioral descriptions
- MITRE ATT&CK mappings
- Defensive recommendations

### Redact or Handle Carefully:
- Active C2 URLs (defang: hxxps://)
- Credentials found in malware
- Victim information
- Exploit code details

## Integration with Other Skills

| Skill | Safe Integration |
|-------|------------------|
| **OSINT** | Threat actor research, attribution |
| **Recon** | C2 infrastructure (passive only) |
| **Research** | Academic papers, malware families |
| **RedTeam** | Adversarial perspective (defensive framing) |

## Emergency Procedures

**If malware executes unexpectedly:**
1. Disconnect network immediately
2. Don't shut down (preserve memory)
3. Document what happened
4. Snapshot/image the system if possible
5. Wipe and restore from known-good backup

---

**Remember:** We analyze malware to defend against it, not to use it.

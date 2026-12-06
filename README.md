# agent-forge

A Docker based containment environment for cyber security operators, agent-forge's goal is to contain the blast radius of powerful tools and fallible AI agents instead of running them straight on your host. Ships OpenCode, Claude Code, Codex, Oh My Pi, and optionally Hermes.

Built for operators who want AI-assisted pentesting, incident response, and forensic analysis inside a containment boundary. It contains the blast radius of what runs inside it; it does not isolate a hostile agent. See [Security model](#security-model) for exactly what the boundary does and does not do.

### What's in the box

agent-forge builds from a single Dockerfile into one batteries-included image. The AI agents plus a
baseline offensive + DFIR + recon toolset, ready to work out of the gate. Hermes is optional because the
local-model forward agent adds ~6 GB.

| Build | Includes | Opt-in |
|-------|----------|--------|
| **base** (default, ~5-6 GB) | 4 AI agents (Claude/OpenCode/Codex/omp); recon (nmap/nuclei/httpx/dnsx/naabu/katana/masscan/ffuf/gobuster/subfinder/amass/gau/nikto); offensive (sqlmap/hydra/hashcat/impacket/BloodHound/Responder/PEASS/dalfox); DFIR (volatility3/sleuthkit/chainsaw/hayabusa/floss); dual-use RE (radare2/yara/binwalk/exiftool); packet capture; package age gate; agent activity logging; curated skills + MCP tools | no |
| **`INSTALL_HERMES`** | NousResearch Hermes agent wired to a local llama.cpp / llama-swap server (+~6 GB) | yes |

See [Building](#building) for the full tool breakdown and build commands.

## Quick Start

```bash
# 1. Clone and drop in your keys
git clone https://github.com/deruke/agent-forge.git && cd agent-forge
cp .env.example .env
# Edit .env: add whatever provider keys you have (DO, LiteLLM, NVIDIA free tier, Anthropic, OpenAI).
# You only need one. The container configures OpenCode from the keys you set (see "Default model").

# 2. One command: up + into the container shell
./forge

# 3. Use any agent (OpenCode already has a default model picked from your keys)
opencode "analyze this memory dump for IOCs"
claude "enumerate attack surface for 10.0.0.0/24"
codex "write a Sigma rule for lateral movement via PsExec"
omp "review this exploit script for bugs"
```

`./forge` brings the stack up (if it is not already) and drops you into the container shell. Other
subcommands:

```bash
./forge run      # up, then launch your agent directly (FORGE_AGENT in .env, default opencode)
./forge build    # rebuild the image and bring it up
./forge stop     # tear the stack down
./forge wipe     # wipe persisted opencode session history + stats (keeps ./workspace)
./forge nmap -sV host    # run any command inside the container
```

Prefer raw compose? `docker compose up -d && docker compose exec forge bash` still works.

### Default model

You do not have to pick a model by hand. At container start, `entrypoint.sh` sets OpenCode's default from
whichever provider keys you put in `.env`, by reachability-weighted precedence:

| If set in `.env` | OpenCode default becomes |
|------------------|--------------------------|
| `DGX_VLLM_URL` (set AND the endpoint answers) | `spark/Qwen3.8-Flash-Next` (local, free) |
| `DO_API_KEY` | `do/glm-5.3` (auto-caching workhorse) |
| `LITELLM_BASE_URL` + `LITELLM_API_KEY` | `litellm/glm-5` |
| `NVIDIA_API_KEY` | `nvidia/...nemotron-super` (free tier, good for labs) |
| none of the above | cloud-safe default; pick one in-agent with `oc /models` |

The startup banner prints the model it chose. Switch per run any time with
`oc -m <provider>/<model> "..."`, or interactively with `oc /models`.

## AI Agents

| Agent | Command | Alias | Provider | Included |
|-------|---------|-------|----------|----------|
| Claude Code | `claude` | `cc` | Anthropic | always |
| OpenCode | `opencode` | `oc` | Open Source (multi-provider) | always |
| Codex CLI | `codex` | `cx` | OpenAI | always |
| oh-my-pi | `omp` | `op` | Open Source (multi-provider) | always |
| Hermes Agent | `hermes` | `hm` | Local (llama.cpp / llama-swap) | opt-in (`INSTALL_HERMES=true`) |

The four core agents ship in every build; Hermes is opt-in (it adds ~6 GB). All installed agents have access to every security tool in the container. Point an agent at a target, a log file, or a memory dump and let it work.

**omp** (oh-my-pi) is a newer coding agent with an IDE, debugger, and browser wired in, and it's model-agnostic. Both **omp and OpenCode** can be pointed at any OpenAI-compatible endpoint (a self-hosted [LiteLLM](#omp-and-opencode-via-litellm) proxy, a cloud gateway, whatever) with two env vars, so a team can run every agent through one managed model endpoint.

## Security model

agent-forge is a **containment boundary**: it contains the blast radius of running powerful tools and fallible AI agents versus running them directly on your host. It is explicitly **not** a sandbox for an adversarial or prompt-injected agent. What it contains:

- **Privilege:** `no-new-privileges:true` blocks sudo/setuid escalation; Linux capabilities are dropped to the minimum (`NET_RAW` for packet tooling; add `NET_ADMIN` yourself only when you need layer-2 tools like Responder).
- **Resources:** per-container `mem_limit` / `cpus` / `pids_limit` cap a runaway or hostile process (fork bomb, cryptominer).
- **Supply chain:** the [package age gate](#package-age-gate-supply-chain-defense) blocks installs of packages published in the last 7 days.
- **Data:** `.env` and `workspace/` are gitignored, and under `skills/` only the three curated public skills are tracked (your own skills stay ignored). OpenCode session history and cost/context stats persist in a named `opencode-data` volume across rebuilds; wipe it any time with `./forge wipe` (your `./workspace` files are untouched).

What it does **not** contain (yet):

- **Egress.** The container runs on the default bridge network, so anything inside it can reach the whole internet and your host LAN. Egress can be fully **logged** with the [Zeek overlay](#network-monitoring-zeek) (passive, protocol-aware); scope-limited egress *enforcement* (reach only the target) is still on the roadmap.
- **A genuinely hostile or prompt-injected agent.** Containing that needs a VM-per-container boundary (Apple `container` on macOS, gVisor on Linux) plus key brokering with per-session spend caps, also on the roadmap.

Treat the agent as trusted-but-fallible, not adversarial.

Hermes ([NousResearch](https://hermes-agent.nousresearch.com)) ships pre-wired to a **local llama.cpp server on your host**, no cloud API key required. See [Local & self-hosted models](#local--self-hosted-models) for the one host-side requirement.

### Request hygiene

Inside the container, `curl` defaults to a browser User-Agent (via a baked `~/.curlrc`), so ad-hoc requests and recon traffic do not trivially fingerprint as `curl`. Any explicit `-A` / `-H "User-Agent:"` on the command line overrides it, so tools that set their own UA are unaffected.

## Agent activity logging

Every AI agent's activity is logged by default: model input/output, tool calls, and reasoning
(where the agent exposes it), as redacted NDJSON under `./workspace/.agent-logs/` (host-visible, one
file per agent). It's powered by [numbat](https://github.com/perplexityai/numbat), which ships in
every build and is wired for all agents at container start.

Render a log as a readable, session-grouped timeline (prompts, tool calls, replies, with subagent
labels):

```bash
./forge timeline                 # opencode's log, concise view
./forge timeline opencode --full # include reasoning, file reads, and tool results
./forge timeline claude          # a different agent's log
```

```bash
# on the host, after a session
ls ./workspace/.agent-logs/        # opencode.ndjson, pi.ndjson (omp), claude.ndjson, codex.ndjson

# inside the container: analyze later
numbat timeline --agent opencode   # chronological session reconstruction
numbat scan --agent opencode       # run detection rules over the activity
```

- **Captured:** `session.start`, `prompt.user` (model input), `message.assistant` (model output), `command.exec`/`command.result` (tools), tagged with model, provider, session, and timestamp.
- **Chain-of-thought** is captured where the agent source-exposes it; hidden/redacted reasoning (e.g. zero-data-retention models) cannot be reconstructed by anything client-side.
- **Redaction:** content is bounded and redacted (no raw secrets/PII).
- **Clean room:** set `AGENT_LOGGING=false` in `.env` to disable. Logs live in the workspace mount; delete `./workspace/.agent-logs/` to wipe.
- **Use it for** performance review (what the agent did, tool/token patterns) or security analysis (numbat's rules engine + forensic `case` bundles).

## Package Age Gate (Supply Chain Defense)

A runtime safety feature that blocks agents from installing packages published less than 7 days ago. Combats supply chain attacks, typosquatting, dependency confusion, and malicious new-package campaigns.

### How It Works

Wrapper scripts shadow `pip`, `pip3`, and `npm` via PATH ordering. When an agent runs `pip install <package>`, the wrapper:

1. Detects the `install` subcommand (non-install commands like `pip list` pass through untouched)
2. Extracts package names from arguments (handles version pins, extras, `-r requirements.txt`)
3. Queries the package registry API (PyPI or npm) for the publish date
4. Blocks if the package was published less than the threshold (default: 7 days)
5. Logs every decision (allow/block/warn) as JSON to `~/.local/log/package-age-gate.log`

```
Agent runs: pip install some-new-package
                    |
            [wrapper intercepts]
                    |
        [queries PyPI for publish date]
                    |
          Published 2 days ago? --> BLOCKED
          Published 30 days ago? --> ALLOWED
```

### Configuration

| Variable | Values | Default | Description |
|----------|--------|---------|-------------|
| `PACKAGE_AGE_GATE` | `enforce` / `audit` / `off` | `enforce` | Block, warn-only, or disable |
| `PACKAGE_AGE_GATE_THRESHOLD` | integer (days) | `7` | Minimum age in days |

Set in your `.env` file or pass as environment variables:

```bash
# Audit mode, log warnings but allow all installs
docker compose exec -e PACKAGE_AGE_GATE=audit forge bash

# Custom threshold, require packages to be 14+ days old
docker compose exec -e PACKAGE_AGE_GATE_THRESHOLD=14 forge bash
```

### Startup Banner

On container start, the entrypoint displays the current gate status:

```
  Package Age Gate: ENFORCING (blocks packages < 7 days old)
```

### Log Output

Every gate decision is logged as JSON:

```json
{"package": "requests", "manager": "pip", "age_days": 12, "threshold_days": 7, "action": "ALLOWED"}
{"package": "@angular/core", "manager": "npm", "age_days": 3, "threshold_days": 7, "action": "BLOCKED"}
```

View the log: `cat ~/.local/log/package-age-gate.log`

### Allowlist

To bypass the gate for trusted packages, add them to the allowlist:

```bash
# Inside the container
echo "my-internal-tool" | sudo tee -a /usr/local/lib/package-age-gate/allowlist.txt
```

### Modes

| Mode | Behavior | Use Case |
|------|----------|----------|
| `enforce` | Blocks new packages, prints error, exits 1 | Production / default |
| `audit` | Logs warning, allows install to proceed | Monitoring, demos |
| `off` | No checks, immediate passthrough | Debugging, trusted environments |

### Design Decisions

- **Fail-open on timeout**: if the registry API is unreachable (5s timeout), the install proceeds. Agents shouldn't be bricked by network issues.
- **PATH shadowing over pip.conf**: wrapper scripts are inspectable (`cat /usr/local/lib/package-age-gate/wrappers/pip`), making the defense transparent and teachable.
- **Python stdlib only**: `gate.py` uses only `urllib`, `json`, and `datetime`. No additional dependencies.
- **Build-time installs unaffected**: wrappers are installed in the final Dockerfile stage, after all build-time `pip`/`npm` installs complete.

### Known Limitations

- `python3 -m pip install` bypasses the gate (agents rarely use this form)
- `curl | bash` installs are not gated (arbitrary code execution is out of scope)
- `apt-get` is not gated (Debian repos have no per-package publish date API)
- An agent could call `/usr/bin/pip3` directly to bypass (uncommon)

### Inspecting the Gate

```bash
# See what the wrappers do
cat /usr/local/lib/package-age-gate/wrappers/pip

# Test the gate directly
python3 /usr/local/lib/package-age-gate/gate.py pip requests
python3 /usr/local/lib/package-age-gate/gate.py npm express

# Force a block (set absurd threshold)
PACKAGE_AGE_GATE_THRESHOLD=99999 python3 /usr/local/lib/package-age-gate/gate.py pip requests
```

## Building

agent-forge builds from a single `Dockerfile` into one batteries-included image. Everything (AI
agents + recon + offensive + DFIR + dual-use RE) is installed by default. The only opt-in is Hermes:

| Build arg | Default | Adds |
|-----------|---------|------|
| `INSTALL_HERMES` | `false` | NousResearch Hermes agent (local llama.cpp), +~6 GB |

The full base is roughly **5-6 GB**; enabling Hermes adds ~6 GB more (it provisions its own Python
3.11 + ffmpeg), which is why it stays opt-in.

```bash
# Full base (agents + recon + offensive + DFIR + dual-use)
docker compose up -d --build && docker compose exec forge bash
#   ...or just: ./forge

# With the Hermes local-model agent
docker compose -f docker-compose.yml -f docker-compose.hermes.yml up -d --build
#   ...or: docker build --build-arg INSTALL_HERMES=true -t agent-forge:hermes .
```

> Layer-2 offensive tools (Responder, ARP spoofing) need the `NET_ADMIN` capability on top of the
> base `NET_RAW`. The base stays hardened at `NET_RAW`; see the note in `docker-compose.yml` to add
> `NET_ADMIN` when you need them.

## Tool Inventory

### 🧰 Recon + dual-use

| Tool | Purpose |
|------|---------|
| nmap | Network discovery and port scanning |
| nikto | Web server vulnerability scanning |
| nuclei | Template-based vulnerability scanning (templates self-update) |
| httpx | HTTP probing and technology detection |
| gobuster | Directory and DNS brute-forcing |
| ffuf | Web fuzzing (dirs, parameters, vhosts) |
| subfinder | Passive subdomain enumeration |
| amass | Attack surface mapping and DNS enumeration |
| dnsx | Fast DNS toolkit: resolution, records, filtering |
| naabu | Fast port scanner (connect-scan mode) |
| katana | JS-aware web crawler and endpoint discovery |
| masscan | High-speed large-range port scanning |
| gau | Fetch known URLs from web archives (getallurls) |
| tshark / tcpdump | Network packet capture and analysis |
| ssh / scp / sftp | OpenSSH client (remote access, pivoting, file transfer) |
| radare2 (`r2`) | CLI reverse engineering framework (dual-use) |
| yara / yara-python | Pattern matching for malware detection (dual-use) |
| binwalk | Firmware and binary analysis (dual-use) |
| exiftool | File metadata extraction (dual-use) |

### 🗡️ Offensive tools

| Tool | Purpose |
|------|---------|
| sqlmap | SQL injection detection and exploitation |
| dalfox | XSS scanning and parameter analysis |
| hydra | Online password brute-forcing |
| john | Offline password cracking (John the Ripper) |
| hashcat | GPU-accelerated hash cracking |
| impacket | Windows protocol attacks (SMB, WMI, DCOM, Kerberos) |
| certipy-ad | AD Certificate Services exploitation |
| bloodhound-python | AD relationship mapping and attack path analysis |
| enum4linux-ng | SMB/LDAP enumeration |
| responder | LLMNR/NBT-NS/mDNS poisoning |
| linpeas / winpeas | Privilege escalation enumeration |

### 🛡️ DFIR tools

| Tool | Purpose |
|------|---------|
| volatility3 (`vol3`) | Memory forensics and analysis |
| sleuthkit | Disk and filesystem forensics |
| foremost | File carving from disk images |
| chainsaw | Windows event log hunting (Sigma rules) |
| hayabusa | Fast Windows event log analysis |
| sigma-cli | Sigma rule conversion and management |
| oletools | Microsoft Office document analysis |
| flare-floss | Obfuscated string extraction from malware |

### Architecture notes (arm64)

The image builds on both amd64 and arm64 (Apple Silicon), and all bundled tools install on both.
Where a tool ships per-arch release assets (e.g. **chainsaw**, **hayabusa**), the Dockerfile
resolves the correct one at build time.

## Local & self-hosted models

Beyond an Anthropic key, OpenCode and omp can run against a self-hosted vLLM/tensorfold server (Spark, via `DGX_VLLM_URL`), NVIDIA's free NIM tier, any LiteLLM proxy, or a local llama.cpp server for Hermes. All of them are configured from `.env` and selected at startup by the [default-model precedence](#default-model).

### Fully local (llama.cpp / llama-swap)

Run the agents entirely on your own machine: no cloud, no API key, and **client data never leaves the box**. Point OpenCode and omp at a host [llama-swap](https://github.com/mostlygeek/llama-swap) or `llama-server` (both OpenAI-compatible):

```bash
# on the host: bind to 0.0.0.0 so the container can reach it via host.docker.internal (NOT 127.0.0.1)
llama-swap --config ~/llm/llama-swap.yaml --listen 0.0.0.0:8000

# in .env
LOCAL_LLM_URL=http://host.docker.internal:8000/v1
```

When `LOCAL_LLM_URL` is set and reachable, `local/qwen3.8-27b` becomes OpenCode's default, and every model the server lists shows up under the `local` provider (`oc -m local/<model>`, or `oc /models`). Use a tool-calling-capable model (Qwen is a reliable pick); a ~128 GB Mac runs 27-32B models comfortably for fully-offline agentic work.

### OpenCode + NVIDIA NIM (recommended for the labs)

Cloud inference on a free tier, so students can run the agentic labs without an Anthropic key or a
local GPU. If `NVIDIA_API_KEY` is the only provider key you set, it becomes OpenCode's default model
automatically (see [Default model](#default-model) for the full precedence).

1. Get a free key at [build.nvidia.com](https://build.nvidia.com) (sign in, "Get API Key"). It looks
   like `nvapi-...`.
2. Put it in `.env` as `NVIDIA_API_KEY=nvapi-...` and restart the container (the value flows in via
   `env_file`; it is never baked into the image and `.env` is gitignored).
3. The seeded `opencode.json` defines the `nvidia` provider with a strong tool-calling model. When
   NVIDIA is your selected provider, that model is the default:

```bash
# Inside the container, from any lab directory
oc "analyze examples/suspicious.sh for malicious behavior and extract IOCs"
oc /models                 # switch models interactively
oc -m nvidia/meta/llama-3.3-70b-instruct "..."   # or pick one per run
```

Default model: `nvidia/llama-3.3-nemotron-super-49b-v1.5` (NVIDIA-native, agentic/tool-calling
optimized). Alternatives in the menu: `mistralai/mistral-nemotron` (agentic workflows),
`nvidia/nemotron-3-super-120b-a12b` (120B MoE), `nvidia/llama-3.1-nemotron-ultra-253b-v1` (highest
accuracy), `meta/llama-3.3-70b-instruct` (reliable tool calls), `deepseek-ai/deepseek-v4-flash`,
and `nvidia/llama-3.1-nemotron-nano-8b-v1` (fast/cheap). Browse 100+ models at build.nvidia.com.

> Verify your key is valid for **inference**, not just the catalog: `/v1/models` is public and
> returns 200 for anyone, so a 200 there proves nothing. A bad/expired key fails only at the first
> `oc` run with `403 Forbidden: Authorization failed`. Mint a fresh key if you see that.

### omp and OpenCode via LiteLLM

Point `omp` and OpenCode at a [LiteLLM](https://docs.litellm.ai) proxy (or any OpenAI-compatible `/v1` endpoint) with two env vars. When **both** are set in `.env`, `entrypoint.sh` auto-wires both agents at container start; leave them blank and it skips them cleanly.

```bash
# in .env (LITELLM_BASE_URL must include the /v1 suffix)
LITELLM_BASE_URL=https://your-litellm-host/v1
LITELLM_API_KEY=sk-...
```

- **omp** → seeded to `~/.omp/agent/models.yml` (+ default model in `config.yml`). omp discovers the proxy's full model list live from `/v1/models`, so `omp` and `omp models litellm` show everything the router serves, with no per-model config.
- **OpenCode** → a `litellm` provider is merged into `opencode.json`. OpenCode does **not** auto-discover, so the served models are listed explicitly in `config/opencode-litellm.json` (edit to add/remove models).

Neither the endpoint nor the key is baked into the image. Both are read from the environment at runtime, and `.env` is gitignored. The omp provider config is generated at container start under `~/.omp/agent/`; switch models per-run in either agent with `/model`.

```bash
# inside the container, once the keys are set
omp                                             # defaults to the configured LiteLLM model
opencode run --model litellm/<model> "..."      # pick a LiteLLM-served model
```

> **Heads-up (Claude via Bedrock):** routing an Anthropic model through a LiteLLM→Bedrock backend works from **omp**, but **OpenCode** can fail it with a Bedrock prompt-caching error (OpenCode's SDK sends `cache_control` blocks the route rejects). Use omp for Claude-over-LiteLLM, or pick a non-Claude model in OpenCode. Also note: the account behind the LiteLLM proxy needs the model enabled. For AWS Bedrock third-party models that means the `aws-marketplace:Subscribe`/`ViewSubscriptions` permissions on the role the proxy uses.

### Hermes + llama.cpp

[Hermes](https://hermes-agent.nousresearch.com) is pre-configured (`~/.hermes/config.yaml`) to talk to a llama.cpp server on your host via `host.docker.internal:8080/v1`.

1. Start `llama-server` on the host so the container can reach it. The default `127.0.0.1` bind is
   **not** reachable from the container, but `0.0.0.0` exposes your model server to the whole local
   network (a real risk on untrusted/coffee-shop WiFi). Bind as narrowly as your platform allows:

   ```bash
   # Linux, bind to the Docker bridge gateway: container-reachable, NOT exposed to the LAN
   llama-server -m /path/to/model.gguf --host 172.17.0.1 --port 8080

   # macOS / Docker Desktop, 0.0.0.0 is required (no host-bindable bridge IP). Mitigate by keeping
   # the macOS firewall ON (System Settings > Network > Firewall blocks unsolicited inbound) and not
   # running on untrusted networks. Or front it with an SSH/socat tunnel.
   llama-server -m /path/to/model.gguf --host 0.0.0.0 --port 8080
   ```

2. The container probes `host.docker.internal:8080/v1/models` at startup and reports whether Hermes is ready.

3. Use it:

   ```bash
   # Inside the container
   hm "write a YARA rule for this sample"      # hm == hermes
   ```

To change the model name, context size, or endpoint, edit `~/.hermes/config.yaml` (template: `config/hermes-config.yaml`). The model name needs **no provider prefix** for a custom endpoint.

#### Switching Hermes between local and cloud models

`hermes-switch` flips Hermes between the host's local server and cloud APIs (it rewrites the
`model:` block in `~/.hermes/config.yaml`; everything else is left alone). Put `ANTHROPIC_API_KEY`,
`OPENAI_API_KEY`, `NVIDIA_API_KEY`, and `GEMINI_API_KEY` in `~/.hermes/.env`; the local target needs no key.

```bash
hermes-switch local            # host llama.cpp / llama-swap (default model id: qwen3.6-27b)
hermes-switch local my-model   # ...or override the local model id
hermes-switch spark            # DGX (or any) vLLM box over Tailscale (needs the tailscale overlay + DGX_VLLM_URL)
hermes-switch nim              # NVIDIA NIM / build.nvidia.com (free tier)
hermes-switch nim meta/llama-3.3-70b-instruct   # ...or override the NIM model id
hermes-switch gpt              # OpenAI GPT-5.5
hermes-switch gemini           # Google Gemini (AI Studio direct)
hermes-switch gemini gemini-3.1-pro-preview     # ...or override the Gemini model id
hermes-switch opus             # Anthropic Claude Opus 4.8   (1M context)
hermes-switch sonnet           # Anthropic Claude Sonnet 4.6 (1M context)
```

> Gemini model IDs change often (the Gemini 3 Pro Preview was already retired), the default is the
> GA `gemini-3.5-flash`; confirm/pick a current id at
> [ai.google.dev/gemini-api/docs/models](https://ai.google.dev/gemini-api/docs/models) and pass it
> as the 2nd arg or set `HERMES_GEMINI_MODEL`.

Notes: **NVIDIA NIM** ([build.nvidia.com](https://build.nvidia.com)) offers 100+ models on a free
tier, good for running the labs without burning cloud credits. The default is
`nvidia/llama-3.3-nemotron-super-49b-v1.5` (NVIDIA-native, agentic); override with `HERMES_NIM_MODEL`
or pass a model id as the 2nd arg (e.g. `hermes-switch nim mistralai/mistral-nemotron`). 1M context is native to Opus 4.8 / Sonnet 4.6, no
beta header or special model ID needed; the switcher sets `context_length: 1000000`. The local model
id/URL override via `HERMES_LOCAL_MODEL` / `HERMES_LOCAL_URL`. Changes take effect on the next
`hermes` launch.

## Skills

agent-forge ships three curated, public-clean security skills, baked into the image at `~/.claude/skills` and ready on build:

| Skill | What it does | Pairs with |
|-------|--------------|------------|
| **Recon** | Infrastructure and network reconnaissance: domain / IP / netblock enumeration, subdomain discovery, port and service mapping, content discovery | nmap, naabu, dnsx, nuclei, httpx, katana, subfinder, amass, masscan, ffuf, gobuster |
| **WebAssessment** | Web application security assessment: methodology, threat modeling, ffuf fuzzing, cloud-native and AI/ML testing references | sqlmap, ffuf, dalfox, gau, katana, nikto, httpx |
| **BinaryAnalysis** | Suspicious-binary and malware triage: PE / DLL / EXE static analysis, IOC extraction, import-hash, threat scoring | radare2, yara, floss, binwalk |

**How the agents use them:**

- **Claude Code** (`claude`) auto-discovers skills in `~/.claude/skills` and invokes them by trigger.
- **OpenCode / Codex / omp** do not read Claude's skill format. Hand them a skill as a plain runbook:

```bash
./forge skill                # list the shipped skills
./forge skill Recon          # print a skill's SKILL.md to read or pipe into an agent
```

These three are generic, field-tested methodology scrubbed of any engagement-specific content. They are a competent starting point, not a replacement for operator judgment.

**Bring your own skills.** Only these three ship; everything else under `skills/` stays gitignored. To add your own host skills, bind-mount them in `docker-compose.yml` (`~/.claude/skills:/home/operator/.claude/skills:ro`) or `docker cp` them into a running container.

### Multi-model research

A `research` agent fans a question out across **two different models on one provider** (DigitalOcean's GLM-5.3 and DeepSeek V4 Pro) in parallel, then synthesizes their briefs and flags where they agree and diverge. The cross-check routinely surfaces nuance a single model flattens.

It is grounded by a local **SearXNG** metasearch instance (see [Web Search](#web-search-searxng)), so the models reason over real sources and cite them. Honest scoping: the DO models have **no native web search**, so without SearXNG this is reasoning diversity, not live web research.

```bash
# 1. bring up the search layer
docker compose -f docker-compose.yml -f docker-compose.search.yml up -d

# 2. run grounded multi-model research inside the container
opencode run --agent research "what is CVE-2024-3094 and how was it discovered?"
```

Requires `DO_API_KEY` in `.env` (both research models are DigitalOcean-hosted).

## MCP servers

Two self-authored [MCP](https://modelcontextprotocol.io) servers ship baked in and are registered with OpenCode, so the agents get structured security lookups out of the gate. They run as stdio subprocesses inside the container (so their traffic is visible to the [Zeek overlay](#network-monitoring-zeek)), and the only third-party pieces are the authoritative data sources themselves, not a community MCP in the middle:

| Server | Tools | Data source | Key |
|--------|-------|-------------|-----|
| **cve** | `cve_lookup`, `cve_search` | NIST NVD API (CVE IDs from MITRE) | none (optional `NVD_API_KEY` for a higher rate limit) |
| **searchsploit** | `searchsploit` | local Exploit-DB (OffSec), offline | none |

The **cve** server works out of the box. The **searchsploit** server needs its offline Exploit-DB, which is **not** baked in (that DB is ~1 GB; the base stays lean). Enable it with a one-time download kept in the persistent `~/workspace`:

```bash
./forge searchsploit-init     # ~1 GB, once; survives rebuilds; refresh later with 'searchsploit -u'
```

After that, ask any OpenCode agent "look up CVE-2024-3094" or "search exploit-db for apache 2.4.49" and it calls these tools.

The wrappers are thin and inspectable (`mcp-servers/cve.ts`, `mcp-servers/searchsploit.ts`): we call the authoritative API/CLI directly. Shodan and VirusTotal (bring-your-own API key) are candidates for a future opt-in set.

## Compose Overlays

The base image covers most operations. Overlays add specialized capabilities without bloating the default image.

### Web Search (SearXNG)

A self-hosted [SearXNG](https://docs.searxng.org) metasearch sidecar gives the agents real web search with **no API key**, and without any third party seeing your queries. It powers the [multi-model research agent](#multi-model-research).

```bash
docker compose -f docker-compose.yml -f docker-compose.search.yml up -d
# reachable from the container as:  curl "http://localhost:8080/search?q=test&format=json"
# (SearXNG shares forge's network namespace, so it is localhost and its upstream
#  search traffic is captured by the Zeek overlay.)
```

Config lives in `searxng/settings.yml` (JSON API enabled, bot-limiter off for the trusted local client). Edit it to tune engines or lock it down further.

### Network Monitoring (Zeek)

Passively record all container egress with [Zeek](https://zeek.org), the standard open-source network security monitor. One sidecar runs a Zeek cluster (sharing forge's network namespace), capturing every connection to structured JSON logs under `./workspace/.zeek/`. It never blocks traffic, so it is safe on a daily driver.

```bash
docker compose -f docker-compose.yml -f docker-compose.zeek.yml up -d
# unified logs on the host:
#   ./workspace/.zeek/current/conn.log   (5-tuple flows, bytes, duration)
#   ./workspace/.zeek/current/ssl.log    (TLS SNI, JA3)
#   ./workspace/.zeek/current/files.log  (extracted files + hashes, plaintext transfers)
#   rotated hourly into ./workspace/.zeek/archive/<date>/
```

The capture privilege (`NET_RAW`/`NET_ADMIN`) lives only on the throwaway Zeek sidecar; forge stays `cap_drop:[ALL]`. When the [Tailscale overlay](#remote-models-over-tailscale) is also up, start it first so Zeek adds a worker for `tun0` and the tailnet traffic lands in the same logs.

**DNS note:** Docker's embedded resolver answers over loopback, which Zeek can't capture, so `dns.log` is empty by default; you still see every destination via `conn.log` IPs and `ssl.log` SNI. For a real `dns.log`, point forge at an external resolver (`dns: [1.1.1.1]`) so queries egress over `eth0`.

**Keep it linked after a rebuild.** Zeek (and SearXNG, Tailscale) share forge's network namespace, so recreating forge, which `./forge build` does, orphans them onto the old namespace: they stay "Up" but capture nothing. Bring the stack up together and relink the sidecars with `./forge up-all` (forge + SearXNG + Zeek).

### Metasploit Framework

```bash
docker compose -f docker-compose.yml -f docker-compose.msf.yml up -d
docker compose exec msf msfconsole
```

### Cloud Security (AWS / Azure / GCP)

Adds cloud provider CLIs (aws, az, gcloud) plus ScoutSuite and Prowler for cloud security assessments.

```bash
docker compose -f docker-compose.yml -f docker-compose.cloud.yml up -d

# Mount your cloud credentials via .env or host config directories
# See .env.example for configuration options
```

### Remote Models over Tailscale

Reach a model server that lives on your [Tailscale](https://tailscale.com) tailnet (e.g. a
workstation or DGX running vLLM) from inside the container, **from anywhere**, including when your
laptop is off the home/lab LAN.

A `tailscale` **sidecar** joins `forge`'s network namespace (`network_mode: service:forge`, the same
pattern as the MSF/cloud overlays). `forge` stays the namespace owner, so it keeps its bridge
network, `host.docker.internal`, and ports (a host-local llama.cpp server keeps working) **and** gains
tailnet reachability. The `NET_ADMIN` + TUN privilege lives only on the throwaway sidecar; `forge`
keeps `cap_drop:[ALL]`.

Crucially, this keeps Tailscale **off your host**, so a managed host VPN (e.g. **Cloudflare WARP**)
is left untouched. The sidecar's WireGuard traffic simply egresses through your host's existing
default route. (Your WARP egress policy must allow Tailscale's coordination/DERP: outbound UDP 41641
and 443.)

**On the model server first** (the tailnet peer, e.g. your DGX):

- It must be joined to the same tailnet. `tailscale ip -4` on that box prints its `100.x` address.
- The inference server must listen on the tailnet interface, not just loopback. For vLLM:
  `vllm serve <model> --host 0.0.0.0 --port 8000`. A server bound to `127.0.0.1` is unreachable from
  the tailnet, so the container won't see it.

**Bring up the overlay:**

```bash
# 1. Mint an auth key (ephemeral + tagged recommended): https://login.tailscale.com/admin/settings/keys
# 2. Fill these into .env:
#      TS_AUTHKEY=tskey-auth-...
#      DGX_VLLM_URL=http://<peer-tailnet-ip>:8000/v1      # the peer's 100.x ip, NOT its LAN ip
#      DGX_VLLM_MODEL=Qwen/Qwen3.6-27B-FP8                # optional; the model id the server serves
docker compose -f docker-compose.yml -f docker-compose.tailscale.yml up -d
```

**Verify the link:**

```bash
# the tailscale CLI lives in the SIDECAR. Confirm the mesh is up and the peer is listed:
docker compose -f docker-compose.yml -f docker-compose.tailscale.yml exec tailscale tailscale status

# drop into the workstation and confirm the model endpoint is reachable from forge:
docker compose -f docker-compose.yml -f docker-compose.tailscale.yml exec forge bash
curl -s "$DGX_VLLM_URL/models"     # (inside forge) should return the served model list
```

**Point the agents at it** (inside the `forge` shell):

```bash
hermes-switch spark                # Hermes:  uses $DGX_VLLM_URL / $DGX_VLLM_MODEL, then run: hermes
opencode                           # OpenCode: run /models and pick "DGX Spark vLLM"
```

> **Order matters, and it resets on rebuild.** `hermes-switch` rewrites the per-container
> `~/.hermes/config.yaml`, which is NOT a persistent volume. Any `up --build` (or other recreate)
> starts a fresh container whose `entrypoint.sh` re-seeds that file from the bundled **llama.cpp**
> template (`default: local-llamacpp`, `base_url: host.docker.internal:8080`). So always run
> `hermes-switch spark` **after** the rebuild, in the new container, **before** launching `hermes`.
> Running it on the old container and then rebuilding silently discards the switch.

**Knobs** (all via `.env`): override the endpoint/model with `DGX_VLLM_URL` / `DGX_VLLM_MODEL`, the
tailnet node name with `TS_HOSTNAME`, and extra `tailscale up` flags with `TS_EXTRA_ARGS` (for
example `--advertise-tags=tag:agent-forge`, once that tag is defined in your tailnet ACLs). Node
identity persists in the `tailscale-state` volume across restarts. Stack with other overlays as
usual, e.g. add `-f docker-compose.hermes.yml` to also install the Hermes agent. That overlay sets
the `INSTALL_HERMES=true` **build arg**, so it only takes effect with `--build`: a plain `up` that
adds the overlay to an already-built image will NOT install the `hermes` binary. Full Hermes stack:

```bash
docker compose -f docker-compose.yml -f docker-compose.hermes.yml -f docker-compose.tailscale.yml up -d --build
```

**Troubleshooting:**

- `curl` hangs or connection refused: the server isn't bound to the tailnet (`--host 0.0.0.0`), the
  port is wrong, or the peer is offline.
- `tailscale status` shows an auth error or no peer: a bad/expired `TS_AUTHKEY`, or `TS_EXTRA_ARGS`
  advertised a tag not defined in your ACLs (clear it and re-run `up`).
- Works at home but not remote: confirm your host VPN (e.g. Cloudflare WARP) permits Tailscale egress
  (outbound UDP 41641 and 443).
- `hermes: command not found`: the `hermes` binary is opt-in and was never built into this image. Add
  `-f docker-compose.hermes.yml` AND `--build` (see above). Note `hermes-switch` ships in every image
  regardless, so a working `hermes-switch` does NOT mean `hermes` is installed.
- Hermes launches but the banner reads `local-llamacpp` and you get `APIConnectionError on custom`:
  the config was reseeded to the llama.cpp template by a rebuild. Re-run `hermes-switch spark` in the
  current container, then verify with `grep -A4 '^model:' ~/.hermes/config.yaml` (the `base_url` must
  be your peer's `100.x:8000`, not `host.docker.internal:8080`), then launch `hermes`. To make the
  Spark config survive rebuilds, mount a named volume at `/home/operator/.hermes` or change the
  template default in `config/hermes-config.yaml`.

### Combining Overlays

```bash
# Full stack: base + MSF + cloud
docker compose \
  -f docker-compose.yml \
  -f docker-compose.msf.yml \
  -f docker-compose.cloud.yml \
  up -d
```

## Architecture

- **Base:** Ubuntu 24.04 (noble)
- **Runtimes:** Node.js 20 LTS, Python 3.12, Go tools (compiled in build)
- **User:** `operator` (UID 1000, passwordless sudo)
- **Multi-arch:** x86_64 + arm64
- **Networking:** Bridge mode by default, `host.docker.internal` to reach a host-local llama.cpp server
- **Workspace:** `./workspace` mounted at `~/workspace`, shared between host and container

### Build Stages

A single `Dockerfile` builds the full image. Hermes is the one opt-in payload, a gated `RUN` block
controlled by the `INSTALL_HERMES` build arg.

1. **go-builder**: Compiles Go recon tools (gobuster, ffuf, nuclei, httpx, subfinder, amass)
2. **base**: Ubuntu 24.04 with system packages and runtimes
3. **ai-agents**: Claude, OpenCode, Codex, omp (always); Hermes if `INSTALL_HERMES=true`
4. **base-tools**: Recon + dual-use + offensive + DFIR (nmap, nikto, radare2, sqlmap, impacket, volatility3, chainsaw, Go binaries, and more), all installed
5. **final**: Non-root user setup, package age gate, workspace, entrypoint

> **Image size note:** the full base is roughly **~5-6 GB** (AI agents + recon + offensive + DFIR +
> dual-use; amd64 runs a little smaller than arm64). The Hermes agent is the single biggest payload
> (~6 GB, it provisions its own Python 3.11 + ffmpeg), which is why it stays opt-in.

### Versioning & Reproducibility

Pinning is deliberate, not blanket:

- **Pinned** for reproducible builds: base images (by digest/patch tag), the Go security tools, the
  AI CLI agents (`codex`, `ai-sdk`). Bump these
  intentionally.
- **Tracks latest** on purpose: `chainsaw`, `hayabusa`, and `PEASS-ng` bundle detection rules /
  privesc checks that you want current, and `nuclei`'s templates self-update at runtime (the binary
  is pinned). Freezing these would silently weaken coverage. Pin them only if you need
  audit-grade reproducibility, and bump on a schedule.

## Pull from Docker Hub

```bash
docker pull deruke/agent-forge:latest
```

## Build Locally

```bash
# Full base (everything except Hermes)
docker build -t agent-forge:latest .

# With the Hermes local-model agent
docker build --build-arg INSTALL_HERMES=true -t agent-forge:hermes .

# Multi-arch base (push to registry)
docker buildx create --name forge-builder --use
docker buildx build --platform linux/amd64,linux/arm64 \
  -t deruke/agent-forge:base \
  --push .
```

## License

Released under the [MIT License](LICENSE), free to use, modify, and redistribute, including for
your own training and engagements. See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

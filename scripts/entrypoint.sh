#!/usr/bin/env bash
# agent-forge entrypoint — display MOTD and hand off to CMD
set -e

# Show welcome banner
if [ -f /etc/motd ]; then
    cat /etc/motd
fi

# Verify API key presence (warn, don't block)
missing_keys=()
[ -z "$ANTHROPIC_API_KEY" ] && missing_keys+=("ANTHROPIC_API_KEY")
[ -z "$OPENAI_API_KEY" ]    && missing_keys+=("OPENAI_API_KEY")

if [ ${#missing_keys[@]} -gt 0 ]; then
    echo ""
    echo "⚠  Missing API keys: ${missing_keys[*]}"
    echo "   Set them in your .env file and restart the container."
    echo ""
fi

# Seed opencode config (NIM default + Ollama/Spark providers) if absent.
# Global seed so `opencode` finds it from ANY directory (e.g. a lab subdir), not just ~/workspace.
if [ ! -f "$HOME/.config/opencode/opencode.json" ] && [ -f "$HOME/.opencode-template.json" ]; then
    mkdir -p "$HOME/.config/opencode"
    cp "$HOME/.opencode-template.json" "$HOME/.config/opencode/opencode.json"
    echo "  Seeded ~/.config/opencode/opencode.json (NVIDIA NIM default + Ollama/Spark)"
fi
# Workspace copy too, so it's visible/editable next to your lab files. This is optional and MUST NOT
# abort the container: on Linux the mounted ./workspace can be owned by a non-1000 host user, leaving
# operator unable to write. Guard the copy so a read-only/foreign-owned mount just skips (never exits
# under `set -e`).
if [ ! -f "$HOME/workspace/opencode.json" ] && [ -f "$HOME/.opencode-template.json" ]; then
    if cp "$HOME/.opencode-template.json" "$HOME/workspace/opencode.json" 2>/dev/null; then
        echo "  Seeded workspace/opencode.json (NVIDIA NIM default + Ollama/Spark)"
    else
        echo "  Skipped workspace/opencode.json seed — mounted ~/workspace not writable by operator (uid 1000)."
        echo "    Fix on the host: chown -R 1000:1000 ./workspace"
    fi
fi

# Wire OpenCode to the LiteLLM router too, but ONLY when both env vars are set (mirrors omp). Deep-
# merges the litellm provider (env-ref baseURL/apiKey — no hardcoded endpoint) into the seeded
# opencode.json files. Idempotent; needs jq (shipped in the base image). set -e-safe: the whole
# merge is a single `if` condition, so a non-writable workspace mount just skips.
if [ -n "${LITELLM_BASE_URL:-}" ] && [ -n "${LITELLM_API_KEY:-}" ] && [ -f "$HOME/.opencode-litellm-template.json" ]; then
    for _oc in "$HOME/.config/opencode/opencode.json" "$HOME/workspace/opencode.json"; do
        [ -f "$_oc" ] || continue
        _tmp="$(mktemp)"
        if jq -s '.[0] * {provider: {litellm: .[1].provider.litellm}}' "$_oc" "$HOME/.opencode-litellm-template.json" > "$_tmp" 2>/dev/null && [ -s "$_tmp" ] && cp "$_tmp" "$_oc" 2>/dev/null; then
            echo "  Wired OpenCode 'litellm' provider (LiteLLM router) -> ${_oc}"
        fi
        rm -f "$_tmp"
    done
fi

# OpenCode default model. Chosen from whichever provider keys are present, at runtime, so the same
# image works for a LAN Spark box and a stranger's DO key with no config edits. Precedence is
# reachability-weighted: a Spark endpoint you explicitly set AND that answers wins (local + free);
# then DO, then LiteLLM, then NVIDIA NIM (free tier). No key set leaves the cloud-safe baked default
# and prints guidance (never a LAN-only Spark default the user can't reach). Runs AFTER the LiteLLM
# merge so it operates on the final config. set -e-safe: every write is guarded.
select_default_model() {
    if [ -n "${DGX_VLLM_URL:-}" ] && curl -sf --connect-timeout 1 --max-time 1 "${DGX_VLLM_URL%/}/models" >/dev/null 2>&1; then
        echo "spark/Qwen3.8-Flash-Next"
    elif [ -n "${DO_API_KEY:-}" ]; then
        echo "do/glm-5.3"
    elif [ -n "${LITELLM_BASE_URL:-}" ] && [ -n "${LITELLM_API_KEY:-}" ]; then
        echo "litellm/glm-5"
    elif [ -n "${NVIDIA_API_KEY:-}" ]; then
        echo "nvidia/nvidia/llama-3.3-nemotron-super-49b-v1.5"
    fi
}
# `|| true` keeps the assignment set -e-safe: select_default_model returns nonzero when no branch
# matches (no keys), and a bare assignment with a failing command substitution can abort under set -e
# on some bash builds. The explicit guard makes the "no key -> empty default" path bulletproof.
_default_model="$(select_default_model || true)"
if [ -n "$_default_model" ]; then
    for _oc in "$HOME/.config/opencode/opencode.json" "$HOME/workspace/opencode.json"; do
        [ -f "$_oc" ] || continue
        _tmp="$(mktemp)"
        if jq --arg m "$_default_model" '.model = $m' "$_oc" > "$_tmp" 2>/dev/null && [ -s "$_tmp" ] && cp "$_tmp" "$_oc" 2>/dev/null; then
            echo "  OpenCode default model -> ${_default_model} (chosen from your provider keys)"
        fi
        rm -f "$_tmp"
    done
else
    echo "  OpenCode: no provider key detected (Spark/DO/LiteLLM/NVIDIA). Add one to .env, or pick a model in-agent with 'oc /models'."
fi

# DigitalOcean serverless inference ('do' provider) authenticates with DO_API_KEY. Report it like
# the other providers so the user knows DO is live without reading the config.
if [ -n "${DO_API_KEY:-}" ]; then
    echo "  DigitalOcean inference: DO_API_KEY set, 'do' provider ready (e.g. oc -m do/glm-5.3 ...)"
fi

# Optional: pre-wire numbat's OpenCode monitoring plugin (observe-only). Off by default so the
# M6 lab installs it as a hands-on step. Flip NUMBAT_AUTOWIRE=true in .env to make it turnkey.
if [ "${NUMBAT_AUTOWIRE:-false}" = "true" ] && command -v numbat >/dev/null 2>&1; then
    if numbat hook install --agent opencode --emit all >/dev/null 2>&1; then
        echo "  numbat: OpenCode monitoring plugin wired (observe-only)"
    fi
fi

# Seed Hermes config from template if absent (so it stays editable without a rebuild)
if [ ! -f "$HOME/.hermes/config.yaml" ] && [ -f "$HOME/.hermes-template.yaml" ]; then
    cp "$HOME/.hermes-template.yaml" "$HOME/.hermes/config.yaml"
    echo "  Seeded ~/.hermes/config.yaml (llama.cpp endpoint)"
fi

# Seed omp (oh-my-pi) providers -> ~/.omp/agent/models.yml from whichever keys are present, mirroring
# the OpenCode providers (Spark/DO/LiteLLM/NVIDIA). omp auto-discovers each provider's full model list
# from its /v1/models, so we only define endpoint + key (plus one seed model) per provider. The default
# role uses the same reachability-weighted precedence as OpenCode (reuses $_default_model computed
# above). Keys come from env at runtime, never baked into the image. Seed-once: skip if it already
# exists so in-container edits persist. set -e-safe (all writes guarded by the outer if).
if [ ! -f "$HOME/.omp/agent/models.yml" ]; then
    mkdir -p "$HOME/.omp/agent"
    _omp="$HOME/.omp/agent/models.yml"
    echo "providers:" > "$_omp"
    if [ -n "${DGX_VLLM_URL:-}" ]; then
        { echo "  spark:"; echo "    baseUrl: ${DGX_VLLM_URL}"; echo "    api: openai-completions"; \
          echo "    apiKey: no-key-needed"; echo "    models:"; echo "      - id: Qwen3.8-Flash-Next"; \
          echo "        name: Qwen3.8 Flash Next (DGX Spark)"; echo "        contextWindow: 262144"; \
          echo "        maxTokens: 32000"; } >> "$_omp"
    fi
    if [ -n "${DO_API_KEY:-}" ]; then
        { echo "  do:"; echo "    baseUrl: ${DO_INFERENCE_BASE_URL:-https://inference.do-ai.run/v1}"; \
          echo "    api: openai-completions"; echo "    apiKey: ${DO_API_KEY}"; echo "    models:"; \
          echo "      - id: glm-5.3"; echo "        name: GLM-5.3 (DigitalOcean)"; \
          echo "        contextWindow: 200000"; echo "        maxTokens: 32000"; } >> "$_omp"
    fi
    if [ -n "${LITELLM_BASE_URL:-}" ] && [ -n "${LITELLM_API_KEY:-}" ]; then
        { echo "  litellm:"; echo "    baseUrl: ${LITELLM_BASE_URL}"; echo "    api: openai-completions"; \
          echo "    apiKey: ${LITELLM_API_KEY}"; echo "    models:"; echo "      - id: glm-5"; \
          echo "        name: GLM-5 (LiteLLM)"; echo "        contextWindow: 200000"; \
          echo "        maxTokens: 128000"; } >> "$_omp"
    fi
    if [ -n "${NVIDIA_API_KEY:-}" ]; then
        { echo "  nvidia:"; echo "    baseUrl: https://integrate.api.nvidia.com/v1"; \
          echo "    api: openai-completions"; echo "    apiKey: ${NVIDIA_API_KEY}"; echo "    models:"; \
          echo "      - id: nvidia/llama-3.3-nemotron-super-49b-v1.5"; \
          echo "        name: Nemotron Super 49B (NVIDIA NIM)"; echo "        contextWindow: 131072"; \
          echo "        maxTokens: 8192"; } >> "$_omp"
    fi
    _omp_default=""
    case "$_default_model" in
        spark/*)   _omp_default="spark/Qwen3.8-Flash-Next" ;;
        do/*)      _omp_default="do/glm-5.3" ;;
        litellm/*) _omp_default="litellm/glm-5" ;;
        nvidia/*)  _omp_default="nvidia/nvidia/llama-3.3-nemotron-super-49b-v1.5" ;;
    esac
    if [ -n "$_omp_default" ]; then
        printf 'modelRoles:\n  default: %s\n' "$_omp_default" > "$HOME/.omp/agent/config.yml"
        echo "  omp: providers seeded from your keys; default -> ${_omp_default}"
    else
        echo "  omp: no provider key detected (Spark/DO/LiteLLM/NVIDIA); omp will fall back to standard env vars (ANTHROPIC_API_KEY, etc.)"
    fi
fi

# Probe a host service (non-blocking). $1=url $2=ready-msg $3=hint-msg
probe_host() {
    if curl -sf --max-time 1 "$1" >/dev/null 2>&1; then
        echo "  $2"
    else
        echo "  $3"
    fi
}

probe_host "http://host.docker.internal:11434/api/tags" \
    "Ollama detected on host — local models available via: oc" \
    "Ollama not detected on host. Start Ollama on your Mac for local model support."

probe_host "http://host.docker.internal:8080/v1/models" \
    "llama.cpp detected on host — Hermes ready via: hm  (hermes)" \
    "llama.cpp not on host:8080. Start: llama-server -m <model.gguf> --host 0.0.0.0 --port 8080"

# Package Age Gate status
_gate_mode="${PACKAGE_AGE_GATE:-enforce}"
case "$_gate_mode" in
    enforce) echo "  Package Age Gate: ENFORCING (blocks packages < ${PACKAGE_AGE_GATE_THRESHOLD:-7} days old)" ;;
    audit)   echo "  Package Age Gate: AUDIT mode (logging only)" ;;
    off)     echo "  Package Age Gate: DISABLED" ;;
esac

exec "$@"

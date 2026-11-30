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

# Seed omp (oh-my-pi) provider config -> ~/.omp/agent/{models,config}.yml if absent, substituting
# the LiteLLM endpoint + key from $LITELLM_BASE_URL / $LITELLM_API_KEY at runtime. Neither the
# endpoint nor the key is baked into the image.
if [ -n "${LITELLM_BASE_URL:-}" ] && [ -n "${LITELLM_API_KEY:-}" ] && [ ! -f "$HOME/.omp/agent/models.yml" ] && [ -f "$HOME/.omp-models-template.yml" ]; then
    mkdir -p "$HOME/.omp/agent"
    sed -e "s|__LITELLM_BASE_URL__|${LITELLM_BASE_URL}|g" \
        -e "s|__LITELLM_API_KEY__|${LITELLM_API_KEY}|g" \
        "$HOME/.omp-models-template.yml" > "$HOME/.omp/agent/models.yml"
    cp "$HOME/.omp-config-template.yml" "$HOME/.omp/agent/config.yml"
    echo "  Seeded ~/.omp/agent/{models,config}.yml (omp -> LiteLLM @ ${LITELLM_BASE_URL})"
elif [ ! -f "$HOME/.omp/agent/models.yml" ]; then
    echo "  omp: set LITELLM_BASE_URL and LITELLM_API_KEY in .env to auto-wire omp to your LiteLLM proxy"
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

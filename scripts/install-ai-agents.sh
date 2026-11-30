#!/usr/bin/env bash
# Install the AI CLI agents (Claude, OpenCode, Codex, omp; Hermes)
# Used during Docker build (Stage 3) or standalone setup
set -euo pipefail

echo "=== Installing Claude Code ==="
curl -fsSL https://claude.ai/install.sh | bash

echo "=== Installing OpenCode ==="
curl -fsSL https://opencode.ai/install | bash

echo "=== Installing Codex CLI ==="
npm install -g @openai/codex

echo "=== Installing oh-my-pi (omp) ==="
# Force --binary: the default installer's `bun install -g` lands in a per-user dir the container's
# operator user can't read; the prebuilt binary is self-contained. PI_INSTALL_DIR puts it on a
# global PATH dir. The installer smoke-tests the binary before reporting success.
curl -fsSL https://omp.sh/install | PI_INSTALL_DIR=/usr/local/bin sh -s -- --binary

echo "=== Installing Hermes Agent (NousResearch) ==="
# Non-interactive install. Provider config is pre-seeded via config/hermes-config.yaml
# (-> ~/.hermes/config.yaml); we deliberately skip the interactive `hermes setup` wizard.
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash

echo "=== AI Agent Installation Complete ==="
echo "Installed:"
echo "  - Claude Code (claude)"
echo "  - OpenCode (opencode)"
echo "  - Codex CLI (codex)"
echo "  - oh-my-pi (omp)"
echo "  - Hermes Agent (hermes) -> local llama.cpp via host.docker.internal:8080"

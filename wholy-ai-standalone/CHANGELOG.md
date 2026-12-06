# Changelog

## 0.3.1

- Added Termux installation and runit supervision for persistent Android background use.
- Added optional Termux:Boot startup, wake-lock request, service controls and rotated service logs.
- Documented Android battery-management limits and kept the service bound to loopback.

## 0.3.0

- Added AUTO/MANUAL provider selection with configured and live-discovered model catalogs.
- Added OpenRouter `openrouter/free`, `:free` detection, and provider pricing metadata.
- Added DeepSeek, Groq and NVIDIA NIM OpenAI-compatible provider adapters.
- Added per-provider priority/enablement and per-model enablement, pricing classification and health.
- Added HTTP/quota classification, reset-aware cooldowns, temporary recovery and paused-run resumption.
- Preserved each agent's identity and prompt context across provider/model fallback; recorded actual model attribution and fallback history.
- Added free-only defaults, explicit paid-use authorization, known-price checks and a monthly spending cap.
- Added rate-limit header tracking and OpenRouter account credit/key usage lookup.
- Added regression coverage for quota fallback, recovery, context preservation, free-only behavior and spend limits.

## 0.2.0

- Applied the standalone backend repair, including consistent provider token-limit handling and agent editing.
- Added encrypted-at-rest provider credentials and a local master-key file.
- Added agent instructions and edit controls; blank API-key edits preserve the existing key.
- Added optional multi-agent peer review before final synthesis.
- Implemented distinct supervised and hybrid approval checkpoints.
- Added task cancellation and restart recovery from persisted orchestration stages.
- Added database migrations for existing local 0.1 data without dropping agents or runs.
- Added request validation, response hardening and local-only deployment guidance.

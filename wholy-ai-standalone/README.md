# Wholy AI — Standalone 0.3.1

A local-first, single-user multi-agent AI workspace. The application runs on the user's machine, serves its included responsive web interface, stores tasks and agent configuration in SQLite, and connects directly to configured provider APIs.

## Run

Requirements: Python 3.10+ and internet access for the one-time Python dependency installation and hosted-provider calls.

```bash
cd wholy-ai-standalone
./run.sh
```

Windows: run `run.bat`. Open <http://127.0.0.1:8765>. The launcher creates a local virtual environment, installs the one required dependency (`cryptography`) and starts the server. For an offline install, install `cryptography` into the chosen Python environment first, then run `python3 -m wholy.server`.

## Android (Termux)

Wholy runs as a local web app on Android; open it in the phone's browser at <http://127.0.0.1:8765>. Install Termux from F-Droid or GitHub, and keep Termux and its companion apps from the same source. Clone or copy this project into Termux's private home directory (for example `~/wholy-ai-standalone`), not `/sdcard` or shared storage. From that directory run:

```sh
bash termux/install.sh
```

The installer creates the Python environment and registers Wholy with `termux-services`. The runit supervisor restarts the server if it exits; logs rotate under `$PREFIX/var/log/sv/wholy-ai/`. Control the service with `termux/wholy start`, `stop`, `restart`, `status` or `logs`. App data and the encryption key persist in `~/.local/share/wholy-ai/`, separate from the source directory.

For automatic startup after a device reboot, also install and open the matching Termux:Boot app once. Install the matching Termux:API Android companion app too if you want the boot script's wake-lock request to work. The installer places a boot script in `~/.termux/boot/`; it requests a Termux wake lock and starts enabled services. In Android settings, set Termux battery usage to **Unrestricted** (wording varies by manufacturer). Android vendors can still force-stop or restrict background processes, so keep Termux allowed to run in the background and check `termux/wholy status` after reboot. This improves persistence but cannot guarantee uninterrupted operation on every device or during power-saving/force-stop conditions.

The service binds only to `127.0.0.1`; do not change it to a LAN/public address because this single-user build has no remote authentication. Hosted AI calls still require internet access and provider credentials. Ollama is not included and requires a separately supported Android-compatible installation.

OpenRouter's free models still require an OpenRouter API key; `:free` means zero model price, not anonymous access. If task logs show HTTP 401 or “Missing Authentication header,” open **Agents**, edit the OpenRouter agent, enter/save the API key from your OpenRouter account, and use **Test** before retrying the task. Do not paste API keys into task prompts or shared logs.

## Providers

Configure agents in **Agents**. Supported direct provider adapters are:

- OpenAI Chat Completions.
- OpenRouter (OpenAI-compatible endpoint).
- Anthropic Messages.
- Google Gemini generateContent.
- DeepSeek.
- Groq.
- NVIDIA NIM.
- Ollama's OpenAI-compatible endpoint.
- Custom OpenAI-compatible endpoints.

Use the provider's actual model ID. OpenAI GPT-6-family models use `max_completion_tokens`; other compatible providers use `max_tokens` unless their API contract changes.

## Automatic model routing and cost protection

The **Agents → Auto Model Routing & Cost Protection** panel defaults to **AUTO** and **Free models only**. In AUTO, Wholy discovers configured provider catalogs and considers models from enabled agent profiles while preserving the selected agent's name, role, instructions and complete request context. The preferred model is tried first; provider priority, prior success counts and recent selections order fallbacks. Each successful response and fallback is recorded in that agent's task timeline with the actual provider and model returned by the API.

Models are only considered free when the provider exposes zero prompt and completion prices, the model uses OpenRouter's `:free` suffix or `openrouter/free`, the model is local Ollama, or the user explicitly classifies a configured model's allowance as free. A provider with free trial credits is **not** automatically treated as free. OpenRouter free models still have account rate/usage limits; they are not unlimited. AUTO caches model catalogs for 15 minutes and refreshes them on demand in the dashboard.

Rate-limit responses use `Retry-After`, provider reset headers and explicit daily/monthly quota messages where present. Authentication and endpoint errors are held until configuration changes; network, service and generic rate-limit failures receive bounded cooldowns. Tasks wait in `waiting_for_models` when all eligible models are temporarily unavailable, then resume after an eligible model's cooldown expires. Permanently blocked authentication or endpoint errors are reported rather than retried continuously.

Paid calls are disabled by default. Turning off **Free models only** does not itself authorize paid calls: the separate **Explicitly allow paid models** option, a positive monthly spending cap, and known per-token pricing are all required. The cap reserves a conservative pre-call cost estimate and accounts for reported usage where available. Models with unknown prices remain excluded from automatic paid routing. Wholy never buys credits. OpenRouter account usage can be refreshed from its supported credits/key endpoints; other provider rate-limit headers are displayed when the provider returns them.

**AUTO** can only route to models whose provider connection, credential and model are configured in Wholy. Free-tier eligibility on providers that do not publish model prices must be explicitly classified by the user; Wholy does not infer a free allowance from provider brand or trial credits.

Microsoft Copilot is not represented as a direct personal-Copilot API integration. A genuine Azure AI Foundry / Copilot Studio connector requires its own tenant, app registration, scopes and supported endpoint; it is not fabricated in this build.

## Agent workflow

1. The first selected agent creates a plan.
2. Selected specialist agents independently contribute.
3. When enabled, each selected agent peer-reviews the other agents' contributions.
4. The lead agent consolidates the contributions and reviews.
5. The event timeline, status and final result are persisted in SQLite.

The three execution modes have distinct behaviour:

- **Autonomous:** proceed from planning through contributions, peer review and synthesis.
- **Supervised:** stop after the plan and wait for the user to approve it.
- **Hybrid:** proceed automatically, but pause for the user to review partial results if one or more agents fail before synthesis.

A user can cancel a queued, active, approval-waiting or quota-paused task. An in-progress provider request is not forcibly interrupted; cancellation is applied at the next orchestration checkpoint.

## Persistence and recovery

- Database: `~/.local/share/wholy-ai/wholy.db` by default.
- Encryption key: `~/.local/share/wholy-ai/master.key` by default.
- Workspace: `./workspace` beside this distribution by default.
- `WHOLY_HOME`, `WHOLY_WORKSPACE`, `WHOLY_HOST` and `WHOLY_PORT` can override those defaults.

Queued and interrupted runs are recovered on server startup. Completed plan/contribution/review stages are reused from the event log; unfinished stages resume. This is **at-least-once** recovery: a provider request interrupted before its result was saved may be repeated and may incur another API charge. No external file or repository changes are performed by this release.

## Credential protection

Provider API keys are encrypted in SQLite using Fernet. On first start, Wholy creates a random local master key with restrictive file permissions. The data directory and database are also restricted where the operating system supports POSIX permissions.

**Back up `master.key` securely alongside the database.** Without the matching key, encrypted provider credentials cannot be recovered. Do not share the key or database. `WHOLY_MASTER_KEY` can supply a Fernet key through the process environment for managed deployments; use the same value when moving the data directory.

This is a local single-user application, not a hardened multi-user Internet service. It binds to `127.0.0.1` by default. The build has no remote-user authentication. Do not set `WHOLY_HOST=0.0.0.0` on an untrusted network.

## Agent configuration

Each agent stores its provider, model, optional endpoint override, role, persistent instructions, enabled state and encrypted API key. Editing an agent with a blank API-key field preserves its existing key. The explicit **Remove the stored API key** option clears it.

The application never returns API key material from its agent-list or agent-update APIs.

## API overview

- `GET /api/health`
- `GET /api/providers`
- `GET /api/routing`
- `POST /api/routing`
- `GET /api/models?refresh=1`
- `GET /api/usage`
- `GET /api/agents`
- `POST /api/agents`
- `PUT /api/agents/{id}`
- `DELETE /api/agents/{id}`
- `POST /api/agents/test`
- `POST /api/tasks`
- `GET /api/runs`
- `GET /api/runs/{id}`
- `POST /api/runs/{id}/approve`
- `POST /api/runs/{id}/cancel`

All endpoints are intended for the local single-user UI. Do not expose them to an untrusted network.

## Current scope and known limitations

This release delivers the local multi-provider collaboration foundation. It does not yet include arbitrary plugin execution, browser research tools, GitHub write access, sandboxed code execution, repository editing, shared multi-user accounts, cloud sync, native mobile apps or a direct Microsoft Copilot personal-subscription API. The agents produce and review task outputs; the application does not claim that they have changed project files or executed commands.

The next development increments should add permissioned workspace tools and isolated project workspaces, then a proper plugin interface and provider-specific OAuth connectors. These must be implemented and tested before being presented as available features.

## Verification

Run the local regression suite:

```bash
python3 -m unittest discover -s tests -v
```

Tests use mocked provider requests and local temporary databases. They cover automatic selection, rate-limit fallback, model cooldown/recovery, preserved agent context, OpenRouter free-model discovery, context-limit retry, cost-cap enforcement and persistent pause/resume. They do not verify real provider credentials, account quotas or external network availability.

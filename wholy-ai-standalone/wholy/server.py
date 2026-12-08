#!/usr/bin/env python3
"""Wholy AI — local-first multi-agent workbench (standalone release)."""
from __future__ import annotations

import json
from contextlib import contextmanager
import email.utils
import math
import os
import re
import sqlite3
import threading
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

APP_DIR = Path(__file__).resolve().parent
ROOT_DIR = APP_DIR.parent
DATA_DIR = Path(os.environ.get("WHOLY_HOME", Path.home() / ".local/share/wholy-ai")).expanduser().resolve()
WORKSPACE = Path(os.environ.get("WHOLY_WORKSPACE", ROOT_DIR / "workspace")).expanduser().resolve()
DB_PATH = DATA_DIR / "wholy.db"
KEY_PATH = DATA_DIR / "master.key"
MAX_BODY_BYTES = 1_000_000
MAX_AGENTS_PER_RUN = 6
DB_LOCK = threading.RLock()

PROVIDERS: dict[str, dict[str, str]] = {
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1", "kind": "openai"},
    "openrouter": {"label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1", "kind": "openai"},
    "anthropic": {"label": "Anthropic", "base_url": "https://api.anthropic.com", "kind": "anthropic"},
    "gemini": {"label": "Google Gemini", "base_url": "https://generativelanguage.googleapis.com/v1beta", "kind": "gemini"},
    "deepseek": {"label": "DeepSeek", "base_url": "https://api.deepseek.com/v1", "kind": "openai"},
    "groq": {"label": "Groq", "base_url": "https://api.groq.com/openai/v1", "kind": "openai"},
    "nvidia": {"label": "NVIDIA NIM", "base_url": "https://integrate.api.nvidia.com/v1", "kind": "openai"},
    "ollama": {"label": "Ollama (local)", "base_url": "http://localhost:11434/v1", "kind": "openai"},
    "custom": {"label": "OpenAI-compatible / custom", "base_url": "", "kind": "openai"},
}

DEFAULT_ROUTING_SETTINGS = {
    "selection_mode": "auto",
    "free_only": True,
    "allow_paid": False,
    "monthly_spending_limit": 0.0,
}


class ProviderError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        category: str = "provider_error",
        retry_at: datetime | None = None,
        permanent: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.category = category
        self.retry_at = retry_at
        self.permanent = permanent


class NoEligibleModelsError(RuntimeError):
    def __init__(self, message: str, retry_at: datetime | None = None) -> None:
        super().__init__(message)
        self.retry_at = retry_at


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_private_storage() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    try:
        DATA_DIR.chmod(0o700)
        WORKSPACE.chmod(0o700)
    except OSError:
        pass


def get_cipher() -> Fernet:
    """Get the local credential encryption key; never store provider keys in plaintext."""
    env_key = os.environ.get("WHOLY_MASTER_KEY")
    if env_key:
        try:
            return Fernet(env_key.encode("ascii"))
        except Exception as exc:
            raise RuntimeError("WHOLY_MASTER_KEY is invalid; use a Fernet-compatible key.") from exc
    ensure_private_storage()
    if not KEY_PATH.exists():
        key = Fernet.generate_key()
        fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
    try:
        KEY_PATH.chmod(0o600)
    except OSError:
        pass
    return Fernet(KEY_PATH.read_bytes().strip())


CIPHER = get_cipher()


def encrypt_secret(value: str) -> str:
    return CIPHER.encrypt(value.encode("utf-8")).decode("ascii") if value else ""


def decrypt_secret(value: str) -> str:
    if not value:
        return ""
    try:
        return CIPHER.decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeError) as exc:
        raise RuntimeError("The stored provider credential cannot be decrypted. Check the Wholy master key backup.") from exc


@contextmanager
def connect_db():
    ensure_private_storage()
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with DB_LOCK, connect_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                base_url TEXT NOT NULL DEFAULT '',
                api_key TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'Specialist agent',
                enabled INTEGER NOT NULL DEFAULT 1,
                created TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                task TEXT NOT NULL,
                status TEXT NOT NULL,
                created TEXT NOT NULL,
                updated TEXT NOT NULL,
                final TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                agent TEXT NOT NULL,
                kind TEXT NOT NULL,
                content TEXT NOT NULL,
                created TEXT NOT NULL,
                FOREIGN KEY(run_id) REFERENCES runs(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS provider_controls (
                provider TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 100
            );
            CREATE TABLE IF NOT EXISTS model_health (
                profile_id TEXT NOT NULL,
                model TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                pricing_class TEXT NOT NULL DEFAULT 'unknown',
                input_price REAL,
                output_price REAL,
                unavailable_until TEXT NOT NULL DEFAULT '',
                failure_count INTEGER NOT NULL DEFAULT 0,
                success_count INTEGER NOT NULL DEFAULT 0,
                last_selected TEXT NOT NULL DEFAULT '',
                last_success TEXT NOT NULL DEFAULT '',
                last_error TEXT NOT NULL DEFAULT '',
                last_error_category TEXT NOT NULL DEFAULT '',
                quota_json TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY(profile_id, model)
            );
            CREATE TABLE IF NOT EXISTS provider_catalog (
                profile_id TEXT PRIMARY KEY,
                models_json TEXT NOT NULL DEFAULT '[]',
                checked_at TEXT NOT NULL DEFAULT '',
                error TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS routing_usage (
                month TEXT PRIMARY KEY,
                amount REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS budget_reservations (
                id TEXT PRIMARY KEY,
                amount REAL NOT NULL,
                created TEXT NOT NULL
            );
            """
        )
        migrations = {
            "agents": {
                "instructions": "TEXT NOT NULL DEFAULT ''",
                "api_key_enc": "TEXT NOT NULL DEFAULT ''",
                "pricing_class": "TEXT NOT NULL DEFAULT 'unknown'",
            },
            "runs": {
                "agent_ids": "TEXT NOT NULL DEFAULT '[]'",
                "mode": "TEXT NOT NULL DEFAULT 'autonomous'",
                "context": "TEXT NOT NULL DEFAULT ''",
                "peer_review": "INTEGER NOT NULL DEFAULT 1",
                "cancel_requested": "INTEGER NOT NULL DEFAULT 0",
                "resume_count": "INTEGER NOT NULL DEFAULT 0",
                "approval_stage": "TEXT NOT NULL DEFAULT ''",
            },
        }
        for table, columns in migrations.items():
            existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name, definition in columns.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
        # Migrate old plaintext API keys to encrypted storage without deleting agents.
        rows = conn.execute("SELECT id, api_key, api_key_enc FROM agents WHERE api_key <> ''").fetchall()
        for row in rows:
            if not row["api_key_enc"]:
                conn.execute("UPDATE agents SET api_key_enc=?, api_key='' WHERE id=?", (encrypt_secret(row["api_key"]), row["id"]))
        priority_order = ["ollama", "openrouter", "gemini", "groq", "deepseek", "nvidia", "openai", "anthropic", "custom"]
        for provider in PROVIDERS:
            conn.execute(
                "INSERT OR IGNORE INTO provider_controls(provider,enabled,priority) VALUES(?,1,?)",
                (provider, priority_order.index(provider) * 10),
            )
        health_columns = {row["name"] for row in conn.execute("PRAGMA table_info(model_health)")}
        if "quota_json" not in health_columns:
            conn.execute("ALTER TABLE model_health ADD COLUMN quota_json TEXT NOT NULL DEFAULT '{}'")
        for key, value in DEFAULT_ROUTING_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (key, json.dumps(value)))
        try:
            DB_PATH.chmod(0o600)
        except OSError:
            pass


def agent_secret(agent: dict[str, Any]) -> str:
    encrypted = agent.get("api_key_enc") or ""
    if encrypted:
        return decrypt_secret(encrypted)
    # Compatibility for a row that was added by an older version before migration completed.
    return agent.get("api_key") or ""


def public_agent(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    has_key = bool(data.get("api_key_enc") or data.get("api_key"))
    data.pop("api_key", None)
    data.pop("api_key_enc", None)
    data["has_key"] = has_key
    data["enabled"] = bool(data.get("enabled", True))
    return data


def log_event(run_id: str, agent: str, kind: str, content: str) -> None:
    with DB_LOCK, connect_db() as conn:
        conn.execute(
            "INSERT INTO events(run_id,agent,kind,content,created) VALUES(?,?,?,?,?)",
            (run_id, agent, kind, str(content), utc_now()),
        )
        conn.execute("UPDATE runs SET updated=? WHERE id=?", (utc_now(), run_id))


def has_event(run_id: str, agent: str, kind: str) -> bool:
    with connect_db() as conn:
        return conn.execute(
            "SELECT 1 FROM events WHERE run_id=? AND agent=? AND kind=? LIMIT 1",
            (run_id, agent, kind),
        ).fetchone() is not None


def get_events(run_id: str, kind: str | None = None) -> list[dict[str, Any]]:
    with connect_db() as conn:
        if kind:
            rows = conn.execute("SELECT * FROM events WHERE run_id=? AND kind=? ORDER BY id", (run_id, kind)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM events WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
    return [dict(row) for row in rows]


def redact_provider_text(value: str, key: str) -> str:
    value = value[:1500]
    if key:
        value = value.replace(key, "[redacted]")
    value = re.sub(r"([?&]key=)[^&\s]+", r"\1[redacted]", value)
    return value


def safe_base_url(value: str) -> str:
    value = (value or "").strip().rstrip("/")
    if not value:
        return ""
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("Base URL must be a valid http:// or https:// URL without embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("Base URL must not contain a query string or fragment.")
    return value


def routing_settings() -> dict[str, Any]:
    with connect_db() as conn:
        rows = {row["key"]: row["value"] for row in conn.execute("SELECT key,value FROM settings")}
    result: dict[str, Any] = {}
    for key, default in DEFAULT_ROUTING_SETTINGS.items():
        try:
            result[key] = json.loads(rows.get(key, json.dumps(default)))
        except (json.JSONDecodeError, TypeError):
            result[key] = default
    result["monthly_spend"] = current_month_spend()
    return result


def current_month_key() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def current_month_spend() -> float:
    with connect_db() as conn:
        row = conn.execute("SELECT amount FROM routing_usage WHERE month=?", (current_month_key(),)).fetchone()
    return float(row["amount"]) if row else 0.0


def provider_error(
    provider: str,
    status: int | None,
    detail: str,
    headers: Any = None,
) -> ProviderError:
    now = datetime.now(timezone.utc)
    text = detail.lower()
    if "context length" in text or "context_length" in text or "maximum context" in text or "max_tokens" in text or "too many tokens" in text or "token limit" in text:
        return ProviderError(f"{provider} context/token limit: {detail}", status=status, category="context_limit", retry_at=now + timedelta(minutes=5))
    if status in {401, 403}:
        return ProviderError(f"{provider} HTTP {status}: {detail}", status=status, category="authentication", permanent=True)
    if status == 405:
        return ProviderError(f"{provider} HTTP 405: {detail}", status=status, category="endpoint", permanent=True)
    if status == 402:
        reset = _body_reset_at(detail) or _quota_reset(text, now, monthly=("monthly" in text or "month" in text or "billing period" in text))
        return ProviderError(f"{provider} HTTP 402: {detail}", status=status, category="credit_exhausted", retry_at=reset, permanent=reset is None)
    if status == 429:
        monthly = any(word in text for word in ("monthly", "month", "billing period", "per month"))
        daily = any(word in text for word in ("daily", "per day", "resets tomorrow", "free_tier_requests"))
        quota_message = any(word in text for word in ("quota", "resource_exhausted", "insufficient requests"))
        retry_at = _header_retry_at(headers, now) or _body_reset_at(detail)
        if retry_at is None and (monthly or daily):
            retry_at = _quota_reset(text, now, monthly=monthly)
        if retry_at is None:
            retry_at = now + timedelta(seconds=60)
        return ProviderError(f"{provider} HTTP 429: {detail}", status=status, category="quota_exhausted" if monthly or daily or quota_message else "rate_limited", retry_at=retry_at)
    if status is not None and 500 <= status <= 599:
        return ProviderError(f"{provider} HTTP {status}: {detail}", status=status, category="service_error", retry_at=now + timedelta(seconds=60))
    if status is None:
        return ProviderError(f"{provider} request failed: {detail}", category="network", retry_at=now + timedelta(seconds=30))
    return ProviderError(f"{provider} HTTP {status}: {detail}", status=status, category="provider_error", retry_at=now + timedelta(seconds=60))


def _header_retry_at(headers: Any, now: datetime) -> datetime | None:
    if not headers:
        return None
    for name in ("Retry-After", "x-ratelimit-reset", "X-RateLimit-Reset", "x-ratelimit-reset-requests"):
        value = headers.get(name)
        if not value:
            continue
        try:
            seconds = float(value)
            if seconds > 1_000_000_000:
                return datetime.fromtimestamp(seconds, timezone.utc)
            return now + timedelta(seconds=max(1, seconds))
        except (ValueError, OverflowError):
            duration = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|m|min|h)?\s*", str(value), re.IGNORECASE)
            if duration:
                multiplier = {"ms": 0.001, "s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600}.get((duration.group(2) or "s").lower(), 1)
                return now + timedelta(seconds=max(1, float(duration.group(1)) * multiplier))
            try:
                iso_value = value.replace("Z", "+00:00")
                return datetime.fromisoformat(iso_value).astimezone(timezone.utc)
            except (TypeError, ValueError, OverflowError):
                pass
            try:
                return email.utils.parsedate_to_datetime(value).astimezone(timezone.utc)
            except (TypeError, ValueError, OverflowError):
                continue
    return None


def _quota_reset(text: str, now: datetime, monthly: bool) -> datetime | None:
    if monthly:
        if now.month == 12:
            return datetime(now.year + 1, 1, 1, tzinfo=timezone.utc)
        return datetime(now.year, now.month + 1, 1, tzinfo=timezone.utc)
    if any(word in text for word in ("daily", "per day", "resets tomorrow", "free_tier_requests")):
        return datetime(now.year, now.month, now.day, tzinfo=timezone.utc) + timedelta(days=1)
    return None


def _body_reset_at(detail: str) -> datetime | None:
    match = re.search(r"\b20\d{2}-\d{2}-\d{2}(?:[T ][0-2]\d:[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z|[+-][0-2]\d:[0-5]\d)?)?\b", detail)
    if not match:
        return None
    try:
        value = datetime.fromisoformat(match.group(0).replace("Z", "+00:00"))
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    except ValueError:
        return None


def _auth_headers(profile: dict[str, Any]) -> dict[str, str]:
    provider = profile["provider"]
    key = agent_secret(profile)
    if provider == "anthropic":
        return {"x-api-key": key, "anthropic-version": "2023-06-01"}
    if provider == "gemini":
        return {}
    return {"Authorization": "Bearer " + key} if key else {}


def discover_models(profile: dict[str, Any], force: bool = False) -> list[dict[str, Any]]:
    """Fetch and cache the actual model catalog for one configured provider profile."""
    profile_id = str(profile["id"])
    with connect_db() as conn:
        cached = conn.execute("SELECT * FROM provider_catalog WHERE profile_id=?", (profile_id,)).fetchone()
    if cached and not force:
        try:
            checked = datetime.fromisoformat(cached["checked_at"])
            if (datetime.now(timezone.utc) - checked).total_seconds() < 900:
                return json.loads(cached["models_json"])
        except (ValueError, TypeError, json.JSONDecodeError):
            pass

    provider = profile["provider"]
    base = (profile.get("base_url") or PROVIDERS.get(provider, PROVIDERS["custom"])["base_url"]).rstrip("/")
    key = agent_secret(profile)
    if provider == "ollama":
        url = base.removesuffix("/v1") + "/api/tags"
    elif provider == "gemini":
        url = base + "/models?key=" + urllib.parse.quote(key)
    elif provider == "anthropic":
        url = base + "/v1/models?limit=1000"
    else:
        url = base + "/models"
    headers = _auth_headers(profile)
    headers["Accept"] = "application/json"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
        entries = payload.get("data") or payload.get("models") or []
        models: list[dict[str, Any]] = []
        for item in entries:
            model_id = item.get("id") or item.get("name")
            if not model_id:
                continue
            model_id = str(model_id).removeprefix("models/")
            pricing = item.get("pricing") or {}
            try:
                input_price = float(pricing["prompt"]) if "prompt" in pricing else None
                output_price = float(pricing["completion"]) if "completion" in pricing else None
            except (TypeError, ValueError):
                input_price = output_price = None
            if any(price is not None and (not math.isfinite(price) or price < 0) for price in (input_price, output_price)):
                input_price = output_price = None
            free = provider == "ollama" or (provider == "openrouter" and model_id.endswith(":free")) or (
                input_price == 0 and output_price == 0
            )
            models.append({
                "id": model_id,
                "name": item.get("name") or model_id,
                "pricing_class": "free" if free else "unknown" if input_price is None else "paid",
                "input_price": input_price,
                "output_price": output_price,
            })
        if provider == "openrouter":
            models.append({"id": "openrouter/free", "name": "OpenRouter free router", "pricing_class": "free", "input_price": 0.0, "output_price": 0.0})
        models = list({model["id"]: model for model in models}.values())
        with DB_LOCK, connect_db() as conn:
            conn.execute(
                "INSERT INTO provider_catalog(profile_id,models_json,checked_at,error) VALUES(?,?,?,'') "
                "ON CONFLICT(profile_id) DO UPDATE SET models_json=excluded.models_json,checked_at=excluded.checked_at,error=''",
                (profile_id, json.dumps(models), utc_now()),
            )
            for model in models:
                conn.execute(
                    "INSERT INTO model_health(profile_id,model,pricing_class,input_price,output_price) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(profile_id,model) DO UPDATE SET "
                    "pricing_class=CASE WHEN model_health.pricing_class='unknown' THEN excluded.pricing_class ELSE model_health.pricing_class END, "
                    "input_price=COALESCE(excluded.input_price,model_health.input_price), "
                    "output_price=COALESCE(excluded.output_price,model_health.output_price)",
                    (profile_id, model["id"], model["pricing_class"], model["input_price"], model["output_price"]),
                )
        return models
    except urllib.error.HTTPError as exc:
        detail = redact_provider_text(exc.read().decode(errors="replace"), key)
        error = provider_error(provider, exc.code, detail, exc.headers)
    except Exception as exc:
        error = provider_error(provider, None, redact_provider_text(str(exc), key))
    with DB_LOCK, connect_db() as conn:
        conn.execute(
            "INSERT INTO provider_catalog(profile_id,models_json,checked_at,error) VALUES(?, '[]', ?, ?) "
            "ON CONFLICT(profile_id) DO UPDATE SET checked_at=excluded.checked_at,error=excluded.error",
            (profile_id, utc_now(), str(error)),
        )
    raise error


def discover_provider_usage(profile: dict[str, Any]) -> dict[str, Any]:
    """Fetch usage data only from providers with a documented account-usage endpoint."""
    if profile["provider"] != "openrouter":
        return {"provider": profile["provider"], "profile_id": profile["id"], "available": False, "reason": "This provider does not expose a supported usage endpoint here; model response rate headers are shown when available."}
    base = (profile.get("base_url") or PROVIDERS["openrouter"]["base_url"]).rstrip("/")
    headers = _auth_headers(profile)
    headers["Accept"] = "application/json"
    result: dict[str, Any] = {"provider": "openrouter", "profile_id": profile["id"], "available": True}
    for path, key in (("/credits", "credits"), ("/auth/key", "key")):
        request = urllib.request.Request(base + path, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                payload = json.loads(response.read().decode("utf-8"))
            result[key] = payload.get("data", payload)
        except urllib.error.HTTPError as exc:
            detail = redact_provider_text(exc.read().decode(errors="replace"), agent_secret(profile))
            result[key + "_error"] = str(provider_error("openrouter", exc.code, detail, exc.headers))
        except Exception as exc:
            result[key + "_error"] = str(provider_error("openrouter", None, redact_provider_text(str(exc), agent_secret(profile))))
    return result


def call_model(
    agent: dict[str, Any],
    messages: list[dict[str, str]],
    temperature: float = 0.3,
    max_completion_tokens: int = 2000,
    return_details: bool = False,
) -> str | dict[str, Any]:
    provider = agent["provider"]
    spec = PROVIDERS.get(provider, PROVIDERS["custom"])
    base = (agent.get("base_url") or spec["base_url"]).rstrip("/")
    key = agent_secret(agent)
    model = agent["model"]
    instructions = (agent.get("instructions") or "").strip()
    if instructions and not any(m.get("role") == "system" and m.get("content") == instructions for m in messages):
        messages = [{"role": "system", "content": instructions}, *messages]

    if provider == "anthropic":
        url = base + "/v1/messages"
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": max_completion_tokens,
            "temperature": temperature,
            "messages": [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"],
        }
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        if system:
            body["system"] = system
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    elif provider == "gemini":
        url = base + f"/models/{urllib.parse.quote(model)}:generateContent?key={urllib.parse.quote(key)}"
        contents: list[dict[str, Any]] = []
        system_parts: list[str] = []
        for message in messages:
            if message["role"] == "system":
                system_parts.append(message["content"])
            else:
                contents.append({"role": "model" if message["role"] == "assistant" else "user", "parts": [{"text": message["content"]}]})
        body = {"contents": contents, "generationConfig": {"temperature": temperature, "maxOutputTokens": max_completion_tokens}}
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
        headers = {"content-type": "application/json"}
    else:
        if not base:
            raise RuntimeError("A base URL is required for a custom OpenAI-compatible provider.")
        url = base + "/chat/completions"
        body = {"model": model, "messages": messages, "temperature": temperature}
        if provider == "openai" and ("gpt-6" in model.lower() or "luna" in model.lower()):
            body["max_completion_tokens"] = max_completion_tokens
        else:
            body["max_tokens"] = max_completion_tokens
        headers = {"Authorization": "Bearer " + key, "content-type": "application/json"}
        if provider == "openrouter":
            headers.update({"HTTP-Referer": "http://localhost:8765", "X-Title": "Wholy AI"})

    request = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    response_headers: Any = {}
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            response_headers = getattr(response, "headers", {})
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = redact_provider_text(exc.read().decode(errors="replace"), key)
        # Do not include request headers or the provider URL (Gemini keys are URL query parameters).
        raise provider_error(provider, exc.code, detail, exc.headers) from None
    except Exception as exc:
        detail = redact_provider_text(str(exc), key)
        raise provider_error(provider, None, f"{type(exc).__name__}: {detail}") from None

    if provider == "anthropic":
        content = "".join(item.get("text", "") for item in payload.get("content", []) if item.get("type") == "text")
    elif provider == "gemini":
        candidates = payload.get("candidates") or []
        if not candidates:
            raise RuntimeError(f"Gemini returned no candidates: {payload.get('promptFeedback', {})}")
        content = "".join(part.get("text", "") for part in candidates[0].get("content", {}).get("parts", []))
    else:
        choices = payload.get("choices") or []
        if not choices:
            raise RuntimeError(f"{provider} returned no choices.")
        content = choices[0].get("message", {}).get("content", "")
        if isinstance(content, list):
            content = "\n".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
        content = str(content or "")
    if return_details:
        return {
            "content": content,
            "provider": provider,
            "model": str(payload.get("model") or payload.get("modelVersion") or model),
            "input_tokens": (payload.get("usage") or {}).get("prompt_tokens") or (payload.get("usageMetadata") or {}).get("promptTokenCount"),
            "output_tokens": (payload.get("usage") or {}).get("completion_tokens") or (payload.get("usageMetadata") or {}).get("candidatesTokenCount"),
            "quota": {
                name: str(response_headers.get(name))
                for name in (
                    "x-ratelimit-remaining", "x-ratelimit-limit", "x-ratelimit-reset",
                    "x-ratelimit-remaining-requests", "x-ratelimit-limit-requests",
                    "x-ratelimit-remaining-tokens", "x-ratelimit-limit-tokens",
                )
                if response_headers.get(name) is not None
            },
        }
    return content


def _health(profile_id: str, model: str) -> dict[str, Any]:
    with connect_db() as conn:
        row = conn.execute("SELECT * FROM model_health WHERE profile_id=? AND model=?", (profile_id, model)).fetchone()
    return dict(row) if row else {}


def _model_available(unavailable_until: str | None) -> bool:
    if not unavailable_until:
        return True
    try:
        return datetime.fromisoformat(unavailable_until) <= datetime.now(timezone.utc)
    except (ValueError, TypeError):
        return False


def _model_status(health: dict[str, Any]) -> str:
    if not health.get("enabled", 1):
        return "disabled"
    until = health.get("unavailable_until") or ""
    if until and not _model_available(until):
        try:
            if datetime.fromisoformat(until).year >= 9999:
                return "blocked"
        except ValueError:
            return "blocked"
        return "cooldown"
    if health.get("last_success"):
        return "healthy"
    if health.get("last_error"):
        return "recovered"
    return "discovered"


def _next_model_retry(agent: dict[str, Any], settings: dict[str, Any]) -> datetime | None:
    with connect_db() as conn:
        profiles = conn.execute(
            "SELECT a.id,a.provider,h.unavailable_until FROM agents a "
            "JOIN model_health h ON h.profile_id=a.id "
            "JOIN provider_controls p ON p.provider=a.provider "
            "WHERE a.enabled=1 AND p.enabled=1 AND h.enabled=1 "
            "AND (?='auto' OR a.id=?) "
            "AND (?=0 OR h.pricing_class='free')",
            (settings["selection_mode"], str(agent["id"]), 0 if not settings["free_only"] else 1),
        ).fetchall()
    retry_times = []
    now = datetime.now(timezone.utc)
    for row in profiles:
        try:
            retry_at = datetime.fromisoformat(row["unavailable_until"])
            if retry_at > now and retry_at.year < 9999:
                retry_times.append(retry_at)
        except (ValueError, TypeError):
            continue
    return min(retry_times) if retry_times else None


def _record_model_failure(
    profile_id: str,
    model: str,
    exc: Exception,
    pricing_class: str = "unknown",
    input_price: float | None = None,
    output_price: float | None = None,
) -> None:
    failure = exc if isinstance(exc, ProviderError) else ProviderError(str(exc), retry_at=datetime.now(timezone.utc) + timedelta(seconds=30))
    until = failure.retry_at.isoformat() if failure.retry_at else "9999-12-31T23:59:59+00:00"
    with DB_LOCK, connect_db() as conn:
        conn.execute(
            "INSERT INTO model_health(profile_id,model,pricing_class,input_price,output_price,unavailable_until,failure_count,last_error,last_error_category) "
            "VALUES(?,?,?,?,?,?,1,?,?) ON CONFLICT(profile_id,model) DO UPDATE SET "
            "unavailable_until=excluded.unavailable_until,failure_count=model_health.failure_count+1,"
            "last_error=excluded.last_error,last_error_category=excluded.last_error_category,"
            "pricing_class=CASE WHEN model_health.pricing_class='unknown' THEN excluded.pricing_class ELSE model_health.pricing_class END,"
            "input_price=COALESCE(excluded.input_price,model_health.input_price),"
            "output_price=COALESCE(excluded.output_price,model_health.output_price)",
            (profile_id, model, pricing_class, input_price, output_price, until, str(failure)[:1500], failure.category),
        )


def _record_model_success(profile_id: str, model: str, quota: dict[str, Any] | None = None) -> None:
    with DB_LOCK, connect_db() as conn:
        conn.execute(
            "INSERT INTO model_health(profile_id,model,success_count,last_selected,last_success,unavailable_until,last_error,last_error_category,quota_json) "
            "VALUES(?,?,1,?,?, '', '', '', ?) ON CONFLICT(profile_id,model) DO UPDATE SET "
            "success_count=model_health.success_count+1,last_selected=excluded.last_selected,"
            "last_success=excluded.last_success,unavailable_until='',last_error='',last_error_category='',quota_json=excluded.quota_json",
            (profile_id, model, utc_now(), utc_now(), json.dumps(quota or {})),
        )


def _free_class(
    profile: dict[str, Any],
    model: str,
    metadata: dict[str, Any] | None = None,
    health: dict[str, Any] | None = None,
) -> str:
    if profile["provider"] == "ollama" or (
        profile["provider"] == "openrouter" and (model.endswith(":free") or model == "openrouter/free")
    ):
        return "free"
    if profile["provider"] == "openrouter":
        prices = (
            metadata.get("input_price") if metadata else None,
            metadata.get("output_price") if metadata else None,
        )
        if prices == (0, 0) or prices == (0.0, 0.0):
            return "free"
        health = health or _health(str(profile["id"]), model)
        if health.get("input_price") == 0 and health.get("output_price") == 0:
            return "free"
        if any(price is not None and price > 0 for price in prices):
            return "paid"
        return "unknown"
    if metadata and metadata.get("pricing_class") in {"free", "trial", "paid"}:
        return str(metadata["pricing_class"])
    health = health or _health(str(profile["id"]), model)
    if health.get("pricing_class") in {"free", "trial", "paid"}:
        return str(health["pricing_class"])
    if model == profile.get("model") and profile.get("pricing_class") in {"free", "trial", "paid"}:
        return str(profile["pricing_class"])
    return "unknown"


def _candidate_profiles(agent: dict[str, Any], settings: dict[str, Any]) -> list[dict[str, Any]]:
    with connect_db() as conn:
        profiles = [dict(row) for row in conn.execute("SELECT * FROM agents WHERE enabled=1 ORDER BY created").fetchall()]
        controls = {row["provider"]: dict(row) for row in conn.execute("SELECT * FROM provider_controls")}
    target_id = str(agent["id"])
    if settings["selection_mode"] == "manual":
        profiles = [profile for profile in profiles if str(profile["id"]) == target_id]
    catalogs: dict[str, list[dict[str, Any]]] = {}
    if settings["selection_mode"] == "auto" and profiles:
        catalog_profiles = [
            profile for profile in profiles
            if controls.get(profile["provider"], {}).get("enabled", 1)
            and (profile["provider"] == "ollama" or agent_secret(profile))
        ]
        if catalog_profiles:
            with ThreadPoolExecutor(max_workers=min(6, len(catalog_profiles))) as pool:
                futures = {pool.submit(discover_models, profile): profile["id"] for profile in catalog_profiles}
                for future in as_completed(futures):
                    try:
                        catalogs[str(futures[future])] = future.result()
                    except ProviderError:
                        catalogs[str(futures[future])] = []
    candidates: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    for profile in profiles:
        with connect_db() as conn:
            health_map = {
                row["model"]: dict(row)
                for row in conn.execute("SELECT * FROM model_health WHERE profile_id=?", (str(profile["id"]),))
            }
        control = controls.get(profile["provider"], {"enabled": 1, "priority": 100})
        if not control["enabled"] or (profile["provider"] != "ollama" and not agent_secret(profile)):
            continue
        models: list[dict[str, Any]] = []
        if settings["selection_mode"] == "auto":
            models.extend(catalogs.get(str(profile["id"]), []))
        models.append({"id": profile["model"], "name": profile["model"], "pricing_class": profile.get("pricing_class", "unknown")})
        seen: set[str] = set()
        for metadata in models:
            model = str(metadata.get("id") or "")
            if not model or model in seen:
                continue
            seen.add(model)
            health = health_map.get(model, {})
            if not health.get("enabled", 1):
                continue
            cost_class = _free_class(profile, model, metadata, health)
            if settings["free_only"] and cost_class != "free":
                continue
            input_price = metadata.get("input_price", health.get("input_price"))
            output_price = metadata.get("output_price", health.get("output_price"))
            if cost_class != "free" and (
                not settings["allow_paid"]
                or float(settings["monthly_spending_limit"] or 0) <= 0
                or input_price is None
                or output_price is None
            ):
                continue
            unavailable = health.get("unavailable_until") or ""
            if unavailable:
                try:
                    if datetime.fromisoformat(unavailable) > datetime.now(timezone.utc):
                        continue
                except ValueError:
                    continue
            candidate = dict(profile)
            candidate.update({"preferred_by": profile["id"], "model": model, "pricing_class": cost_class})
            candidate["_input_price"] = input_price
            candidate["_output_price"] = output_price
            candidate["_success_count"] = int(health.get("success_count", 0) or 0)
            candidate["_failure_count"] = int(health.get("failure_count", 0) or 0)
            # Keep each agent's configured endpoint and key isolated; only the connection changes.
            preferred_penalty = 0 if (
                profile["id"] == target_id and model == agent["model"] and health.get("success_count", 0) == 0
            ) else 1
            rank = (preferred_penalty, control["priority"], health.get("success_count", 0), health.get("last_selected", ""), model, profile["id"])
            candidates.append((rank, candidate))
    candidates.sort(key=lambda item: item[0])
    return [candidate for _, candidate in candidates]


def _reserve_paid_budget(candidate: dict[str, Any], messages: list[dict[str, str]], max_tokens: int) -> tuple[str, float] | None:
    settings = routing_settings()
    if settings["free_only"] or not settings["allow_paid"]:
        raise ProviderError("Paid models are disabled. Enable paid use and set a spending limit explicitly.", category="cost_protection", permanent=True)
    input_price = candidate.get("_input_price")
    output_price = candidate.get("_output_price")
    if input_price is None or output_price is None:
        raise ProviderError("Paid model skipped: provider pricing is unknown, so the spending limit cannot be enforced.", category="unknown_pricing", permanent=True)
    limit = float(settings["monthly_spending_limit"] or 0)
    if not math.isfinite(limit) or limit <= 0:
        raise ProviderError("Paid model skipped: set a positive monthly spending limit before enabling paid use.", category="cost_protection", permanent=True)
    input_bytes = sum(len(message.get("content", "").encode("utf-8")) + 16 for message in messages)
    estimate = input_bytes * float(input_price) + max_tokens * float(output_price)
    if not math.isfinite(estimate) or estimate < 0:
        raise ProviderError("Paid model skipped: estimated request cost is invalid.", category="cost_protection", permanent=True)
    reservation_id = str(uuid.uuid4())
    with DB_LOCK, connect_db() as conn:
        conn.execute("DELETE FROM budget_reservations WHERE created<?", ((datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),))
        spent = conn.execute("SELECT amount FROM routing_usage WHERE month=?", (current_month_key(),)).fetchone()
        reserved = conn.execute("SELECT COALESCE(SUM(amount),0) AS amount FROM budget_reservations").fetchone()["amount"]
        if float(spent["amount"] if spent else 0) + float(reserved) + estimate > limit:
            raise ProviderError("Paid model skipped: the configured monthly spending limit would be exceeded.", category="spending_limit", permanent=True)
        conn.execute("INSERT INTO budget_reservations(id,amount,created) VALUES(?,?,?)", (reservation_id, estimate, utc_now()))
    return reservation_id, estimate


def _settle_paid_budget(reservation: tuple[str, float] | None, used: float | None = None) -> None:
    if not reservation:
        return
    reservation_id, reserved_amount = reservation
    with DB_LOCK, connect_db() as conn:
        conn.execute("DELETE FROM budget_reservations WHERE id=?", (reservation_id,))
        amount = reserved_amount if used is None or not math.isfinite(used) else min(reserved_amount, max(0.0, used))
        conn.execute(
            "INSERT INTO routing_usage(month,amount) VALUES(?,?) ON CONFLICT(month) DO UPDATE SET amount=amount+excluded.amount",
            (current_month_key(), amount),
        )


def call_model_with_fallback(
    agent: dict[str, Any],
    messages: list[dict[str, str]],
    run_id: str | None,
    max_completion_tokens: int = 2000,
) -> dict[str, Any]:
    settings = routing_settings()
    candidates = _candidate_profiles(agent, settings)
    if not candidates:
        reason = "No eligible free models are available." if settings["free_only"] else "No eligible configured models are available."
        retry_at = _next_model_retry(agent, settings)
        if retry_at:
            raise NoEligibleModelsError(f"{reason} The task is paused until a model may recover at {retry_at.isoformat()}.", retry_at)
        raise RuntimeError(f"{reason} Check provider credentials, model pricing, model availability and provider controls.")
    errors: list[str] = []
    retry_times = []
    for candidate in candidates:
        profile_id = str(candidate["preferred_by"])
        model = candidate["model"]
        reservation = None
        try:
            if candidate["pricing_class"] != "free":
                reservation = _reserve_paid_budget(candidate, messages, max_completion_tokens)
            request_agent = dict(agent)
            request_agent.update({
                "provider": candidate["provider"],
                "model": model,
                "base_url": candidate.get("base_url", ""),
                "api_key_enc": candidate.get("api_key_enc", ""),
                "api_key": "",
            })
            try:
                detail = call_model(request_agent, messages, max_completion_tokens=max_completion_tokens, return_details=True)
            except ProviderError as exc:
                if exc.category != "context_limit" or max_completion_tokens <= 128:
                    raise
                reduced_tokens = max(128, max_completion_tokens // 2)
                if run_id:
                    log_event(run_id, agent["name"], "context_retry", f"{candidate['provider']} / {model} rejected the token limit; retrying once with {reduced_tokens} output tokens.")
                detail = call_model(request_agent, messages, max_completion_tokens=reduced_tokens, return_details=True)
            assert isinstance(detail, dict)
            actual_model = detail["model"]
            _record_model_success(profile_id, model, detail.get("quota"))
            if actual_model != model:
                _record_model_success(profile_id, actual_model, detail.get("quota"))
            actual_cost = None
            if candidate["pricing_class"] != "free" and detail.get("input_tokens") is not None and detail.get("output_tokens") is not None:
                try:
                    input_tokens = int(detail["input_tokens"])
                    output_tokens = int(detail["output_tokens"])
                    if input_tokens >= 0 and output_tokens >= 0:
                        actual_cost = (
                            input_tokens * float(candidate["_input_price"])
                            + output_tokens * float(candidate["_output_price"])
                        )
                except (TypeError, ValueError, OverflowError):
                    actual_cost = None
            _settle_paid_budget(reservation, actual_cost)
            if run_id:
                log_event(run_id, agent["name"], "model_used", f"Answered by {detail['provider']} / {actual_model} ({candidate['pricing_class']}). Agent identity and task context were preserved.")
            return {
                "content": detail["content"],
                "provider": detail["provider"],
                "model": actual_model,
                "pricing_class": candidate["pricing_class"],
            }
        except Exception as exc:
            _settle_paid_budget(reservation, 0)
            if getattr(exc, "category", "") not in {"cost_protection", "unknown_pricing", "spending_limit"}:
                _record_model_failure(
                    profile_id, model, exc, candidate["pricing_class"],
                    candidate.get("_input_price"), candidate.get("_output_price"),
                )
            errors.append(f"{candidate['provider']}/{model}: {exc}")
            if isinstance(exc, ProviderError) and exc.retry_at:
                retry_times.append(exc.retry_at)
            # Failover is intentionally silent in the user timeline. Keep trying every
            # eligible free candidate; only the model that succeeds is surfaced.
    if retry_times:
        retry_at = min(retry_times)
        raise NoEligibleModelsError(
            f"All eligible models are temporarily unavailable. The task is paused until {retry_at.isoformat()}.",
            retry_at,
        )
    raise RuntimeError("All eligible models failed. " + " | ".join(errors[-6:]))


def is_cancelled(run_id: str) -> bool:
    with connect_db() as conn:
        row = conn.execute("SELECT cancel_requested FROM runs WHERE id=?", (run_id,)).fetchone()
    return bool(row and row["cancel_requested"])


def update_run(run_id: str, status: str, final: str | None = None, approval_stage: str | None = None) -> None:
    with DB_LOCK, connect_db() as conn:
        if final is None:
            conn.execute("UPDATE runs SET status=?,updated=?,approval_stage=COALESCE(?,approval_stage) WHERE id=?", (status, utc_now(), approval_stage, run_id))
        else:
            conn.execute("UPDATE runs SET status=?,updated=?,final=?,approval_stage=COALESCE(?,approval_stage) WHERE id=?", (status, utc_now(), final, approval_stage, run_id))




def _task_agent_score(agent: dict[str, Any], task: str) -> int:
    """Conservative task/role relevance score; modality-only agents are opt-in by task intent."""
    role_text = " ".join(str(agent.get(key) or "") for key in ("name", "role", "instructions")).lower()
    task_text = task.lower()
    specialist_groups = {
        "tts": ("tts", "text to speech", "text-to-speech", "voice-only", "voice synthesis", "speech synthesis", "voice generation", "speech generator"),
        "poetry": ("poem", "poetry", "verse", "rhyme"),
        "image": ("image-only", "image only", "image generation", "image generator", "image specialist", "vision-only", "draw", "illustration", "visual art"),
        "audio": ("audio-only", "audio specialist", "audio transcription", "transcription", "speech recognition", "audio analysis"),
        "music": ("music-only", "music only", "music generation", "music generator", "music composition", "songwriting", "compose music", "musical"),
    }
    intent_terms = {
        "tts": ("tts", "text to speech", "voice", "spoken audio", "speak aloud"),
        "poetry": ("poem", "poetry", "verse", "rhyme", "sonnet"),
        "image": ("image", "picture", "illustration", "draw", "visual design"),
        "audio": ("audio", "transcribe", "transcription", "speech recognition", "recording"),
        "music": ("music", "song", "lyrics", "compose", "melody"),
    }
    matching_specialist = False
    for group, labels in specialist_groups.items():
        if any(label in role_text for label in labels):
            if not any(term in task_text for term in intent_terms[group]):
                return -10000
            matching_specialist = True
    tokens = set(re.findall(r"[a-z0-9+#.-]{3,}", task_text))
    role_tokens = set(re.findall(r"[a-z0-9+#.-]{3,}", role_text))
    score = (30 if matching_specialist else 0) + len(tokens & role_tokens) * 5
    task_domains = {
        "coding": ("code", "coding", "program", "software", "debug", "script", "repository", "api"),
        "research": ("research", "investigate", "compare", "sources", "evidence", "current", "findings"),
        "reasoning": ("reason", "analyse", "analyze", "architecture", "design", "plan", "strategy", "complex"),
        "review": ("review", "audit", "verify", "critique", "test", "validate", "security"),
        "writing": ("write", "draft", "document", "explain", "summarise", "summarize"),
        "data": ("data", "dataset", "statistics", "spreadsheet", "sql", "database"),
    }
    for domain, terms in task_domains.items():
        if any(term in task_text for term in terms):
            if domain in role_text:
                score += 18
    model_hint = str(agent.get("model") or "").lower()
    if any(term in model_hint for term in ("reason", "r1", "thinking", "qwq", "o1", "o3")):
        score += 8
    if any(term in model_hint for term in ("instruct", "chat", "coder")):
        score += 3
    return score


def select_task_agents(task: str, requested_ids: list[str] | None = None) -> list[dict[str, Any]]:
    """Choose only relevant, enabled agents with at least one currently eligible free model."""
    with connect_db() as conn:
        if requested_ids:
            placeholders = ",".join("?" for _ in requested_ids)
            pool = [dict(row) for row in conn.execute(
                f"SELECT * FROM agents WHERE enabled=1 AND id IN ({placeholders})", requested_ids
            ).fetchall()]
        else:
            pool = [dict(row) for row in conn.execute(
                "SELECT * FROM agents WHERE enabled=1 ORDER BY created"
            ).fetchall()]
    settings = routing_settings()
    settings["free_only"] = True
    settings["allow_paid"] = False
    ranked = []
    for agent in pool:
        score = _task_agent_score(agent, task)
        if score < 0:
            continue
        try:
            eligible = _candidate_profiles(agent, settings)
        except Exception:
            eligible = []
        if not eligible and _next_model_retry(agent, settings) is None:
            continue
        # A temporary cooldown still qualifies the agent: run_task will pause cleanly,
        # and the recovery scheduler will resume only when a model is actually available.
        # In a full cooldown, rank using the agent's configured model hint and neutral health.
        best_model = eligible[0] if eligible else {}
        score += min(12, int(best_model.get("_success_count", 0)) * 2)
        score -= min(8, int(best_model.get("_failure_count", 0)))
        model_hint = str(best_model.get("model") or agent.get("model") or "").lower()
        if any(term in model_hint for term in ("reason", "r1", "thinking", "qwq", "o1", "o3")) and any(
            term in task.lower() for term in ("reason", "analyse", "analyze", "architecture", "complex", "debug", "design")
        ):
            score += 8
        if any(term in model_hint for term in ("coder", "code")) and any(
            term in task.lower() for term in ("code", "coding", "program", "debug", "software")
        ):
            score += 8
        score += 2 if best_model.get("pricing_class") == "free" else 0
        ranked.append((score, agent))
    ranked.sort(key=lambda item: (-item[0], str(item[1]["id"])))
    if not ranked:
        raise RuntimeError("No relevant agent currently has an eligible free model. Add or enable an LLM agent with a suitable role and a verified free model.")
    # Keep collaboration focused: one lead plus at most two genuinely relevant specialists.
    threshold = max(1, ranked[0][0] - 12)
    chosen = [agent for score, agent in ranked if score >= threshold][:3]
    return chosen


def run_task(run_id: str) -> None:
    """Execute or resume a run, reusing successful stages already recorded in SQLite."""
    try:
        with connect_db() as conn:
            run = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if run is None:
                return
            task = run["task"]
            agent_ids = json.loads(run["agent_ids"] or "[]")
            mode = run["mode"] or "autonomous"
            context = run["context"] or ""
            peer_review = bool(run["peer_review"])
            approval_stage = run["approval_stage"] or ""
        # Always apply task relevance and free-model eligibility, even to a manually
        # constrained roster. An empty roster means AUTO across all enabled agents.
        agents = select_task_agents(task, agent_ids or None)
        if not agents:
            raise RuntimeError("No suitable free agent is available for this task.")
        if len(agents) > MAX_AGENTS_PER_RUN:
            raise RuntimeError(f"A run can include at most {MAX_AGENTS_PER_RUN} agents.")
        update_run(run_id, "running")
        log_event(run_id, "Orchestrator", "status", f"Started with {len(agents)} agent(s). Mode: {mode}.")

        lead = agents[0]
        if is_cancelled(run_id):
            update_run(run_id, "cancelled")
            log_event(run_id, "Orchestrator", "status", "Task cancelled before execution.")
            return

        if not has_event(run_id, lead["name"], "plan"):
            plan_prompt = (
                "You are the lead project orchestrator. Convert the user's objective into a concise, actionable work plan. "
                "Identify deliverables, dependencies, risks, and what can be parallelised. Do not claim to execute anything. "
                "Return clear numbered tasks.\n\nOBJECTIVE:\n" + task + "\n\nEXTRA CONTEXT:\n" + (context or "None")
            )
            log_event(run_id, lead["name"], "thinking", "Creating the execution plan…")
            plan = call_model_with_fallback(lead, [
                {"role": "system", "content": "You are a rigorous project orchestrator. Be specific and outcome-focused."},
                {"role": "user", "content": plan_prompt},
            ], run_id, max_completion_tokens=2200)["content"]
            log_event(run_id, lead["name"], "plan", plan)
        else:
            plan = next(e["content"] for e in get_events(run_id, "plan") if e["agent"] == lead["name"])

        if mode == "supervised" and approval_stage != "approved_plan":
            update_run(run_id, "awaiting_approval", approval_stage="plan")
            log_event(run_id, "Orchestrator", "approval", "Plan ready. Review the plan and approve it to start the agents.")
            return

        if is_cancelled(run_id):
            update_run(run_id, "cancelled")
            log_event(run_id, "Orchestrator", "status", "Task cancelled after planning.")
            return

        contributions: list[dict[str, str]] = []
        errors = [e["content"] for e in get_events(run_id, "error")]
        retry_times: list[datetime] = []
        for agent in agents:
            existing = next((e for e in get_events(run_id, "contribution") if e["agent"] == agent["name"]), None)
            if existing:
                contributions.append({"agent": agent["name"], "role": agent.get("role", ""), "content": existing["content"]})
                continue
            if is_cancelled(run_id):
                update_run(run_id, "cancelled")
                log_event(run_id, "Orchestrator", "status", "Task cancelled while collecting agent contributions.")
                return
            prompt = (
                f"PROJECT OBJECTIVE:\n{task}\n\nORCHESTRATOR PLAN:\n{plan}\n\nSHARED CONTEXT:\n{context or 'None'}\n\n"
                f"YOUR ASSIGNED ROLE: {agent.get('role') or 'Independent specialist'}\n\n"
                "Work as a specialist agent. Produce concrete decisions, analysis or recommendations. Identify assumptions and unresolved issues. "
                "Challenge incorrect parts of the plan where needed. Do not claim to have changed files, executed commands or run tests unless tools actually did so."
            )
            log_event(run_id, agent["name"], "thinking", "Working on the objective…")
            try:
                answer = call_model_with_fallback(agent, [
                    {"role": "system", "content": f"You are {agent['name']}, a specialist member of this collaborative team. Role: {agent.get('role') or 'specialist'}. Be candid and technically precise."},
                    {"role": "user", "content": prompt},
                ], run_id, max_completion_tokens=3800)["content"]
                log_event(run_id, agent["name"], "contribution", answer)
                contributions.append({"agent": agent["name"], "role": agent.get("role", ""), "content": answer})
            except Exception as exc:
                message = f"{agent['name']}: {exc}"
                errors.append(message)
                if isinstance(exc, NoEligibleModelsError) and exc.retry_at:
                    retry_times.append(exc.retry_at)
                log_event(run_id, agent["name"], "error", message)

        if not contributions:
            if retry_times:
                raise NoEligibleModelsError("All selected agents are waiting for an eligible model.", min(retry_times))
            raise RuntimeError("Every selected agent failed. " + "; ".join(errors))

        if mode == "hybrid" and errors and approval_stage != "approved_review":
            update_run(run_id, "awaiting_approval", approval_stage="review")
            log_event(run_id, "Orchestrator", "approval", "Some agents reported errors. Review the partial results, then continue to synthesis or cancel.")
            return

        reviews: list[dict[str, str]] = []
        if peer_review and len(contributions) > 1:
            for reviewer in agents:
                existing = next((e for e in get_events(run_id, "peer_review") if e["agent"] == reviewer["name"]), None)
                if existing:
                    reviews.append({"agent": reviewer["name"], "content": existing["content"]})
                    continue
                if is_cancelled(run_id):
                    update_run(run_id, "cancelled")
                    log_event(run_id, "Orchestrator", "status", "Task cancelled during peer review.")
                    return
                others = [item for item in contributions if item["agent"] != reviewer["name"]]
                if not others:
                    continue
                review_input = "\n\n".join(f"### {item['agent']} ({item['role']})\n{item['content']}" for item in others)
                log_event(run_id, reviewer["name"], "thinking", "Reviewing the other agents' contributions…")
                try:
                    review = call_model_with_fallback(reviewer, [
                        {"role": "system", "content": "You are a rigorous peer reviewer. Identify concrete strengths, errors, unsupported claims, gaps and useful improvements. Be fair and specific."},
                        {"role": "user", "content": f"OBJECTIVE:\n{task}\n\nCONTRIBUTIONS FROM OTHER AGENTS:\n{review_input}\n\nProvide a concise independent review."},
                    ], run_id, max_completion_tokens=1400)["content"]
                    log_event(run_id, reviewer["name"], "peer_review", review)
                    reviews.append({"agent": reviewer["name"], "content": review})
                except Exception as exc:
                    message = f"{reviewer['name']} peer review: {exc}"
                    errors.append(message)
                    log_event(run_id, reviewer["name"], "error", message)

        if is_cancelled(run_id):
            update_run(run_id, "cancelled")
            log_event(run_id, "Orchestrator", "status", "Task cancelled before final synthesis.")
            return

        existing_final = next((e for e in get_events(run_id, "final") if e["agent"] == lead["name"]), None)
        if existing_final:
            final = existing_final["content"]
        else:
            pack = "\n\n".join(f"### {item['agent']} ({item['role']})\n{item['content']}" for item in contributions)
            review_pack = "\n\n".join(f"### {item['agent']} review\n{item['content']}" for item in reviews) or "No peer reviews requested."
            review_prompt = (
                "Review the objective, plan, every agent contribution and all peer reviews. Identify contradictions, unsupported claims, gaps and risks. "
                "Resolve disagreements where possible. Produce a useful consolidated deliverable and concrete next actions. "
                "Be explicit about anything not actually executed or verified.\n\n"
                f"OBJECTIVE:\n{task}\n\nPLAN:\n{plan}\n\nCONTRIBUTIONS:\n{pack}\n\nPEER REVIEWS:\n{review_pack}\n\nERRORS:\n{'; '.join(errors) if errors else 'None'}"
            )
            log_event(run_id, "Orchestrator", "review", "Consolidating contributions and peer reviews…")
            final = call_model_with_fallback(lead, [
                {"role": "system", "content": "You are a demanding quality reviewer. Never claim that code was run, files changed or tests passed without evidence."},
                {"role": "user", "content": review_prompt},
            ], run_id, max_completion_tokens=5000)["content"]
            log_event(run_id, lead["name"], "final", final)

        status = "completed_with_errors" if errors else "completed"
        update_run(run_id, status, final)
        log_event(run_id, "Orchestrator", "status", f"Run {status}. {len(contributions)} contribution(s), {len(reviews)} peer review(s), {len(errors)} error(s).")
    except NoEligibleModelsError as exc:
        update_run(run_id, "waiting_for_models")
        log_event(run_id, "Orchestrator", "quota_pause", str(exc))
    except Exception as exc:
        update_run(run_id, "failed")
        log_event(run_id, "Orchestrator", "error", str(exc))


def start_run(run_id: str) -> None:
    threading.Thread(target=run_task, args=(run_id,), daemon=True, name=f"wholy-run-{run_id[:8]}").start()


def recover_runs() -> None:
    """Resume queued or interrupted runs using persisted stage checkpoints."""
    with connect_db() as conn:
        rows = conn.execute("SELECT id,status FROM runs WHERE status IN ('queued','running') ORDER BY created").fetchall()
    for row in rows:
        if row["status"] == "running":
            with DB_LOCK, connect_db() as conn:
                conn.execute("UPDATE runs SET status='queued',resume_count=resume_count+1,updated=? WHERE id=?", (utc_now(), row["id"]))
            log_event(row["id"], "Orchestrator", "status", "Recovering an interrupted run. Completed stages are reused; unfinished stages will resume.")
        start_run(row["id"])


def resume_waiting_runs() -> None:
    """Requeue paused runs only after a currently eligible model can be selected."""
    settings = routing_settings()
    with connect_db() as conn:
        rows = conn.execute("SELECT id,agent_ids,task FROM runs WHERE status='waiting_for_models' ORDER BY created").fetchall()
    for row in rows:
        agent_ids = json.loads(row["agent_ids"] or "[]")
        with connect_db() as conn:
            agents = [dict(item) for item in conn.execute(
                "SELECT * FROM agents WHERE enabled=1 AND id IN (%s)" % ",".join("?" * len(agent_ids)), agent_ids
            ).fetchall()] if agent_ids else [dict(item) for item in conn.execute(
                "SELECT * FROM agents WHERE enabled=1"
            ).fetchall()]
        # Never wake a paused run merely because its cooldown has not expired.
        relevant = [agent for agent in agents if _task_agent_score(agent, row["task"]) >= 0]
        eligible = any(_candidate_profiles(agent, settings) for agent in relevant)
        if not eligible:
            continue
        with DB_LOCK, connect_db() as conn:
            cursor = conn.execute(
                "UPDATE runs SET status='queued',updated=? WHERE id=? AND status='waiting_for_models'",
                (utc_now(), row["id"]),
            )
        if cursor.rowcount:
            log_event(row["id"], "Orchestrator", "status", "A model recovered or became available. Resuming the paused task.")
            start_run(row["id"])


def model_recovery_scheduler() -> None:
    while True:
        try:
            resume_waiting_runs()
        except Exception as exc:
            print(f"Model recovery check failed: {exc}")
        time.sleep(10)


class Handler(BaseHTTPRequestHandler):
    server_version = "WholyAI/0.3"

    def log_message(self, *_: Any) -> None:
        # Default HTTP logs can expose query strings (Gemini API keys are query parameters).
        return

    def local_request_allowed(self) -> bool:
        host_header = self.headers.get("Host", "")
        try:
            request_host = urllib.parse.urlsplit("//" + host_header).hostname
        except ValueError:
            request_host = None
        allowed = {"localhost", "127.0.0.1", "::1"}
        allowed.update(x.strip().lower() for x in os.environ.get("WHOLY_ALLOWED_HOSTS", "").split(",") if x.strip())
        if not request_host or request_host.lower() not in allowed:
            self.send_json({"error": "This local instance only accepts requests from an allowed host."}, 403)
            return False
        origin = self.headers.get("Origin")
        if origin:
            try:
                origin_host = urllib.parse.urlsplit(origin).hostname
            except ValueError:
                origin_host = None
            if not origin_host or origin_host.lower() != request_host.lower():
                self.send_json({"error": "Cross-origin requests are not allowed."}, 403)
                return False
        return True

    def send_json(self, value: Any, status: int = 200) -> None:
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def read_json(self) -> dict[str, Any]:
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            raise ValueError("Invalid Content-Length.")
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Request body is too large or invalid.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Request body must be valid JSON.")
        if not isinstance(value, dict):
            raise ValueError("Request body must be a JSON object.")
        return value

    def do_GET(self) -> None:
        if not self.local_request_allowed():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/health":
            return self.send_json({"ok": True, "version": "0.3.1", "workspace": str(WORKSPACE)})
        if path == "/api/providers":
            return self.send_json(PROVIDERS)
        if path == "/api/routing":
            settings = routing_settings()
            with connect_db() as conn:
                provider_rows = [dict(row) for row in conn.execute("SELECT * FROM provider_controls ORDER BY priority,provider")]
                model_rows = conn.execute(
                    "SELECT h.*,a.name AS profile_name,a.provider,a.model AS preferred_model "
                    "FROM model_health h JOIN agents a ON a.id=h.profile_id ORDER BY a.name,h.model"
                ).fetchall()
            models = []
            for row in model_rows:
                item = dict(row)
                if item["provider"] == "openrouter":
                    if item["model"].endswith(":free") or item["model"] == "openrouter/free" or (
                        item["input_price"] == 0 and item["output_price"] == 0
                    ):
                        item["pricing_class"] = "free"
                    elif (item["input_price"] or 0) > 0 or (item["output_price"] or 0) > 0:
                        item["pricing_class"] = "paid"
                    else:
                        item["pricing_class"] = "unknown"
                item["available"] = _model_available(item["unavailable_until"])
                item["status"] = _model_status(item)
                try:
                    item["quota"] = json.loads(item.pop("quota_json") or "{}")
                except json.JSONDecodeError:
                    item["quota"] = {}
                models.append(item)
            settings.pop("monthly_spend", None)
            return self.send_json({
                "settings": {**settings, "monthly_spend": current_month_spend()},
                "providers": provider_rows,
                "models": models,
            })
        if path == "/api/models":
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            force = query.get("refresh", ["0"])[0] == "1"
            with connect_db() as conn:
                profiles = [dict(row) for row in conn.execute("SELECT * FROM agents WHERE enabled=1 ORDER BY created")]
            result = []
            for profile in profiles:
                with connect_db() as conn:
                    health_map = {
                        row["model"]: dict(row)
                        for row in conn.execute("SELECT * FROM model_health WHERE profile_id=?", (profile["id"],))
                    }
                configured = {
                    "id": profile["model"], "name": profile["model"],
                    "pricing_class": profile.get("pricing_class", "unknown"),
                    "input_price": None, "output_price": None,
                }
                try:
                    discovered = discover_models(profile, force=force)
                    catalog_error = ""
                except ProviderError as exc:
                    discovered = []
                    catalog_error = str(exc)
                entries = {item["id"]: item for item in [configured, *discovered]}
                for model_id, metadata in entries.items():
                    health = health_map.get(model_id, {})
                    result.append({
                        **metadata,
                        "pricing_class": _free_class(profile, model_id, metadata, health),
                        "profile_id": profile["id"],
                        "profile_name": profile["name"],
                        "provider": profile["provider"],
                        "enabled": health.get("enabled", 1),
                        "available": _model_available(health.get("unavailable_until")),
                        "status": _model_status(health) if health else "catalog unavailable" if catalog_error else "discovered",
                        "unavailable_until": health.get("unavailable_until", ""),
                        "error": health.get("last_error") or catalog_error,
                        "failure_count": health.get("failure_count", 0),
                        "quota": json.loads(health.get("quota_json") or "{}"),
                    })
            return self.send_json(result)
        if path == "/api/usage":
            with connect_db() as conn:
                profiles = [dict(row) for row in conn.execute(
                    "SELECT * FROM agents WHERE enabled=1 AND provider='openrouter' ORDER BY created"
                )]
            usage = [discover_provider_usage(profile) for profile in profiles]
            return self.send_json({"monthly_estimated_spend": current_month_spend(), "providers": usage})
        if path == "/api/agents":
            with connect_db() as conn:
                rows = conn.execute("SELECT * FROM agents ORDER BY created").fetchall()
            return self.send_json([public_agent(row) for row in rows])
        if path == "/api/runs":
            with connect_db() as conn:
                rows = conn.execute("SELECT id,title,status,created,updated,resume_count FROM runs ORDER BY created DESC LIMIT 50").fetchall()
            return self.send_json([dict(row) for row in rows])
        if path.startswith("/api/runs/"):
            run_id = path.rsplit("/", 1)[-1]
            with connect_db() as conn:
                row = conn.execute("SELECT id,title,task,status,created,updated,final,resume_count,cancel_requested,approval_stage,mode FROM runs WHERE id=?", (run_id,)).fetchone()
            if row is None:
                return self.send_json({"error": "Run not found."}, 404)
            return self.send_json({"run": dict(row), "events": get_events(run_id)})
        if path in {"/", "/index.html"}:
            page = APP_DIR / "index.html"
            payload = page.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return self.wfile.write(payload)
        return self.send_json({"error": "Not found."}, 404)

    def do_POST(self) -> None:
        if not self.local_request_allowed():
            return
        try:
            data = self.read_json()
        except ValueError as exc:
            return self.send_json({"error": str(exc)}, 400)
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/routing":
            allowed = {"selection_mode", "free_only", "allow_paid", "monthly_spending_limit"}
            updates = {key: data[key] for key in allowed if key in data}
            if "selection_mode" in updates and updates["selection_mode"] not in {"auto", "manual"}:
                return self.send_json({"error": "Selection mode must be auto or manual."}, 400)
            for key in ("free_only", "allow_paid"):
                if key in updates and not isinstance(updates[key], bool):
                    return self.send_json({"error": f"{key} must be true or false."}, 400)
            if "providers" in data and not isinstance(data["providers"], list):
                return self.send_json({"error": "Providers must be a list."}, 400)
            if "models" in data and not isinstance(data["models"], list):
                return self.send_json({"error": "Models must be a list."}, 400)
            if "monthly_spending_limit" in updates:
                try:
                    updates["monthly_spending_limit"] = float(updates["monthly_spending_limit"])
                except (TypeError, ValueError):
                    return self.send_json({"error": "Monthly spending limit must be a non-negative number."}, 400)
                if not math.isfinite(updates["monthly_spending_limit"]) or updates["monthly_spending_limit"] < 0:
                    return self.send_json({"error": "Monthly spending limit must be a non-negative number."}, 400)
            with DB_LOCK, connect_db() as conn:
                for key, value in updates.items():
                    conn.execute(
                        "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, json.dumps(value)),
                    )
                for item in data.get("providers", []):
                    if not isinstance(item, dict) or item.get("provider") not in PROVIDERS:
                        continue
                    try:
                        priority = max(0, min(10000, int(item.get("priority", 100))))
                    except (TypeError, ValueError):
                        return self.send_json({"error": "Provider priority must be a whole number."}, 400)
                    was_disabled = conn.execute(
                        "SELECT enabled FROM provider_controls WHERE provider=?", (item["provider"],)
                    ).fetchone()
                    conn.execute("UPDATE provider_controls SET enabled=?,priority=? WHERE provider=?",
                                 (1 if item.get("enabled", True) else 0, priority, item["provider"]))
                    if item.get("enabled", True) and was_disabled and not was_disabled["enabled"]:
                        conn.execute(
                            "UPDATE model_health SET unavailable_until='',failure_count=0,last_error='',last_error_category='' "
                            "WHERE profile_id IN (SELECT id FROM agents WHERE provider=?)",
                            (item["provider"],),
                        )
                for item in data.get("models", []):
                    if not isinstance(item, dict) or not item.get("profile_id") or not item.get("model"):
                        continue
                    cost_class = item.get("pricing_class")
                    if cost_class not in {"unknown", "free", "trial", "paid"}:
                        continue
                    profile = conn.execute("SELECT 1 FROM agents WHERE id=?", (str(item["profile_id"]),)).fetchone()
                    if profile is None:
                        continue
                    model_before = conn.execute(
                        "SELECT enabled FROM model_health WHERE profile_id=? AND model=?",
                        (str(item["profile_id"]), str(item["model"])),
                    ).fetchone()
                    reenabled = bool(item.get("enabled", True)) and model_before is not None and not model_before["enabled"]
                    conn.execute(
                        "INSERT INTO model_health(profile_id,model,enabled,pricing_class) VALUES(?,?,?,?) "
                        "ON CONFLICT(profile_id,model) DO UPDATE SET enabled=excluded.enabled,pricing_class=excluded.pricing_class,"
                        "unavailable_until=CASE WHEN ?=1 THEN '' ELSE model_health.unavailable_until END,"
                        "failure_count=CASE WHEN ?=1 THEN 0 ELSE model_health.failure_count END,"
                        "last_error=CASE WHEN ?=1 THEN '' ELSE model_health.last_error END,"
                        "last_error_category=CASE WHEN ?=1 THEN '' ELSE model_health.last_error_category END",
                        (str(item["profile_id"]), str(item["model"]), 1 if item.get("enabled", True) else 0, cost_class,
                         1 if reenabled else 0, 1 if reenabled else 0, 1 if reenabled else 0, 1 if reenabled else 0),
                    )
            return self.send_json({"ok": True, "routing": routing_settings()})
        if path == "/api/agents":
            name = str(data.get("name") or "").strip()
            provider = str(data.get("provider") or "").strip()
            model = str(data.get("model") or "").strip()
            if not name or not provider or not model:
                return self.send_json({"error": "Name, provider and model are required."}, 400)
            if provider not in PROVIDERS:
                return self.send_json({"error": "Unsupported provider. Choose a listed provider or configure a custom endpoint."}, 400)
            with connect_db() as conn:
                duplicate = conn.execute("SELECT 1 FROM agents WHERE lower(name)=lower(?) LIMIT 1", (name,)).fetchone()
            if duplicate:
                return self.send_json({"error": "An agent with that name already exists."}, 409)
            try:
                base_url = safe_base_url(data.get("base_url") or PROVIDERS[provider]["base_url"])
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
            if provider == "custom" and not base_url:
                return self.send_json({"error": "A base URL is required for a custom provider."}, 400)
            pricing_class = str(data.get("pricing_class") or "unknown")
            if pricing_class not in {"unknown", "free", "trial", "paid"}:
                return self.send_json({"error": "Pricing class must be unknown, free, trial or paid."}, 400)
            agent_id = str(uuid.uuid4())
            with DB_LOCK, connect_db() as conn:
                conn.execute(
                    "INSERT INTO agents (id,name,provider,model,base_url,api_key,role,enabled,created,instructions,api_key_enc,pricing_class) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (agent_id, name, provider, model, base_url, "", str(data.get("role") or "Specialist agent"), 1, utc_now(), str(data.get("instructions") or ""), encrypt_secret(str(data.get("api_key") or "")), pricing_class),
                )
            return self.send_json({"id": agent_id, "ok": True}, 201)
        if path == "/api/tasks":
            task = str(data.get("task") or "").strip()
            agent_ids = data.get("agent_ids") or []
            if not task:
                return self.send_json({"error": "Describe the objective first."}, 400)
            if not isinstance(agent_ids, list) or len(agent_ids) > MAX_AGENTS_PER_RUN or not all(isinstance(x, str) for x in agent_ids):
                return self.send_json({"error": f"Choose AUTO or select up to {MAX_AGENTS_PER_RUN} agents."}, 400)
            mode = str(data.get("mode") or "autonomous")
            if mode not in {"autonomous", "supervised", "hybrid"}:
                return self.send_json({"error": "Execution mode must be autonomous, supervised or hybrid."}, 400)
            run_id = str(uuid.uuid4())
            title = task.splitlines()[0][:90] or "New task"
            try:
                with DB_LOCK, connect_db() as conn:
                    conn.execute(
                        "INSERT INTO runs (id,title,task,status,created,updated,final,agent_ids,mode,context,peer_review,cancel_requested,resume_count,approval_stage) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (run_id, title, task, "queued", utc_now(), utc_now(), "", json.dumps(agent_ids), mode, str(data.get("context") or ""), 1 if data.get("peer_review", True) else 0, 0, 0, ""),
                    )
                start_run(run_id)
            except sqlite3.Error as exc:
                return self.send_json({"error": f"Could not queue task: {exc}"}, 500)
            return self.send_json({"id": run_id, "ok": True}, 202)
        if path == "/api/agents/test":
            agent_id = data.get("agent_id")
            with connect_db() as conn:
                row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
            if row is None:
                return self.send_json({"error": "Agent not found."}, 404)
            try:
                result = call_model_with_fallback(
                    dict(row), [{"role": "user", "content": "Reply with exactly: Connection successful."}],
                    None, max_completion_tokens=30,
                )
            except Exception as exc:
                return self.send_json({"ok": False, "error": str(exc)}, 400)
            return self.send_json({"ok": True, "response": result["content"], "provider": result["provider"], "model": result["model"]})
        if path.startswith("/api/runs/") and path.endswith("/cancel"):
            run_id = path.split("/")[-2]
            with DB_LOCK, connect_db() as conn:
                row = conn.execute("SELECT status FROM runs WHERE id=?", (run_id,)).fetchone()
                if row is None:
                    return self.send_json({"error": "Run not found."}, 404)
                if row["status"] not in {"queued", "running", "awaiting_approval", "waiting_for_models"}:
                    return self.send_json({"error": "This run is no longer active."}, 409)
                conn.execute("UPDATE runs SET cancel_requested=1,updated=? WHERE id=?", (utc_now(), run_id))
                if row["status"] in {"awaiting_approval", "waiting_for_models"}:
                    conn.execute("UPDATE runs SET status='cancelled' WHERE id=?", (run_id,))
            log_event(run_id, "Orchestrator", "status", "Cancellation requested. The current provider request may finish before the task stops.")
            return self.send_json({"ok": True})
        if path.startswith("/api/runs/") and path.endswith("/approve"):
            run_id = path.split("/")[-2]
            with DB_LOCK, connect_db() as conn:
                row = conn.execute("SELECT status,approval_stage FROM runs WHERE id=?", (run_id,)).fetchone()
                if row is None:
                    return self.send_json({"error": "Run not found."}, 404)
                if row["status"] != "awaiting_approval":
                    return self.send_json({"error": "This run is not waiting for approval."}, 409)
                approved = "approved_plan" if row["approval_stage"] == "plan" else "approved_review"
                conn.execute("UPDATE runs SET status='queued',approval_stage=?,cancel_requested=0,updated=? WHERE id=?", (approved, utc_now(), run_id))
            log_event(run_id, "Orchestrator", "status", "Approval received. Continuing the task.")
            start_run(run_id)
            return self.send_json({"ok": True})
        return self.send_json({"error": "Not found."}, 404)

    def do_PUT(self) -> None:
        if not self.local_request_allowed():
            return
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith("/api/agents/"):
            return self.send_json({"error": "Not found."}, 404)
        try:
            data = self.read_json()
        except ValueError as exc:
            return self.send_json({"error": str(exc)}, 400)
        agent_id = path.rsplit("/", 1)[-1]
        allowed = {"name", "provider", "model", "base_url", "role", "instructions", "enabled", "pricing_class"}
        updates = {key: data[key] for key in allowed if key in data}
        if "name" in updates and not str(updates["name"]).strip():
            return self.send_json({"error": "Agent name cannot be blank."}, 400)
        if "name" in updates:
            with connect_db() as conn:
                duplicate = conn.execute("SELECT 1 FROM agents WHERE lower(name)=lower(?) AND id<>? LIMIT 1", (str(updates["name"]).strip(), agent_id)).fetchone()
            if duplicate:
                return self.send_json({"error": "An agent with that name already exists."}, 409)
            updates["name"] = str(updates["name"]).strip()
        if "provider" in updates and updates["provider"] not in PROVIDERS:
            return self.send_json({"error": "Unsupported provider."}, 400)
        if "pricing_class" in updates and updates["pricing_class"] not in {"unknown", "free", "trial", "paid"}:
            return self.send_json({"error": "Pricing class must be unknown, free, trial or paid."}, 400)
        if "base_url" in updates:
            try:
                updates["base_url"] = safe_base_url(str(updates["base_url"]))
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
        if data.get("api_key"):
            updates["api_key_enc"] = encrypt_secret(str(data["api_key"]))
        elif data.get("clear_api_key") is True:
            updates["api_key_enc"] = ""
        connection_changed = any(key in updates for key in ("provider", "model", "base_url", "api_key_enc", "pricing_class"))
        if "enabled" in updates:
            updates["enabled"] = 1 if updates["enabled"] else 0
        with DB_LOCK, connect_db() as conn:
            exists = conn.execute("SELECT id FROM agents WHERE id=?", (agent_id,)).fetchone()
            if exists is None:
                return self.send_json({"error": "Agent not found."}, 404)
            if updates:
                sql = ", ".join(f"{key}=?" for key in updates)
                conn.execute(f"UPDATE agents SET {sql} WHERE id=?", (*updates.values(), agent_id))
                if connection_changed:
                    conn.execute(
                        "UPDATE model_health SET unavailable_until='',failure_count=0,last_error='',last_error_category='' WHERE profile_id=?",
                        (agent_id,),
                    )
                    conn.execute("UPDATE provider_catalog SET checked_at='' WHERE profile_id=?", (agent_id,))
            row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
        return self.send_json({"ok": True, "agent": public_agent(row)})

    def do_DELETE(self) -> None:
        if not self.local_request_allowed():
            return
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith("/api/agents/"):
            return self.send_json({"error": "Not found."}, 404)
        agent_id = path.rsplit("/", 1)[-1]
        with DB_LOCK, connect_db() as conn:
            active = conn.execute("SELECT 1 FROM runs WHERE status IN ('queued','running','waiting_for_models') AND agent_ids LIKE ? LIMIT 1", (f"%{agent_id}%",)).fetchone()
            if active:
                return self.send_json({"error": "This agent is assigned to an active run. Cancel or finish that run first."}, 409)
            cursor = conn.execute("DELETE FROM agents WHERE id=?", (agent_id,))
            conn.execute("DELETE FROM model_health WHERE profile_id=?", (agent_id,))
            conn.execute("DELETE FROM provider_catalog WHERE profile_id=?", (agent_id,))
        if cursor.rowcount == 0:
            return self.send_json({"error": "Agent not found."}, 404)
        return self.send_json({"ok": True})


def main() -> None:
    init_db()
    host = os.environ.get("WHOLY_HOST", "127.0.0.1")
    port = int(os.environ.get("WHOLY_PORT", "8765"))
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print("WARNING: WHOLY_HOST is not loopback. This single-user build has no remote-user authentication.")
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Wholy AI 0.3.1 running at http://{host}:{port}")
    print(f"Workspace: {WORKSPACE}")
    print(f"Local data: {DATA_DIR}")
    recover_runs()
    threading.Thread(target=model_recovery_scheduler, daemon=True, name="wholy-model-recovery").start()
    server.serve_forever()


if __name__ == "__main__":
    main()

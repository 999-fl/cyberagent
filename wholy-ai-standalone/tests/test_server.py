import json
import io
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request, urlopen

TEST_HOME = tempfile.TemporaryDirectory(prefix="wholy-test-")
os.environ["WHOLY_HOME"] = TEST_HOME.name
os.environ["WHOLY_WORKSPACE"] = str(Path(TEST_HOME.name) / "workspace")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wholy import server as app  # noqa: E402


class FakeResponse:
    def __init__(self, payload, headers=None):
        self.payload = payload
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


def fake_openai(payload_seen, response="ok"):
    def _open(request, timeout=0):
        payload_seen.update(json.loads(request.data.decode("utf-8")))
        return FakeResponse({"choices": [{"message": {"content": response}}]})
    return _open


class WholyBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        cls.httpd = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        TEST_HOME.cleanup()

    def setUp(self):
        with app.connect_db() as conn:
            conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM runs")
            conn.execute("DELETE FROM agents")
            conn.execute("DELETE FROM model_health")
            conn.execute("DELETE FROM provider_catalog")
            conn.execute("DELETE FROM routing_usage")
            conn.execute("DELETE FROM budget_reservations")
            for key, value in app.DEFAULT_ROUTING_SETTINGS.items():
                conn.execute("UPDATE settings SET value=? WHERE key=?", (json.dumps(value), key))
            for index, provider in enumerate(app.PROVIDERS):
                conn.execute("UPDATE provider_controls SET enabled=1,priority=? WHERE provider=?", (index * 10, provider))

    def request(self, path, method="GET", data=None):
        body = None if data is None else json.dumps(data).encode("utf-8")
        request = Request(
            self.base + path,
            data=body,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        with urlopen(request, timeout=5) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}

    def create_agent(self, name="Agent A", provider="openai", model="gpt-6-luna", api_key="unit-test-secret", pricing_class="unknown", role="Test specialist"):
        status, payload = self.request("/api/agents", "POST", {
            "name": name,
            "provider": provider,
            "model": model,
            "base_url": "http://127.0.0.1:1/v1" if provider == "custom" else "",
            "api_key": api_key,
            "role": role,
            "instructions": "Be accurate.",
            "pricing_class": pricing_class,
        })
        self.assertEqual(status, 201)
        return payload["id"]

    def test_task_routing_excludes_irrelevant_specialists_and_includes_requested_modalities(self):
        roles = {
            "General": "Software coding engineer",
            "TTS": "TTS-only speech specialist",
            "Poetry": "Poetry-only writing specialist",
            "Image": "Image-only image generator",
            "Music": "Music-only music generator",
        }
        ids = {
            name: self.create_agent(
                name, provider="custom", model=f"{name.lower()}-free",
                pricing_class="free", role=role,
            )
            for name, role in roles.items()
        }
        eligible = {"pricing_class": "free", "_success_count": 0, "_failure_count": 0}
        with patch.object(app, "_candidate_profiles", return_value=[eligible]):
            ordinary = app.select_task_agents("Write software code for an API")
            self.assertEqual([agent["id"] for agent in ordinary], [ids["General"]])
            self.assertEqual(
                [agent["id"] for agent in app.select_task_agents("Convert this text to speech")],
                [ids["TTS"]],
            )
            self.assertEqual(
                [agent["id"] for agent in app.select_task_agents("Write a poem with rhyme")],
                [ids["Poetry"]],
            )
            self.assertEqual(
                [agent["id"] for agent in app.select_task_agents("Generate an image illustration")],
                [ids["Image"]],
            )
            self.assertEqual(
                [agent["id"] for agent in app.select_task_agents("Compose music and lyrics")],
                [ids["Music"]],
            )

    def test_task_agent_ranking_breaks_equal_scores_by_agent_id(self):
        ids = [
            self.create_agent(
                f"Coding agent {index}", provider="custom", model=f"coder-{index}",
                pricing_class="free", role="Software coding engineer",
            )
            for index in range(4)
        ]
        eligible = {"pricing_class": "free", "_success_count": 0, "_failure_count": 0}
        with patch.object(app, "_candidate_profiles", return_value=[eligible]):
            first = app.select_task_agents("Write software code")
            second = app.select_task_agents("Write software code")
        expected = sorted(ids)[:3]
        self.assertEqual([agent["id"] for agent in first], expected)
        self.assertEqual([agent["id"] for agent in second], expected)

    def test_task_agent_ranking_uses_observed_model_success_and_failure(self):
        successful_id = self.create_agent(
            "Experienced", provider="custom", model="shared-free",
            pricing_class="free", role="Software coding engineer",
        )
        failed_id = self.create_agent(
            "Unreliable", provider="custom", model="shared-free",
            pricing_class="free", role="Software coding engineer",
        )
        health = {
            successful_id: {"_success_count": 3, "_failure_count": 0},
            failed_id: {"_success_count": 0, "_failure_count": 2},
        }

        def candidate_for(agent, _settings):
            return [{
                "pricing_class": "free",
                "model": "shared-free",
                **health[agent["id"]],
            }]

        with patch.object(app, "_candidate_profiles", side_effect=candidate_for):
            selected = app.select_task_agents("Write software code")
        self.assertEqual(selected[0]["id"], successful_id)

    def test_health_and_provider_catalog(self):
        status, health = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])
        self.assertEqual(health["version"], "0.3.1")
        status, providers = self.request("/api/providers")
        self.assertEqual(status, 200)
        self.assertIn("openai", providers)
        self.assertIn("anthropic", providers)
        self.assertIn("gemini", providers)
        self.assertIn("deepseek", providers)
        self.assertIn("groq", providers)
        self.assertIn("nvidia", providers)

    def test_routing_settings_default_to_auto_free_only_and_allow_provider_controls(self):
        profile_id = self.create_agent("Health profile", provider="custom", model="cooldown-free", pricing_class="free")
        future = (app.datetime.now(app.timezone.utc) + app.timedelta(hours=1)).isoformat()
        with app.connect_db() as conn:
            conn.execute(
                "INSERT INTO model_health(profile_id,model,unavailable_until,last_error,last_error_category) VALUES(?,?,?,?,?)",
                (profile_id, "cooldown-free", future, "429 rate limited", "rate_limited"),
            )
        status, routing = self.request("/api/routing")
        self.assertEqual(status, 200)
        self.assertEqual(routing["settings"]["selection_mode"], "auto")
        self.assertTrue(routing["settings"]["free_only"])
        self.assertFalse(routing["settings"]["allow_paid"])
        custom = next(item for item in routing["providers"] if item["provider"] == "custom")
        status, updated = self.request("/api/routing", "POST", {
            "selection_mode": "manual",
            "free_only": True,
            "allow_paid": False,
            "monthly_spending_limit": 0,
            "providers": [{"provider": "custom", "enabled": False, "priority": 2}],
        })
        self.assertEqual(status, 200)
        self.assertEqual(updated["routing"]["selection_mode"], "manual")
        status, routing = self.request("/api/routing")
        self.assertEqual(status, 200)
        custom = next(item for item in routing["providers"] if item["provider"] == "custom")
        self.assertFalse(custom["enabled"])
        self.assertEqual(custom["priority"], 2)
        with app.connect_db() as conn:
            row = conn.execute("SELECT unavailable_until FROM model_health WHERE profile_id=?", (profile_id,)).fetchone()
        self.assertEqual(row["unavailable_until"], future)
        for enabled in (False, True):
            self.request("/api/routing", "POST", {
                "providers": [{"provider": "custom", "enabled": enabled, "priority": 2}],
            })
        with app.connect_db() as conn:
            row = conn.execute("SELECT unavailable_until,last_error FROM model_health WHERE profile_id=?", (profile_id,)).fetchone()
        self.assertEqual(row["unavailable_until"], "")
        self.assertEqual(row["last_error"], "")

    def test_failed_model_catalog_is_not_reported_as_discovered(self):
        self.create_agent("Unavailable catalog", provider="custom", model="configured-model")
        with patch.object(app, "discover_models", side_effect=app.ProviderError("catalog request failed")):
            status, models = self.request("/api/models?refresh=1")
        self.assertEqual(status, 200)
        configured = next(model for model in models if model["id"] == "configured-model")
        self.assertEqual(configured["status"], "catalog unavailable")
        self.assertEqual(configured["error"], "catalog request failed")

    def test_credentials_encrypted_and_redacted(self):
        agent_id = self.create_agent()
        with app.connect_db() as conn:
            row = conn.execute("SELECT api_key,api_key_enc FROM agents WHERE id=?", (agent_id,)).fetchone()
        self.assertEqual(row["api_key"], "")
        self.assertTrue(row["api_key_enc"])
        self.assertNotIn("unit-test-secret", row["api_key_enc"])
        self.assertEqual(app.decrypt_secret(row["api_key_enc"]), "unit-test-secret")
        status, agents = self.request("/api/agents")
        self.assertEqual(status, 200)
        self.assertTrue(agents[0]["has_key"])
        self.assertNotIn("api_key", agents[0])
        self.assertNotIn("api_key_enc", agents[0])

    def test_agent_edit_preserves_blank_key_and_can_clear_it(self):
        agent_id = self.create_agent()
        status, result = self.request(f"/api/agents/{agent_id}", "PUT", {
            "name": "Agent A Updated", "instructions": "New permanent instructions.", "api_key": ""
        })
        self.assertEqual(status, 200)
        self.assertEqual(result["agent"]["name"], "Agent A Updated")
        self.assertTrue(result["agent"]["has_key"])
        self.assertEqual(result["agent"]["instructions"], "New permanent instructions.")
        with app.connect_db() as conn:
            row = conn.execute("SELECT api_key_enc FROM agents WHERE id=?", (agent_id,)).fetchone()
        self.assertEqual(app.decrypt_secret(row["api_key_enc"]), "unit-test-secret")
        status, result = self.request(f"/api/agents/{agent_id}", "PUT", {"clear_api_key": True})
        self.assertEqual(status, 200)
        self.assertFalse(result["agent"]["has_key"])

    def test_provider_token_limit_mapping(self):
        openai_seen = {}
        with patch.object(app.urllib.request, "urlopen", fake_openai(openai_seen)):
            result = app.call_model({"provider": "openai", "model": "gpt-6-luna", "api_key": "test"},
                                    [{"role": "user", "content": "ping"}], max_completion_tokens=37)
        self.assertEqual(result, "ok")
        self.assertEqual(openai_seen.get("max_completion_tokens"), 37)
        self.assertNotIn("max_tokens", openai_seen)

        router_seen = {}
        with patch.object(app.urllib.request, "urlopen", fake_openai(router_seen)):
            app.call_model({"provider": "openrouter", "model": "deepseek/deepseek-r1", "api_key": "test"},
                           [{"role": "user", "content": "ping"}], max_completion_tokens=41)
        self.assertEqual(router_seen.get("max_tokens"), 41)
        self.assertNotIn("max_completion_tokens", router_seen)

    def test_gemini_api_key_is_redacted_from_provider_errors(self):
        secret = "gemini-secret-value"
        def fail_with_url(request, timeout=0):
            raise app.urllib.error.URLError(request.full_url)
        with patch.object(app.urllib.request, "urlopen", side_effect=fail_with_url):
            with self.assertRaises(RuntimeError) as caught:
                app.call_model({"provider": "gemini", "model": "gemini-test", "api_key": secret},
                               [{"role": "user", "content": "ping"}], max_completion_tokens=20)
        self.assertNotIn(secret, str(caught.exception))
        self.assertIn("[redacted]", str(caught.exception))

    def test_auto_fallback_marks_rate_limited_model_and_recovers_without_losing_context(self):
        primary_id = self.create_agent(
            "Primary", provider="custom", model="primary-free", api_key="primary-key", pricing_class="free"
        )
        fallback_id = self.create_agent(
            "Fallback", provider="custom", model="fallback-free", api_key="fallback-key", pricing_class="free"
        )
        with app.connect_db() as conn:
            conn.execute("UPDATE agents SET base_url='https://primary.example/v1' WHERE id=?", (primary_id,))
            conn.execute("UPDATE agents SET base_url='https://fallback.example/v1' WHERE id=?", (fallback_id,))
            primary = dict(conn.execute("SELECT * FROM agents WHERE id=?", (primary_id,)).fetchone())
            conn.execute(
                "INSERT INTO runs (id,title,task,status,created,updated,agent_ids,mode,context,peer_review) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("test-auto-fallback", "Routing", "Keep this task context", "running", app.utc_now(), app.utc_now(),
                 json.dumps([primary_id]), "autonomous", "shared-context-marker", 0),
            )
        seen = []

        def fake_provider(request, timeout=0):
            body = json.loads(request.data.decode("utf-8"))
            seen.append((request.full_url, body))
            if body["model"] == "primary-free" and sum(item[1]["model"] == "primary-free" for item in seen) == 1:
                raise app.urllib.error.HTTPError(
                    request.full_url, 429, "rate limited", {"Retry-After": "3600"},
                    io.BytesIO(b'{"error":"rate limit"}'),
                )
            return FakeResponse({
                "model": body["model"],
                "choices": [{"message": {"content": "fallback answer"}}],
                "usage": {"prompt_tokens": 15, "completion_tokens": 4},
            })

        messages = [
            {"role": "system", "content": "You are Primary, the selected agent."},
            {"role": "user", "content": "shared-context-marker"},
        ]
        with patch.object(app.urllib.request, "urlopen", side_effect=fake_provider):
            result = app.call_model_with_fallback(primary, messages, "test-auto-fallback", max_completion_tokens=80)
        self.assertEqual((result["provider"], result["model"]), ("custom", "fallback-free"))
        self.assertEqual(result["content"], "fallback answer")
        self.assertEqual([body["model"] for _, body in seen], ["primary-free", "fallback-free"])
        self.assertTrue(all(any("shared-context-marker" in message["content"] for message in body["messages"]) for _, body in seen))
        self.assertTrue(all(any("You are Primary" in message["content"] for message in body["messages"]) for _, body in seen))
        with app.connect_db() as conn:
            primary_health = conn.execute("SELECT unavailable_until,last_error_category FROM model_health WHERE profile_id=? AND model='primary-free'", (primary_id,)).fetchone()
            fallback_health = conn.execute("SELECT success_count FROM model_health WHERE profile_id=? AND model='fallback-free'", (fallback_id,)).fetchone()
        self.assertEqual(primary_health["last_error_category"], "rate_limited")
        self.assertGreater(app.datetime.fromisoformat(primary_health["unavailable_until"]), app.datetime.now(app.timezone.utc))
        self.assertEqual(fallback_health["success_count"], 1)
        events = app.get_events("test-auto-fallback")
        self.assertFalse(any(event["kind"] == "fallback" for event in events))
        self.assertTrue(any(event["agent"] == "Primary" and event["kind"] == "model_used" and "fallback-free" in event["content"] for event in events))
        with app.connect_db() as conn:
            conn.execute(
                "UPDATE model_health SET unavailable_until=? WHERE profile_id=? AND model='primary-free'",
                ((app.datetime.now(app.timezone.utc) - app.timedelta(seconds=1)).isoformat(), primary_id),
            )
        eligible = app._candidate_profiles(primary, app.routing_settings())
        self.assertEqual(eligible[0]["model"], "primary-free")
        with patch.object(app.urllib.request, "urlopen", fake_provider):
            recovered = app.call_model_with_fallback(primary, messages, None, max_completion_tokens=80)
        self.assertEqual(recovered["model"], "primary-free")
        with app.connect_db() as conn:
            recovered_health = conn.execute("SELECT unavailable_until,success_count FROM model_health WHERE profile_id=? AND model='primary-free'", (primary_id,)).fetchone()
        self.assertEqual(recovered_health["unavailable_until"], "")
        self.assertEqual(recovered_health["success_count"], 1)

    def test_fallback_exhausts_multiple_rate_limited_models_silently(self):
        profile_ids = [
            self.create_agent(
                f"Fallback {index}", provider="custom", model=f"free-model-{index}",
                api_key=f"fallback-key-{index}", pricing_class="free",
            )
            for index in range(4)
        ]
        run_id = "test-multiple-fallback"
        with app.connect_db() as conn:
            for index, profile_id in enumerate(profile_ids):
                conn.execute(
                    "UPDATE agents SET base_url=? WHERE id=?",
                    (f"https://fallback-{index}.example/v1", profile_id),
                )
            primary = dict(conn.execute("SELECT * FROM agents WHERE id=?", (profile_ids[0],)).fetchone())
            conn.execute(
                "INSERT INTO runs (id,title,task,status,created,updated,agent_ids,mode,context,peer_review) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (run_id, "Fallback", "Try every free model", "running", app.utc_now(), app.utc_now(),
                 json.dumps([profile_ids[0]]), "autonomous", "", 0),
            )
        attempted = []

        def fake_provider(request, timeout=0):
            body = json.loads(request.data.decode("utf-8"))
            attempted.append(body["model"])
            if body["model"] != "free-model-3":
                raise app.urllib.error.HTTPError(
                    request.full_url, 429, "rate limited", {"Retry-After": "3600"},
                    io.BytesIO(b'{"error":"rate limited"}'),
                )
            return FakeResponse({
                "model": body["model"],
                "choices": [{"message": {"content": "Recovered on the last free model."}}],
            })

        with patch.object(app, "discover_models", return_value=[]), patch.object(
            app.urllib.request, "urlopen", side_effect=fake_provider
        ):
            result = app.call_model_with_fallback(
                primary, [{"role": "user", "content": "preserve this task"}], run_id
            )
        self.assertEqual(attempted, [f"free-model-{index}" for index in range(4)])
        self.assertEqual(result["model"], "free-model-3")
        self.assertFalse(any(event["kind"] == "fallback" for event in app.get_events(run_id)))
        self.assertTrue(any(event["kind"] == "model_used" for event in app.get_events(run_id)))
        with app.connect_db() as conn:
            failures = conn.execute(
                "SELECT COUNT(*) FROM model_health WHERE model IN ('free-model-0','free-model-1','free-model-2') "
                "AND unavailable_until<>''"
            ).fetchone()[0]
        self.assertEqual(failures, 3)

    def test_free_only_never_calls_unknown_paid_or_trial_models(self):
        profile_id = self.create_agent("Unverified", provider="custom", model="test-model", pricing_class="unknown")
        with app.connect_db() as conn:
            conn.execute("UPDATE agents SET base_url='https://unverified.example/v1' WHERE id=?", (profile_id,))
            conn.execute("UPDATE settings SET value='true' WHERE key='free_only'")

        def catalog_only(request, timeout=0):
            requests.append(request)
            return FakeResponse({"data": []})

        with patch.object(app.urllib.request, "urlopen", side_effect=catalog_only):
            for pricing_class in ("unknown", "paid", "trial"):
                requests = []
                with app.connect_db() as conn:
                    conn.execute("UPDATE agents SET pricing_class=? WHERE id=?", (pricing_class, profile_id))
                    conn.execute("DELETE FROM provider_catalog WHERE profile_id=?", (profile_id,))
                    profile = dict(conn.execute("SELECT * FROM agents WHERE id=?", (profile_id,)).fetchone())
                with self.assertRaisesRegex(RuntimeError, "No eligible free models"):
                    app.call_model_with_fallback(profile, [{"role": "user", "content": "do not charge"}], None)
                self.assertTrue(requests)
                self.assertTrue(all(request.method == "GET" for request in requests))

    def test_paid_request_is_blocked_before_provider_call_when_estimate_exceeds_cap(self):
        profile_id = self.create_agent("Metered", provider="openrouter", model="vendor/paid", api_key="router-key")
        with app.connect_db() as conn:
            profile = dict(conn.execute("SELECT * FROM agents WHERE id=?", (profile_id,)).fetchone())
            conn.execute("UPDATE settings SET value='false' WHERE key='free_only'")
            conn.execute("UPDATE settings SET value='true' WHERE key='allow_paid'")
            conn.execute("UPDATE settings SET value='0.000001' WHERE key='monthly_spending_limit'")
            conn.execute(
                "INSERT INTO provider_catalog(profile_id,models_json,checked_at,error) VALUES(?,?,?,'')",
                (profile_id, json.dumps([{"id": "vendor/paid", "pricing_class": "paid", "input_price": 0.00001, "output_price": 0.00002}]), app.utc_now()),
            )
            conn.execute(
                "INSERT INTO model_health(profile_id,model,pricing_class,input_price,output_price) VALUES(?,?,?,?,?)",
                (profile_id, "vendor/paid", "paid", 0.00001, 0.00002),
            )
        post_requests = []

        def fake_provider(request, timeout=0):
            if request.method == "POST":
                post_requests.append(request.full_url)
            return FakeResponse({"data": []})

        with patch.object(app.urllib.request, "urlopen", side_effect=fake_provider):
            with self.assertRaisesRegex(RuntimeError, "spending limit"):
                app.call_model_with_fallback(profile, [{"role": "user", "content": "this exceeds the tiny cap"}], None, max_completion_tokens=100)
        self.assertEqual(post_requests, [])
        self.assertEqual(app.current_month_spend(), 0)
        self.assertTrue(app._candidate_profiles(profile, app.routing_settings()))

    def test_openrouter_catalog_discovers_only_explicitly_free_pricing(self):
        profile_id = self.create_agent("Router", provider="openrouter", model="manual-model", api_key="router-key")
        with app.connect_db() as conn:
            profile = dict(conn.execute("SELECT * FROM agents WHERE id=?", (profile_id,)).fetchone())

        def fake_catalog(request, timeout=0):
            self.assertEqual(request.full_url, "https://openrouter.ai/api/v1/models")
            return FakeResponse({"data": [
                {"id": "vendor/free-one:free", "pricing": {"prompt": "0", "completion": "0"}},
                {"id": "vendor/paid-one", "pricing": {"prompt": "0.000001", "completion": "0.000002"}},
            ]})

        with patch.object(app.urllib.request, "urlopen", side_effect=fake_catalog):
            models = app.discover_models(profile, force=True)
        ids = {model["id"]: model["pricing_class"] for model in models}
        self.assertEqual(ids["vendor/free-one:free"], "free")
        self.assertEqual(ids["vendor/paid-one"], "paid")
        self.assertEqual(ids["openrouter/free"], "free")

    def test_provider_errors_have_bounded_recovery_and_permanent_config_states(self):
        auth = app.provider_error("openai", 401, "bad key")
        endpoint = app.provider_error("deepseek", 405, "wrong method")
        rate = app.provider_error("groq", 429, "requests per day exceeded")
        monthly = app.provider_error("openrouter", 402, "monthly quota exceeded")
        service = app.provider_error("gemini", 503, "temporarily unavailable")
        self.assertTrue(auth.permanent)
        self.assertTrue(endpoint.permanent)
        self.assertEqual(rate.category, "quota_exhausted")
        self.assertGreater(rate.retry_at, app.datetime.now(app.timezone.utc))
        self.assertEqual(monthly.category, "credit_exhausted")
        self.assertGreater(monthly.retry_at, app.datetime.now(app.timezone.utc))
        self.assertEqual(service.category, "service_error")
        self.assertLess(service.retry_at, app.datetime.now(app.timezone.utc) + app.timedelta(minutes=2))

    def test_exhausted_free_models_pause_persistently_then_auto_resume_when_recovered(self):
        agent_id = self.create_agent(
            "Quota", provider="custom", model="quota-free", pricing_class="free",
            role="Software coding specialist",
        )
        second_id = self.create_agent(
            "Code", provider="custom", model="code-free", pricing_class="free",
            role="Software coding specialist",
        )
        run_id = "test-run-quota-pause"
        with app.connect_db() as conn:
            for profile_id, index in ((agent_id, 0), (second_id, 1)):
                conn.execute(
                    "UPDATE agents SET base_url=? WHERE id=?",
                    (f"https://quota-{index}.example/v1", profile_id),
                )
            conn.execute(
                "INSERT INTO runs (id,title,task,status,created,updated,agent_ids,mode,context,peer_review) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (run_id, "Quota pause", "Wait for software model quota", "queued", app.utc_now(), app.utc_now(),
                 "[]", "autonomous", "persisted task context", 0),
            )

        def exhausted(request, timeout=0):
            raise app.urllib.error.HTTPError(
                request.full_url, 429, "quota exhausted", {"Retry-After": "3600"},
                io.BytesIO(b'{"error":"daily quota exceeded"}'),
            )

        with patch.object(app, "discover_models", return_value=[]), patch.object(
            app.urllib.request, "urlopen", side_effect=exhausted
        ):
            app.run_task(run_id)
        with app.connect_db() as conn:
            row = conn.execute("SELECT status FROM runs WHERE id=?", (run_id,)).fetchone()
            health = conn.execute(
                "SELECT model,unavailable_until FROM model_health WHERE profile_id IN (?,?)",
                (agent_id, second_id),
            ).fetchall()
        self.assertEqual(row["status"], "waiting_for_models")
        self.assertTrue(any(event["kind"] == "quota_pause" for event in app.get_events(run_id)))
        self.assertEqual(len(health), 2)
        self.assertTrue(all(item["unavailable_until"] for item in health))
        with app.connect_db() as conn:
            conn.execute(
                "UPDATE model_health SET unavailable_until=? WHERE profile_id=? AND model='quota-free'",
                ((app.datetime.now(app.timezone.utc) - app.timedelta(seconds=1)).isoformat(), agent_id),
            )
        started = []
        with patch.object(app, "discover_models", return_value=[]), patch.object(
            app, "start_run", side_effect=lambda queued_id: started.append(queued_id)
        ):
            app.resume_waiting_runs()
        with app.connect_db() as conn:
            row = conn.execute("SELECT status FROM runs WHERE id=?", (run_id,)).fetchone()
        self.assertEqual(row["status"], "queued")
        self.assertEqual(started, [run_id])

    def test_auto_task_api_accepts_empty_agent_ids_and_routes_from_enabled_roster(self):
        self.create_agent(
            "Software agent", provider="custom", model="verified-free", pricing_class="free",
            role="Software coding engineer",
        )
        with patch.object(app, "start_run"):
            status, created = self.request("/api/tasks", "POST", {
                "task": "Implement a software API",
                "agent_ids": [],
                "mode": "autonomous",
                "context": "Keep this context",
                "peer_review": False,
            })
        self.assertEqual(status, 202)
        with app.connect_db() as conn:
            row = conn.execute("SELECT agent_ids,status FROM runs WHERE id=?", (created["id"],)).fetchone()
        self.assertEqual(json.loads(row["agent_ids"]), [])
        self.assertEqual(row["status"], "queued")

        def routed_response(agent, messages, *_args, **_kwargs):
            system = messages[0]["content"]
            if "project orchestrator" in system:
                content = "Plan: build the API."
            elif "quality reviewer" in system:
                content = "The API is ready."
            else:
                content = "Implement the API."
            return {
                "content": content,
                "provider": agent["provider"],
                "model": agent["model"],
                "pricing_class": "free",
            }

        with patch.object(app, "discover_models", return_value=[]), patch.object(
            app, "call_model_with_fallback", side_effect=routed_response
        ):
            app.run_task(created["id"])
        with app.connect_db() as conn:
            row = conn.execute("SELECT status,final FROM runs WHERE id=?", (created["id"],)).fetchone()
        self.assertEqual(row["status"], "completed")
        self.assertIn("ready", row["final"])

    def test_context_limit_retries_once_with_lower_output_and_preserves_messages(self):
        profile_id = self.create_agent("Context", provider="custom", model="context-free", pricing_class="free")
        with app.connect_db() as conn:
            profile = dict(conn.execute("SELECT * FROM agents WHERE id=?", (profile_id,)).fetchone())
            conn.execute("UPDATE agents SET base_url='https://context.example/v1' WHERE id=?", (profile_id,))
            profile["base_url"] = "https://context.example/v1"
        calls = []

        def fake_provider(request, timeout=0):
            body = json.loads(request.data.decode("utf-8"))
            calls.append(body)
            if len(calls) == 1:
                raise app.urllib.error.HTTPError(
                    request.full_url, 400, "bad request", {}, io.BytesIO(b'{"error":"maximum context length exceeded"}')
                )
            return FakeResponse({"model": "context-free", "choices": [{"message": {"content": "recovered"}}]})

        with patch.object(app.urllib.request, "urlopen", side_effect=fake_provider):
            result = app.call_model_with_fallback(profile, [{"role": "user", "content": "same context"}], None, max_completion_tokens=1000)
        self.assertEqual(result["content"], "recovered")
        self.assertEqual([body["max_tokens"] for body in calls], [1000, 500])
        self.assertIn("same context", calls[1]["messages"][0]["content"] + calls[1]["messages"][-1]["content"])

    def test_cross_origin_and_unapproved_host_requests_are_rejected(self):
        request = Request(self.base + "/api/health", headers={"Origin": "http://attacker.example"})
        with self.assertRaises(Exception) as caught:
            urlopen(request, timeout=5)
        self.assertIn("403", str(caught.exception))
        request = Request(self.base + "/api/health", headers={"Host": "attacker.example"})
        with self.assertRaises(Exception) as caught:
            urlopen(request, timeout=5)
        self.assertIn("403", str(caught.exception))

    def test_custom_provider_requires_valid_base_url(self):
        request = Request(self.base + "/api/agents", data=json.dumps({
            "name": "Custom", "provider": "custom", "model": "test-model", "api_key": "x"
        }).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(Exception) as caught:
            urlopen(request, timeout=5)
        self.assertIn("400", str(caught.exception))

    def test_autonomous_run_has_plan_contributions_peer_reviews_and_final(self):
        agent_a = self.create_agent("Agent A", pricing_class="free")
        agent_b = self.create_agent("Agent B", pricing_class="free")
        run_id = "test-run-autonomous"
        with app.connect_db() as conn:
            conn.execute(
                "INSERT INTO runs (id,title,task,status,created,updated,agent_ids,mode,context,peer_review) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (run_id, "Test objective", "Test multi-agent workflow", "queued", app.utc_now(), app.utc_now(),
                 json.dumps([agent_a, agent_b]), "autonomous", "", 1),
            )

        def model_response(agent, messages, **_kwargs):
            system = messages[0]["content"]
            if "rigorous project orchestrator" in system:
                return "Plan: inspect, implement, verify."
            if "rigorous peer reviewer" in system:
                return f"Peer review from {agent['name']}: checked the other contribution."
            if "demanding quality reviewer" in system:
                return "Final: consolidated result, limitations and tests."
            return f"Contribution from {agent['name']}."

        def routed_response(agent, messages, *_args, **kwargs):
            return {"content": model_response(agent, messages, **kwargs), "provider": agent["provider"], "model": agent["model"], "pricing_class": "free"}

        with patch.object(app, "call_model_with_fallback", side_effect=routed_response):
            app.run_task(run_id)
        with app.connect_db() as conn:
            run = conn.execute("SELECT status,final FROM runs WHERE id=?", (run_id,)).fetchone()
        self.assertEqual(run["status"], "completed")
        self.assertIn("consolidated result", run["final"])
        self.assertEqual(len(app.get_events(run_id, "plan")), 1)
        self.assertEqual(len(app.get_events(run_id, "contribution")), 2)
        self.assertEqual(len(app.get_events(run_id, "peer_review")), 2)
        self.assertEqual(len(app.get_events(run_id, "final")), 1)

    def test_supervised_mode_waits_for_plan_approval(self):
        agent_id = self.create_agent("Supervisor", pricing_class="free", role="Project planning engineer")
        run_id = "test-run-supervised"
        with app.connect_db() as conn:
            conn.execute(
                "INSERT INTO runs (id,title,task,status,created,updated,agent_ids,mode,context,peer_review) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (run_id, "Supervised task", "Wait for plan approval", "queued", app.utc_now(), app.utc_now(),
                 json.dumps([agent_id]), "supervised", "", 1),
            )
        with patch.object(app, "call_model_with_fallback", return_value={"content": "Plan ready for review.", "provider": "openai", "model": "gpt-6-luna", "pricing_class": "free"}):
            app.run_task(run_id)
        with app.connect_db() as conn:
            row = conn.execute("SELECT status,approval_stage FROM runs WHERE id=?", (run_id,)).fetchone()
        self.assertEqual(row["status"], "awaiting_approval")
        self.assertEqual(row["approval_stage"], "plan")
        started = []
        with patch.object(app, "start_run", side_effect=lambda rid: started.append(rid)):
            status, response = self.request(f"/api/runs/{run_id}/approve", "POST", {})
        self.assertEqual(status, 200)
        self.assertTrue(response["ok"])
        self.assertEqual(started, [run_id])
        with app.connect_db() as conn:
            row = conn.execute("SELECT status,approval_stage FROM runs WHERE id=?", (run_id,)).fetchone()
        self.assertEqual(row["status"], "queued")
        self.assertEqual(row["approval_stage"], "approved_plan")

    def test_approval_waiting_run_can_be_cancelled(self):
        run_id = "test-run-cancel"
        with app.connect_db() as conn:
            conn.execute(
                "INSERT INTO runs (id,title,task,status,created,updated,approval_stage) VALUES(?,?,?,?,?,?,?)",
                (run_id, "Waiting", "Cancel this", "awaiting_approval", app.utc_now(), app.utc_now(), "plan"),
            )
        status, payload = self.request(f"/api/runs/{run_id}/cancel", "POST", {})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        with app.connect_db() as conn:
            row = conn.execute("SELECT status,cancel_requested FROM runs WHERE id=?", (run_id,)).fetchone()
        self.assertEqual(row["status"], "cancelled")
        self.assertEqual(row["cancel_requested"], 1)

    def test_legacy_plaintext_credentials_are_migrated(self):
        legacy_path = Path(TEST_HOME.name) / "legacy.db"
        conn = sqlite3.connect(legacy_path)
        conn.execute("CREATE TABLE agents (id TEXT PRIMARY KEY,name TEXT,provider TEXT,model TEXT,base_url TEXT,api_key TEXT,role TEXT,enabled INTEGER,created TEXT)")
        conn.execute("INSERT INTO agents VALUES(?,?,?,?,?,?,?,?,?)", ("legacy-agent", "Legacy", "openai", "gpt-test", "", "old-plaintext-secret", "Test", 1, app.utc_now()))
        conn.commit()
        conn.close()
        previous_path = app.DB_PATH
        try:
            app.DB_PATH = legacy_path
            app.init_db()
            with app.connect_db() as migrated:
                row = migrated.execute("SELECT api_key,api_key_enc FROM agents WHERE id='legacy-agent'").fetchone()
            self.assertEqual(row["api_key"], "")
            self.assertEqual(app.decrypt_secret(row["api_key_enc"]), "old-plaintext-secret")
        finally:
            app.DB_PATH = previous_path
            app.init_db()

    def test_recovery_requeues_interrupted_run_without_losing_completed_stages(self):
        run_id = "test-run-recover"
        with app.connect_db() as conn:
            conn.execute(
                "INSERT INTO runs (id,title,task,status,created,updated,agent_ids,mode,context,peer_review) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (run_id, "Interrupted", "Resume task", "running", app.utc_now(), app.utc_now(), "[]", "autonomous", "", 0),
            )
        started = []
        with patch.object(app, "start_run", side_effect=lambda rid: started.append(rid)):
            app.recover_runs()
        with app.connect_db() as conn:
            row = conn.execute("SELECT status,resume_count FROM runs WHERE id=?", (run_id,)).fetchone()
        self.assertEqual(row["status"], "queued")
        self.assertEqual(row["resume_count"], 1)
        self.assertEqual(started, [run_id])
        self.assertTrue(any("Recovering" in e["content"] for e in app.get_events(run_id, "status")))

    def test_malformed_json_is_rejected(self):
        request = Request(self.base + "/api/agents", data=b"{bad", headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(Exception) as caught:
            urlopen(request, timeout=5)
        self.assertIn("400", str(caught.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)

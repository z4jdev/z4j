"""Sentry integration tests.

Pin the load-bearing pieces of the v1.6 optional Sentry surface:

- ``init_sentry`` is a no-op when ``Z4J_SENTRY_DSN`` is unset, even
  on a process where ``sentry-sdk`` is importable. This guarantees
  the brain never opens an outbound connection to a Sentry instance
  the operator did not opt in to.
- ``init_sentry`` is idempotent. A double-call (e.g. a test rig that
  re-runs ``create_app`` in the same process) does not double-register
  integrations or send a duplicate first event.
- ``scrub_event`` strips every credential surface the brain knows
  about before the SDK ships the event. The tests run without
  ``sentry-sdk`` installed because the scrubber is a pure function.
- Settings validation rejects out-of-range sample rates so a typo
  in ``Z4J_SENTRY_TRACES_SAMPLE_RATE`` is caught at startup.
- Transaction events are scrubbed too, and an outbound webhook URL the
  dispatcher pinned to its resolved IP is still recognised by its
  path. The real-SDK variant skips when ``sentry-sdk`` is not installed.
"""

from __future__ import annotations

import logging
import os
import secrets
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI, Request
from pydantic import SecretStr, ValidationError
from z4j_brain.domain.notifications import channels
from z4j_brain.observability import sentry as sentry_mod
from z4j_brain.observability.sentry import (
    _REDACTED,
    _SENSITIVE_HEADERS,
    _SENSITIVE_QUERY_KEYS,
    _reset_for_tests,
    init_sentry,
    scrub_event,
)
from z4j_brain.settings import Settings

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def _base_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Minimum env to construct a valid Settings instance.

    Anchors the unit tests to a deterministic configuration so a
    missing-DSN test is not accidentally also a missing-secret test.
    """
    monkeypatch.setenv("Z4J_DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.setenv("Z4J_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("Z4J_SESSION_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("Z4J_ENVIRONMENT", "dev")
    # Make sure no host-env override leaks into the test.
    monkeypatch.delenv("Z4J_SENTRY_DSN", raising=False)
    monkeypatch.delenv("Z4J_SENTRY_ENVIRONMENT", raising=False)
    monkeypatch.delenv("Z4J_SENTRY_TRACES_SAMPLE_RATE", raising=False)
    monkeypatch.delenv("Z4J_SENTRY_PROFILES_SAMPLE_RATE", raising=False)
    monkeypatch.delenv("Z4J_SENTRY_SEND_DEFAULT_PII", raising=False)


class TestSentrySettings:
    def test_defaults_off(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _base_env(monkeypatch)
        s = Settings()  # type: ignore[call-arg]
        assert s.sentry_dsn is None
        assert s.sentry_environment is None
        assert s.sentry_traces_sample_rate == 0.0
        assert s.sentry_profiles_sample_rate == 0.0
        assert s.sentry_send_default_pii is False

    def test_dsn_is_secretstr(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """DSNs can contain a project-bound public key + an instance
        URL; treating them as a SecretStr keeps them out of Pydantic's
        ValidationError reproduction and any startup log line that
        echoes the settings dict."""
        _base_env(monkeypatch)
        monkeypatch.setenv("Z4J_SENTRY_DSN", "https://abc@sentry.example.com/42")
        s = Settings()  # type: ignore[call-arg]
        assert isinstance(s.sentry_dsn, SecretStr)
        assert s.sentry_dsn.get_secret_value() == "https://abc@sentry.example.com/42"
        # Default str() must NOT leak the value.
        assert "abc" not in str(s.sentry_dsn)
        assert "abc" not in repr(s.sentry_dsn)

    @pytest.mark.parametrize("rate", ["-0.1", "1.01", "2.0", "999"])
    def test_traces_sample_rate_out_of_range_rejected(
        self,
        monkeypatch: pytest.MonkeyPatch,
        rate: str,
    ) -> None:
        _base_env(monkeypatch)
        monkeypatch.setenv("Z4J_SENTRY_TRACES_SAMPLE_RATE", rate)
        with pytest.raises(ValidationError):
            Settings()  # type: ignore[call-arg]

    @pytest.mark.parametrize("rate", ["0.0", "0.05", "0.5", "1.0"])
    def test_traces_sample_rate_in_range_accepted(
        self,
        monkeypatch: pytest.MonkeyPatch,
        rate: str,
    ) -> None:
        _base_env(monkeypatch)
        monkeypatch.setenv("Z4J_SENTRY_TRACES_SAMPLE_RATE", rate)
        s = Settings()  # type: ignore[call-arg]
        assert s.sentry_traces_sample_rate == float(rate)

    @pytest.mark.parametrize("rate", ["-0.001", "1.5"])
    def test_profiles_sample_rate_out_of_range_rejected(
        self,
        monkeypatch: pytest.MonkeyPatch,
        rate: str,
    ) -> None:
        _base_env(monkeypatch)
        monkeypatch.setenv("Z4J_SENTRY_PROFILES_SAMPLE_RATE", rate)
        with pytest.raises(ValidationError):
            Settings()  # type: ignore[call-arg]


# ---------------------------------------------------------------------------
# init_sentry
# ---------------------------------------------------------------------------


class _FakeSentrySDK:
    """Stand-in for the real ``sentry_sdk`` module so the init path
    can be exercised offline. Records the kwargs ``init`` received."""

    def __init__(self) -> None:
        self.init_calls: list[dict[str, Any]] = []

    def init(self, **kwargs: Any) -> None:
        self.init_calls.append(kwargs)


@pytest.fixture(autouse=True)
def _reset_sentry_module() -> Any:
    """Each test starts with the global ``_initialised`` flag reset."""
    _reset_for_tests()
    yield
    _reset_for_tests()


class TestInitSentry:
    def test_no_dsn_returns_false(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _base_env(monkeypatch)
        s = Settings()  # type: ignore[call-arg]
        # Even if sentry_sdk IS installed in the test env, no DSN -> no init.
        fake = _FakeSentrySDK()
        monkeypatch.setitem(sys.modules, "sentry_sdk", fake)  # type: ignore[arg-type]
        assert init_sentry(s) is False
        assert fake.init_calls == []

    def test_empty_dsn_returns_false(self) -> None:
        s = SimpleNamespace(sentry_dsn=SecretStr(""))
        assert init_sentry(s) is False

    def test_whitespace_dsn_returns_false(self) -> None:
        s = SimpleNamespace(sentry_dsn=SecretStr("   \t  "))
        assert init_sentry(s) is False

    def test_with_dsn_calls_sdk_init_with_scrubber(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fake = _FakeSentrySDK()
        monkeypatch.setitem(sys.modules, "sentry_sdk", fake)  # type: ignore[arg-type]
        s = SimpleNamespace(
            sentry_dsn=SecretStr("https://abc@sentry.example.com/42"),
            sentry_environment="staging-eu",
            sentry_traces_sample_rate=0.1,
            sentry_profiles_sample_rate=0.05,
            sentry_send_default_pii=False,
            environment="production",
        )
        assert init_sentry(s) is True
        assert len(fake.init_calls) == 1
        kwargs = fake.init_calls[0]
        assert kwargs["dsn"] == "https://abc@sentry.example.com/42"
        # sentry_environment overrides settings.environment.
        assert kwargs["environment"] == "staging-eu"
        assert kwargs["traces_sample_rate"] == 0.1
        assert kwargs["profiles_sample_rate"] == 0.05
        assert kwargs["send_default_pii"] is False
        # The scrubber must be wired or the brain leaks credentials.
        assert kwargs["before_send"] is scrub_event

    def test_scrubber_also_registered_for_transactions(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The SDK never calls ``before_send`` for a transaction, so a
        traced request would ship its headers and span URLs unscrubbed
        unless the scrubber is registered for transactions too."""
        fake = _FakeSentrySDK()
        monkeypatch.setitem(sys.modules, "sentry_sdk", fake)  # type: ignore[arg-type]
        s = SimpleNamespace(
            sentry_dsn=SecretStr("https://abc@sentry.example.com/42"),
            sentry_environment=None,
            sentry_traces_sample_rate=0.1,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=True,
            environment="production",
        )
        assert init_sentry(s) is True
        kwargs = fake.init_calls[0]
        assert kwargs.get("before_send_transaction") is scrub_event
        assert kwargs["before_send"] is scrub_event

    def test_environment_falls_back_to_settings_environment(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fake = _FakeSentrySDK()
        monkeypatch.setitem(sys.modules, "sentry_sdk", fake)  # type: ignore[arg-type]
        s = SimpleNamespace(
            sentry_dsn=SecretStr("https://abc@sentry.example.com/42"),
            sentry_environment=None,
            sentry_traces_sample_rate=0.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=False,
            environment="production",
        )
        assert init_sentry(s) is True
        assert fake.init_calls[0]["environment"] == "production"

    def test_init_is_idempotent(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fake = _FakeSentrySDK()
        monkeypatch.setitem(sys.modules, "sentry_sdk", fake)  # type: ignore[arg-type]
        s = SimpleNamespace(
            sentry_dsn=SecretStr("https://abc@sentry.example.com/42"),
            sentry_environment=None,
            sentry_traces_sample_rate=0.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=False,
            environment="dev",
        )
        assert init_sentry(s) is True
        # Second call must return True (already initialised) but must
        # NOT call sentry_sdk.init again. Re-registering integrations
        # is what doubles event volume in long-lived test rigs.
        assert init_sentry(s) is True
        assert len(fake.init_calls) == 1

    def test_sdk_init_failure_is_swallowed(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A broken DSN / a misversioned SDK must NOT crash boot."""

        class _BrokenSDK:
            def init(self, **_: Any) -> None:
                raise RuntimeError("simulated SDK explosion")

        monkeypatch.setitem(sys.modules, "sentry_sdk", _BrokenSDK())  # type: ignore[arg-type]
        s = SimpleNamespace(
            sentry_dsn=SecretStr("https://abc@sentry.example.com/42"),
            sentry_environment=None,
            sentry_traces_sample_rate=0.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=False,
            environment="dev",
        )
        assert init_sentry(s) is False

    def test_missing_sdk_returns_false(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Operator set the DSN but did not `pip install z4j[sentry]`.
        Init logs a warning and returns False; the brain keeps running."""
        # Hide the real (or fake) sentry_sdk so the import fails.
        monkeypatch.setitem(sys.modules, "sentry_sdk", None)  # type: ignore[arg-type]
        s = SimpleNamespace(
            sentry_dsn=SecretStr("https://abc@sentry.example.com/42"),
            sentry_environment=None,
            sentry_traces_sample_rate=0.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=False,
            environment="dev",
        )
        assert init_sentry(s) is False


# ---------------------------------------------------------------------------
# scrub_event
# ---------------------------------------------------------------------------


class TestScrubHeaders:
    def test_dict_form_authorization_redacted(self) -> None:
        event = {
            "request": {
                "headers": {
                    "Authorization": "Bearer secrettoken",
                    "X-Request-Id": "keep-me",
                },
            },
        }
        out = scrub_event(event)
        assert out["request"]["headers"]["Authorization"] == _REDACTED
        assert out["request"]["headers"]["X-Request-Id"] == "keep-me"

    @pytest.mark.parametrize("header", sorted(_SENSITIVE_HEADERS))
    def test_every_sensitive_header_is_redacted(self, header: str) -> None:
        event = {
            "request": {
                "headers": {header: "secret"},
            },
        }
        out = scrub_event(event)
        assert out["request"]["headers"][header] == _REDACTED

    def test_case_insensitive_header_match(self) -> None:
        event = {
            "request": {
                "headers": {
                    "AUTHORIZATION": "Bearer x",
                    "Cookie": "session=y",
                    "x-Z4J-signature": "sha256=z",
                },
            },
        }
        out = scrub_event(event)
        h = out["request"]["headers"]
        assert h["AUTHORIZATION"] == _REDACTED
        assert h["Cookie"] == _REDACTED
        assert h["x-Z4J-signature"] == _REDACTED

    def test_list_form_pairs_redacted(self) -> None:
        event = {
            "request": {
                "headers": [
                    ["Authorization", "Bearer x"],
                    ["X-Request-Id", "rid-1"],
                ],
            },
        }
        out = scrub_event(event)
        assert out["request"]["headers"][0] == ["Authorization", _REDACTED]
        assert out["request"]["headers"][1] == ["X-Request-Id", "rid-1"]


class TestScrubQueryString:
    def test_token_value_redacted_key_preserved(self) -> None:
        event = {"request": {"query_string": "token=secret&page=2"}}
        out = scrub_event(event)
        qs = out["request"]["query_string"]
        assert "token=" in qs and "secret" not in qs
        assert "page=2" in qs

    @pytest.mark.parametrize("key", sorted(_SENSITIVE_QUERY_KEYS))
    def test_every_sensitive_query_key_value_redacted(self, key: str) -> None:
        """Distinct sentinel so a key whose name happens to equal the
        secret-value placeholder (e.g. ``secret``) does not mask a
        regression where the value escapes redaction."""
        sentinel = "PLAINTEXTLEAKVALUE"
        event = {"request": {"query_string": f"{key}={sentinel}&ok=keep"}}
        out = scrub_event(event)
        assert sentinel not in out["request"]["query_string"]
        assert "ok=keep" in out["request"]["query_string"]

    def test_case_insensitive_query_key_match(self) -> None:
        event = {"request": {"query_string": "Token=abc&API_KEY=def&Page=2"}}
        out = scrub_event(event)
        qs = out["request"]["query_string"]
        assert "abc" not in qs
        assert "def" not in qs
        assert "Page=2" in qs

    def test_list_form_query_string(self) -> None:
        event = {
            "request": {
                "query_string": [["token", "abc"], ["page", "2"]],
            },
        }
        out = scrub_event(event)
        assert out["request"]["query_string"][0] == ("token", _REDACTED)
        assert out["request"]["query_string"][1] == ("page", "2")

    def test_malformed_query_string_returned_unchanged(self) -> None:
        # parse_qsl handles all sorts of weird input; what we
        # actually care about is that the function never raises.
        event = {"request": {"query_string": ""}}
        out = scrub_event(event)
        assert out["request"]["query_string"] == ""


class TestScrubCookies:
    def test_cookies_block_redacted_wholesale(self) -> None:
        event = {
            "request": {
                "cookies": {"session": "abc", "any": "value"},
            },
        }
        out = scrub_event(event)
        assert out["request"]["cookies"] == _REDACTED

    def test_cookies_string_form_also_redacted(self) -> None:
        event = {
            "request": {
                "cookies": "session=abc; csrf=def",
            },
        }
        out = scrub_event(event)
        assert out["request"]["cookies"] == _REDACTED


class TestScrubUrl:
    def test_url_query_redacted_path_kept(self) -> None:
        event = {
            "request": {
                "url": "https://brain.example.com/api/v1/projects?token=abc&page=2",
            },
        }
        out = scrub_event(event)
        url = out["request"]["url"]
        assert "abc" not in url
        assert url.startswith("https://brain.example.com/api/v1/projects?")
        assert "page=2" in url

    def test_url_without_query_unchanged(self) -> None:
        event = {"request": {"url": "https://brain.example.com/api/v1/projects"}}
        out = scrub_event(event)
        assert out["request"]["url"] == "https://brain.example.com/api/v1/projects"


class TestScrubBody:
    def test_request_data_redacted_wholesale(self) -> None:
        """Webhook payloads can carry workflow tokens; we strip the
        whole body rather than try to walk arbitrary JSON shapes."""
        event = {
            "request": {
                "data": {"webhook_url": "https://hooks.slack.com/x/y/z"},
            },
        }
        out = scrub_event(event)
        assert out["request"]["data"] == _REDACTED

    def test_request_data_redacted_even_when_string(self) -> None:
        event = {"request": {"data": "raw=secretpayload"}}
        out = scrub_event(event)
        assert out["request"]["data"] == _REDACTED


class TestScrubBreadcrumbs:
    def test_outbound_http_url_in_breadcrumb_scrubbed(self) -> None:
        event = {
            "breadcrumbs": {
                "values": [
                    {
                        "category": "httplib",
                        "data": {
                            "url": "https://api.example.com/v1?token=abc&q=ok",
                        },
                    },
                ],
            },
        }
        out = scrub_event(event)
        bc = out["breadcrumbs"]["values"][0]["data"]
        assert "abc" not in bc["url"]
        assert "q=ok" in bc["url"]

    def test_breadcrumb_data_keys_redacted(self) -> None:
        event = {
            "breadcrumbs": {
                "values": [
                    {
                        "data": {
                            "api_key": "leaky",
                            "request_id": "keep",
                        },
                    },
                ],
            },
        }
        out = scrub_event(event)
        d = out["breadcrumbs"]["values"][0]["data"]
        assert d["api_key"] == _REDACTED
        assert d["request_id"] == "keep"


class TestScrubExtra:
    def test_password_key_value_redacted(self) -> None:
        event = {"extra": {"password": "p", "username": "u"}}
        out = scrub_event(event)
        assert out["extra"]["password"] == _REDACTED
        assert out["extra"]["username"] == "u"

    @pytest.mark.parametrize(
        "key",
        [
            "smtp_password",
            "bot_token",
            "api_key",
            "API-Key",
            "X-Auth",
            "mfa_secret",
            "recovery_code",
            "webhook_url",
            "integration_key",
            "private_key",
            "Z4J_SECRET",
        ],
    )
    def test_sensitive_key_value_patterns(self, key: str) -> None:
        event = {"extra": {key: "leak", "harmless": "keep"}}
        out = scrub_event(event)
        assert out["extra"][key] == _REDACTED
        assert out["extra"]["harmless"] == "keep"

    def test_nested_dict_walked(self) -> None:
        event = {
            "extra": {
                "config": {
                    "smtp_pass": "p",
                    "smtp_host": "h",
                },
            },
        }
        out = scrub_event(event)
        assert out["extra"]["config"]["smtp_pass"] == _REDACTED
        assert out["extra"]["config"]["smtp_host"] == "h"

    def test_list_of_dicts_walked(self) -> None:
        event = {
            "extra": {
                "channels": [
                    {"name": "ops", "bot_token": "1:2"},
                    {"name": "alerts", "bot_token": "3:4"},
                ],
            },
        }
        out = scrub_event(event)
        items = out["extra"]["channels"]
        assert items[0]["name"] == "ops"
        assert items[0]["bot_token"] == _REDACTED
        assert items[1]["bot_token"] == _REDACTED


class TestScrubEventNoMutationOnHarmlessEvent:
    def test_event_without_sensitive_surface_round_trips(self) -> None:
        event = {
            "exception": {"values": [{"type": "ValueError", "value": "oops"}]},
            "transaction": "POST /api/v1/projects/{slug}/commands",
            "tags": {"agent_id": "abc-123", "environment": "production"},
        }
        out = scrub_event(event)
        # No sensitive keys -> structurally unchanged.
        assert out["transaction"] == "POST /api/v1/projects/{slug}/commands"
        assert out["tags"]["agent_id"] == "abc-123"
        assert out["tags"]["environment"] == "production"

    def test_hint_argument_ignored(self) -> None:
        """The SDK contract passes a ``hint`` dict; we accept and
        ignore it. A test asserts the signature so a future refactor
        that drops the parameter is caught here, not by an SDK
        runtime TypeError."""
        event = {"request": {"headers": {"Authorization": "Bearer x"}}}
        out = scrub_event(event, hint={"exc_info": (None, None, None)})
        assert out["request"]["headers"]["Authorization"] == _REDACTED


class TestScrubRequestEnv:
    """Audit H2: CGI-style env vars carry credentials. Strip them."""

    def test_http_authorization_in_env_redacted(self) -> None:
        event = {
            "request": {
                "env": {
                    "HTTP_AUTHORIZATION": "Bearer leak",
                    "HTTP_USER_AGENT": "keep",
                    "REQUEST_METHOD": "POST",
                },
            },
        }
        out = scrub_event(event)
        assert out["request"]["env"]["HTTP_AUTHORIZATION"] == _REDACTED
        assert out["request"]["env"]["HTTP_USER_AGENT"] == "keep"
        assert out["request"]["env"]["REQUEST_METHOD"] == "POST"

    @pytest.mark.parametrize(
        "key",
        [
            "HTTP_COOKIE",
            "HTTP_X_API_KEY",
            "HTTP_X_AUTH_TOKEN",
            "HTTP_X_Z4J_SIGNATURE",
            "HTTP_X_Z4J_API_KEY",
            "HTTP_X_CSRF_TOKEN",
        ],
    )
    def test_every_sensitive_http_env_key_redacted(self, key: str) -> None:
        event = {"request": {"env": {key: "leak"}}}
        out = scrub_event(event)
        assert out["request"]["env"][key] == _REDACTED

    def test_custom_env_with_credential_pattern_redacted(self) -> None:
        """A middleware that drops DATABASE_PASSWORD or Z4J_SECRET
        into env still has its value scrubbed via the value-key
        pattern matcher."""
        event = {
            "request": {
                "env": {
                    "DATABASE_PASSWORD": "p",
                    "Z4J_SECRET": "s",
                    "HTTP_HOST": "keep",
                },
            },
        }
        out = scrub_event(event)
        assert out["request"]["env"]["DATABASE_PASSWORD"] == _REDACTED
        assert out["request"]["env"]["Z4J_SECRET"] == _REDACTED
        assert out["request"]["env"]["HTTP_HOST"] == "keep"


class TestScrubUserBlock:
    """Audit H3: even when send_default_pii is True, credential-
    adjacent fields like email/username/ip should not ship."""

    def test_email_redacted(self) -> None:
        event = {"user": {"email": "u@example.com", "id": "uuid"}}
        out = scrub_event(event)
        assert out["user"]["email"] == _REDACTED
        # ID preserved for issue grouping.
        assert out["user"]["id"] == "uuid"

    def test_username_redacted(self) -> None:
        event = {"user": {"username": "alice", "id": "uuid"}}
        out = scrub_event(event)
        assert out["user"]["username"] == _REDACTED

    def test_ip_address_redacted(self) -> None:
        event = {"user": {"ip_address": "192.0.2.10", "id": "uuid"}}
        out = scrub_event(event)
        assert out["user"]["ip_address"] == _REDACTED

    def test_user_without_pii_unchanged(self) -> None:
        event = {"user": {"id": "uuid"}}
        out = scrub_event(event)
        assert out["user"] == {"id": "uuid"}


class TestScrubLogentry:
    """Audit H4: logger.exception messages can carry tokens."""

    def test_message_url_query_scrubbed(self) -> None:
        event = {
            "logentry": {
                "message": "called https://api.example/v1?token=abc&q=x",
            },
        }
        out = scrub_event(event)
        msg = out["logentry"]["message"]
        assert "abc" not in msg
        assert "q=x" in msg

    def test_formatted_url_query_scrubbed(self) -> None:
        event = {
            "logentry": {
                "formatted": "request to https://api/v1?api_key=leak",
            },
        }
        out = scrub_event(event)
        assert "leak" not in out["logentry"]["formatted"]

    def test_params_dict_key_redacted(self) -> None:
        event = {
            "logentry": {
                "params": {"api_key": "leak", "request_id": "keep"},
            },
        }
        out = scrub_event(event)
        assert out["logentry"]["params"]["api_key"] == _REDACTED
        assert out["logentry"]["params"]["request_id"] == "keep"

    def test_params_list_redacted_wholesale(self) -> None:
        """Positional params are %s slots; we cannot identify which
        is a credential so strip all."""
        event = {"logentry": {"params": ["token=abc", "keep"]}}
        out = scrub_event(event)
        assert out["logentry"]["params"] == [_REDACTED, _REDACTED]

    def test_top_level_message_scrubbed(self) -> None:
        event = {"message": "POST https://x/y?password=p succeeded"}
        out = scrub_event(event)
        assert "password=p" not in out["message"]


class TestScrubSqlValues:
    """A failed statement's error text quotes the values bound to it. The
    texts are the ones SQLAlchemy, sqlite3 and asyncpg produce."""

    SQLITE = (
        "(sqlite3.IntegrityError) UNIQUE constraint failed: users.email\n"
        "[SQL: INSERT INTO users (email, note) VALUES (?, ?)]\n"
        "[parameters: ('alice@example.com', 'a secret note')]\n"
        "(Background on this error at: https://sqlalche.me/e/20/gkpj)"
    )
    ASYNCPG = (
        "(sqlalchemy.dialects.postgresql.asyncpg.IntegrityError) <class "
        "'asyncpg.exceptions.UniqueViolationError'>: duplicate key value violates "
        'unique constraint "users_email_key"\n'
        "DETAIL:  Key (email)=(alice@example.com) already exists.\n"
        "[SQL: INSERT INTO users (email, note) VALUES ($1::VARCHAR, $2::VARCHAR)]\n"
        "[parameters: ('alice@example.com', 'a secret note')]\n"
        "(Background on this error at: https://sqlalche.me/e/20/gkpj)"
    )

    @pytest.mark.parametrize("text", [SQLITE, ASYNCPG], ids=["sqlite", "asyncpg"])
    def test_exception_value_loses_bound_values(self, text: str) -> None:
        out = scrub_event({"exception": {"values": [{"type": "IntegrityError", "value": text}]}})
        value = out["exception"]["values"][0]["value"]
        assert "alice" not in value
        assert "secret note" not in value
        assert "constraint" in value

    def test_driver_detail_alone_loses_the_key(self) -> None:
        """The chained asyncpg exception carries only its own message."""
        text = (
            'duplicate key value violates unique constraint "users_email_key"\n'
            "DETAIL:  Key (email)=(alice@example.com) already exists."
        )
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        value = out["exception"]["values"][0]["value"]
        assert "alice" not in value
        assert value.startswith("duplicate key value violates")

    @pytest.mark.parametrize(
        "text",
        [
            "Key (email)=(alice@example.com) already exists.",
            'Key (owner_email)=(alice@example.com) is not present in table "users".',
            "Failing row contains (alice@example.com, 9).",
        ],
        ids=["unique", "foreign-key", "check"],
    )
    def test_the_asyncpg_adapter_value_is_the_detail_alone(self, text: str) -> None:
        """SQLAlchemy's asyncpg adapter exception carries PostgreSQL's detail
        as its whole value, with no ``DETAIL:`` before it."""
        out = scrub_event(
            {
                "exception": {
                    "values": [
                        {
                            "module": "sqlalchemy.dialects.postgresql.asyncpg",
                            "type": "AsyncAdapt_asyncpg_dbapi.UniqueViolationError",
                            "value": text,
                        }
                    ]
                }
            }
        )
        assert "alice" not in out["exception"]["values"][0]["value"]

    def test_an_executemany_value_the_driver_could_not_encode(self) -> None:
        text = (
            "invalid input for query argument $1 in element #3 of executemany() "
            "sequence: 'alice@example.com' (an int is required)"
        )
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        assert "alice" not in out["exception"]["values"][0]["value"]

    def test_a_removed_value_keeps_the_query_boundary(self) -> None:
        """A value holding ``?`` and a fake ``HINT:`` line: nothing after the
        value is left for the URL passes to split differently."""
        text = "DETAIL:  Key (note)=(prefix?x=1\nHINT: x&token=private-value) already exists."
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        assert "private-value" not in out["exception"]["values"][0]["value"]

    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            (
                "DETAIL: Key (note)=(#?\nHINT: https://hooks.slack.com/services/T0/B0/hook-tok)"
                " already exists.",
                "hook-tok",
            ),
            (
                "DETAIL: Key (note)=(?x=1#\nHINT: access_token=private-value) already exists.",
                "private-value",
            ),
            (
                "DETAIL:  Key (cb)=(https://a/?s=1#f) already exists.\n"
                "[SQL: SELECT 1] https://hooks.slack.com/services/T0/B0/hook-tok",
                "hook-tok",
            ),
            (
                "DETAIL:  Key (ch)=(#alerts) already exists.\n"
                "[SQL: SELECT ?] https://hooks.slack.com/services/T0/B0/hook-tok",
                "hook-tok",
            ),
            (
                "DETAIL:  Key (n)=(?token=a\nHINT: private-value) already exists.",
                "private-value",
            ),
            (
                "x\n[parameters: ('?x=1&to\nken=private-value')]",
                "private-value",
            ),
            (
                "https://example.test\nDETAIL: Key (note)=(?x=1\nHINT: x&token=private-value)"
                " already exists.",
                "private-value",
            ),
            (
                "DETAIL: Key (callback)=(https://hooks.slack.com/services/T0/B0/hook"
                "#code=%73ecret&x=1) already exists.",
                "%73ecret",
            ),
            (
                "request failed https://hooks.slack.com/services/T0/B0/\nhook-tok\n"
                "DETAIL:  Key (note)=(?x=1) already exists.",
                "hook-tok",
            ),
            ('Key ("contact\nemail")=(alice@example.com) already exists.', "alice"),
            ("insert failed: Key (email)=(alice@example.com) already exists.", "alice"),
        ],
        ids=[
            "fragment-then-query",
            "query-then-fragment",
            "query-and-fragment-in-value",
            "fragment-alone-in-value",
            "sensitive-key-in-value",
            "key-split-by-a-line",
            "url-before-the-detail",
            "fragment-value-like-a-key",
            "url-joined-across-lines",
            "newline-in-a-column-name",
            "detail-quoted-mid-line",
        ],
    )
    def test_what_follows_a_value_goes_with_it(self, text: str, secret: str) -> None:
        """Text after a removed value would be split differently by the URL
        passes, so it goes too: whatever they took out of it stays out."""
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        assert secret not in out["exception"]["values"][0]["value"]

    def test_text_before_the_value_is_left_alone(self) -> None:
        text = (
            'duplicate key value violates unique constraint "users_email_key"\n'
            "DETAIL:  Key (email)=(alice@example.com) already exists.\n"
            "[SQL: INSERT INTO users (email) VALUES ($1::VARCHAR)]"
        )
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        assert out["exception"]["values"][0]["value"] == (
            'duplicate key value violates unique constraint "users_email_key"\n'
            "DETAIL: [REDACTED by z4j]"
        )

    def test_detail_inside_a_url_does_not_start_a_removal(self) -> None:
        """``DETAIL:`` in a URL's credentials is not a driver's detail line: the
        webhook URL is still recognised and its credentials and path go."""
        text = "request failed https://alice:privateDETAIL:@hooks.slack.com/services/T0/B0/hook-tok"
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        value = out["exception"]["values"][0]["value"]
        assert "private" not in value
        assert "hook-tok" not in value

    def test_a_failing_row_with_a_newline_in_a_value(self) -> None:
        text = (
            'new row for relation "users" violates check constraint "note_short"\n'
            "DETAIL:  Failing row contains (alice@example.com, first line\n"
            "second line of a secret note).\n"
            "HINT:  shorten it"
        )
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        value = out["exception"]["values"][0]["value"]
        assert "alice" not in value
        assert "secret note" not in value
        assert value.startswith('new row for relation "users" violates check constraint')
        assert value.endswith("DETAIL: [REDACTED by z4j]")

    def test_a_value_the_driver_could_not_encode(self) -> None:
        text = (
            "(sqlalchemy.dialects.postgresql.asyncpg.Error) <class "
            "'asyncpg.exceptions.DataError'>: invalid input for query argument $1: "
            "'alice@example.com' (an int is required)"
        )
        out = scrub_event({"exception": {"values": [{"value": text}]}})
        assert "alice" not in out["exception"]["values"][0]["value"]

    def test_a_logged_error_message_loses_bound_values(self) -> None:
        event = {
            "logentry": {
                "message": "insert failed: %s",
                "formatted": "insert failed: " + self.SQLITE,
            },
            "message": "insert failed: " + self.ASYNCPG,
        }
        out = scrub_event(event)
        assert "alice" not in out["logentry"]["formatted"]
        assert "alice" not in out["message"]


class TestScrubSpanData:
    """Audit M3: span data attributes carry http.url for FastAPI
    server spans; scrub the URL query."""

    def test_spans_http_url_scrubbed(self) -> None:
        event = {
            "spans": [
                {
                    "data": {
                        "http.url": "https://b/api?token=abc&page=2",
                        "http.method": "GET",
                    },
                },
            ],
        }
        out = scrub_event(event)
        u = out["spans"][0]["data"]["http.url"]
        assert "abc" not in u
        assert "page=2" in u

    def test_contexts_trace_data_http_url_scrubbed(self) -> None:
        event = {
            "contexts": {
                "trace": {
                    "data": {
                        "http.url": "https://b/api?api_key=leak",
                    },
                },
            },
        }
        out = scrub_event(event)
        u = out["contexts"]["trace"]["data"]["http.url"]
        assert "leak" not in u


def test_module_exposes_idempotency_reset_hook() -> None:
    """The reset hook is used by the test rig. Pin it so a refactor
    that renames or drops it breaks the test suite loudly here."""
    assert callable(sentry_mod._reset_for_tests)


# ---------------------------------------------------------------------------
# Transactions and IP-pinned outbound URLs
# ---------------------------------------------------------------------------

#: The IP a notification dispatcher pins its request to. The SDK's
#: outbound breadcrumbs and spans name it instead of the webhook host.
_PINNED_IP = "93.184.216.34"

#: (pinned URL path, the credential in it), one per dispatcher whose
#: URL path carries the credential.
_PINNED_WEBHOOK_PATHS = [
    pytest.param("/services/T0ABC/B0DEF/SECRETSLACKPATH", "SECRETSLACKPATH", id="slack"),
    pytest.param(
        "/api/webhooks/123456/SECRETDISCORDTOKEN/slack",
        "SECRETDISCORDTOKEN",
        id="discord",
    ),
    pytest.param(
        "/webhookb2/a1b2@c3d4/IncomingWebhook/SECRETTEAMSID/e5f6",
        "SECRETTEAMSID",
        id="teams",
    ),
    pytest.param(
        "/bot123456:SECRETTELEGRAMTOKEN/sendMessage",
        "SECRETTELEGRAMTOKEN",
        id="telegram",
    ),
]

_REDACTED_PINNED_URL = f"https://{_PINNED_IP}/[REDACTED by z4j]"


class TestScrubTransactionEvent:
    """Transactions reach :func:`scrub_event` through
    ``before_send_transaction``. An outbound HTTP span is described as
    ``<METHOD> <url>`` and carries the URL under ``data.url``."""

    @pytest.mark.parametrize(("path", "secret"), _PINNED_WEBHOOK_PATHS)
    def test_pinned_webhook_span_redacted(self, path: str, secret: str) -> None:
        url = f"https://{_PINNED_IP}{path}"
        plain = f"https://{_PINNED_IP}/v1/receive"
        event = {
            "type": "transaction",
            "transaction": "/api/v1/projects/{slug}/notifications/channels/{channel_id}/test",
            "contexts": {"trace": {"op": "http.server", "data": {"thread.name": "MainThread"}}},
            "spans": [
                {
                    "op": "http.client",
                    "description": f"POST {url}",
                    "data": {"url": url, "http.method": "POST", "http.query": ""},
                },
                {
                    "op": "http.client",
                    "description": f"POST {plain}",
                    "data": {"url": plain, "http.method": "POST"},
                },
            ],
        }
        out = scrub_event(event)
        assert secret not in repr(out)
        webhook_span, plain_span = out["spans"]
        assert webhook_span["description"] == f"POST {_REDACTED_PINNED_URL}"
        assert webhook_span["data"]["url"] == _REDACTED_PINNED_URL
        # Control: an ordinary outbound path stays readable.
        assert plain_span["description"] == f"POST {plain}"
        assert plain_span["data"]["url"] == plain

    def test_span_query_string_keys_scrubbed(self) -> None:
        """Teams Workflows URLs carry the credential in ``sig``; the SDK
        records the query apart from the URL, under ``http.query``."""
        event = {
            "type": "transaction",
            "spans": [
                {
                    "op": "http.client",
                    "description": f"POST https://{_PINNED_IP}/v1/receive",
                    "data": {
                        "url": f"https://{_PINNED_IP}/v1/receive",
                        "http.query": "api-version=2016-06-01&sv=1.0&sig=SECRETSIG",
                    },
                },
            ],
        }
        out = scrub_event(event)
        query = out["spans"][0]["data"]["http.query"]
        assert "SECRETSIG" not in query
        assert "api-version=2016-06-01" in query


class TestScrubPinnedBreadcrumbs:
    @pytest.mark.parametrize(("path", "secret"), _PINNED_WEBHOOK_PATHS)
    def test_pinned_webhook_breadcrumb_url_redacted(self, path: str, secret: str) -> None:
        event = {
            "breadcrumbs": {
                "values": [
                    {
                        "type": "http",
                        "category": "httplib",
                        "data": {"url": f"https://{_PINNED_IP}{path}", "http.method": "POST"},
                    },
                    {
                        "type": "http",
                        "category": "httplib",
                        "data": {"url": f"https://{_PINNED_IP}/v1/receive", "http.method": "POST"},
                    },
                ],
            },
        }
        out = scrub_event(event)
        webhook, plain = (bc["data"] for bc in out["breadcrumbs"]["values"])
        assert secret not in repr(out)
        assert webhook["url"] == _REDACTED_PINNED_URL
        # Control: an ordinary outbound path stays readable.
        assert plain["url"] == f"https://{_PINNED_IP}/v1/receive"

    def test_breadcrumb_query_string_keys_scrubbed(self) -> None:
        event = {
            "breadcrumbs": {
                "values": [
                    {
                        "type": "http",
                        "data": {
                            "url": f"https://{_PINNED_IP}/v1/receive",
                            "http.query": "api-version=2016-06-01&sig=SECRETSIG",
                        },
                    },
                ],
            },
        }
        out = scrub_event(event)
        query = out["breadcrumbs"]["values"][0]["data"]["http.query"]
        assert "SECRETSIG" not in query
        assert "api-version=2016-06-01" in query

    def test_pinned_webhook_url_in_exception_value_redacted(self) -> None:
        url = f"https://{_PINNED_IP}/api/webhooks/123456/SECRETDISCORDTOKEN/slack"
        event = {
            "exception": {
                "values": [
                    {
                        "type": "HTTPStatusError",
                        "value": f"Client error '404 Not Found' for url '{url}'",
                    },
                ],
            },
        }
        out = scrub_event(event)
        value = out["exception"]["values"][0]["value"]
        assert "SECRETDISCORDTOKEN" not in value
        assert value == f"Client error '404 Not Found' for url '{_REDACTED_PINNED_URL}'"

    def test_webhook_url_inside_a_logged_traceback_redacted(self) -> None:
        """An unhandled request error reaches Sentry as a log event whose
        message is the rendered traceback: the URL sits inside a longer
        string, so the whole-string pass alone left its secret path."""
        url = "https://hooks.slack.com/services/T0ABC/B0DEF/SECRETSLACKPATH"
        traceback_text = (
            "Traceback (most recent call last):\n"
            '  File "channels.py", line 160, in _post\n'
            f"httpx.HTTPStatusError: Client error '404 Not Found' for url '{url}'\n"
        )
        event = {
            "logentry": {"message": traceback_text, "formatted": traceback_text},
            "message": traceback_text,
            "breadcrumbs": {"values": [{"message": f"POST {url} failed"}]},
        }
        out = scrub_event(event)
        assert "SECRETSLACKPATH" not in out["logentry"]["message"]
        assert "SECRETSLACKPATH" not in out["logentry"]["formatted"]
        assert "SECRETSLACKPATH" not in out["message"]
        assert "SECRETSLACKPATH" not in out["breadcrumbs"]["values"][0]["message"]
        # The rest of the traceback stays readable.
        assert 'File "channels.py", line 160' in out["logentry"]["formatted"]


def _drop_client(sentry_sdk: Any) -> None:
    """Close the test's client and unbind it. ``get_global_scope`` is a
    module function from 2.x releases later than the 2.8.0 floor."""
    sentry_sdk.get_client().close()
    get_global_scope = getattr(sentry_sdk, "get_global_scope", None)
    if get_global_scope is None:
        get_global_scope = sentry_sdk.Scope.get_global_scope
    get_global_scope().set_client(None)


class TestSentryRealSdk:
    """Drive a real ``sentry_sdk`` client configured by :func:`init_sentry`
    and keep what its transport would send. The Slack dispatcher runs
    inside a transaction, the way a channel test-fire does, and an error
    event follows in the same scope to carry the breadcrumbs."""

    async def test_transaction_and_breadcrumbs_scrubbed(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        sentry_sdk = pytest.importorskip("sentry_sdk")
        from sentry_sdk.integrations.httpx import HttpxIntegration
        from sentry_sdk.transport import Transport

        # 3.x has no transactions: spans are shipped one by one.
        sdk3 = int(sentry_sdk.VERSION.split(".", 1)[0]) >= 3

        class _CapturingTransport(Transport):
            def __init__(self) -> None:
                super().__init__(None)
                self.envelopes: list[Any] = []

            def capture_envelope(self, envelope: Any) -> None:
                self.envelopes.append(envelope)

        transport = _CapturingTransport()
        real_init = sentry_sdk.init

        def _init(**kwargs: Any) -> Any:
            # init_sentry's options as given; capture instead of sending,
            # and patch only httpx rather than every installed library.
            integrations = [*kwargs.pop("integrations", []), HttpxIntegration()]
            return real_init(
                **kwargs,
                transport=transport,
                integrations=integrations,
                default_integrations=False,
                auto_enabling_integrations=False,
            )

        def _attach_request(event: dict[str, Any], hint: Any) -> dict[str, Any]:
            event["request"] = {
                "method": "POST",
                "url": "https://brain.example.com/api/v1/notifications/test",
                "headers": {
                    "X-Z4J-Signature": "sha256=SECRETSIGNATURE",
                    "X-Forwarded-For": "198.51.100.7",
                },
                "cookies": {"z4j_session": "SECRETCOOKIE"},
            }
            return event

        class _OkBody(httpx.AsyncByteStream):
            async def __aiter__(self) -> Any:
                yield b"ok"

        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, stream=_OkBody())

        monkeypatch.setattr(sentry_sdk, "init", _init)
        monkeypatch.setattr(channels, "_resolve_cached", AsyncMock(return_value=[_PINNED_IP]))
        settings = SimpleNamespace(
            sentry_dsn=SecretStr("https://public@sentry.example.invalid/1"),
            sentry_environment=None,
            sentry_traces_sample_rate=1.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=True,
            environment="production",
        )
        try:
            assert init_sentry(settings) is True
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                monkeypatch.setattr(channels, "_shared_client", client)
                with sentry_sdk.isolation_scope() as scope:
                    scope.add_event_processor(_attach_request)
                    if sdk3:
                        trace = sentry_sdk.start_span(
                            name="/api/v1/test",
                            attributes={
                                "http.request.header.x-z4j-signature": "SECRETSIGNATURE",
                                "url.full": (
                                    "https://brain.example.com/api/v1/test?token=SECRETQUERY"
                                ),
                            },
                        )
                    else:
                        trace = sentry_sdk.start_transaction(op="http.server", name="/api/v1/test")
                    with trace:
                        result = await channels.deliver_slack(
                            {
                                "webhook_url": (
                                    "https://hooks.slack.com/services/T0ABC/B0DEF/SECRETSLACKPATH"
                                ),
                            },
                            {"trigger": "test"},
                        )
                    sentry_sdk.capture_message("dispatch check")
            sentry_sdk.flush()
        finally:
            _drop_client(sentry_sdk)

        assert result.success
        assert sent[0].url.host == _PINNED_IP
        errors = [e.get_event() for e in transport.envelopes if e.get_event()]
        assert len(errors) == 1
        error = errors[0]
        items = [item for env in transport.envelopes for item in env.items]
        if sdk3:
            # No log item: nothing scrubs a shipped log, so none is shipped.
            assert [item.type for item in items if item.type == "log"] == []
            spans = [s for item in items if item.type == "span" for s in item.payload.json["items"]]
            assert len(spans) == 2
            assert "SECRET" not in repr(spans)
            (segment,) = [s for s in spans if s["is_segment"]]
            signature = segment["attributes"]["http.request.header.x-z4j-signature"]
            assert signature["value"] == _REDACTED
            (http_span,) = [
                s
                for s in spans
                if s["attributes"].get("sentry.op", {}).get("value") == "http.client"
            ]
            assert http_span["name"] == f"POST {_REDACTED_PINNED_URL}"
        else:
            transactions = [
                e.get_transaction_event() for e in transport.envelopes if e.get_transaction_event()
            ]
            assert len(transactions) == 1
            transaction = transactions[0]
            assert "SECRET" not in repr(transaction)
            assert transaction["request"]["headers"]["X-Z4J-Signature"] == _REDACTED
            assert transaction["request"]["cookies"] == _REDACTED
            (http_span,) = [s for s in transaction["spans"] if s.get("op") == "http.client"]
            assert http_span["description"] == f"POST {_REDACTED_PINNED_URL}"

        assert "SECRET" not in repr(error)
        (crumb,) = [b for b in error["breadcrumbs"]["values"] if b.get("type") == "http"]
        assert crumb["data"]["url"] == _REDACTED_PINNED_URL

    async def test_sampled_request_with_pii_on_ships_no_body_identity_or_log(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A sampled FastAPI request with ``send_default_pii`` on, which runs
        a SQL query bound to the user's email and logs at INFO and at ERROR.
        The body, the bound value, credentials and query token never leave
        on either SDK line, the client address leaves no 3.x span,
        and 3.x ships no Sentry log. The values are made at run time so the
        stack trace's source lines cannot carry them. A log message's own
        text is not this test's subject: both lines treat it alike."""
        sentry_sdk = pytest.importorskip("sentry_sdk")
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.logging import LoggingIntegration
        from sentry_sdk.integrations.sqlalchemy import SqlalchemyIntegration
        from sentry_sdk.integrations.starlette import StarletteIntegration
        from sentry_sdk.transport import Transport
        from sqlalchemy import create_engine, text

        sdk3 = int(sentry_sdk.VERSION.split(".", 1)[0]) >= 3
        password = "pw-" + secrets.token_hex(8)
        email = "u-" + secrets.token_hex(6) + "@example.com"
        bearer = "bearer-" + secrets.token_hex(8)
        cookie = "cookie-" + secrets.token_hex(8)
        query_token = "qt-" + secrets.token_hex(8)
        client_ip = f"203.0.113.{secrets.randbelow(200) + 20}"
        forwarded_ip = f"198.51.100.{secrets.randbelow(200) + 20}"
        never_sent = (password, email, bearer, cookie, query_token)

        class _CapturingTransport(Transport):
            def __init__(self) -> None:
                super().__init__(None)
                self.envelopes: list[Any] = []

            def capture_envelope(self, envelope: Any) -> None:
                self.envelopes.append(envelope)

        transport = _CapturingTransport()
        real_init = sentry_sdk.init

        def _init(**kwargs: Any) -> Any:
            # 3.x brings its own LoggingIntegration through init_sentry; 2.x
            # relies on the default one, switched on here because the
            # default integrations are off to keep the test hermetic.
            integrations = kwargs.pop("integrations", None) or [LoggingIntegration()]
            return real_init(
                **kwargs,
                transport=transport,
                integrations=[
                    *integrations,
                    StarletteIntegration(),
                    FastApiIntegration(),
                    SqlalchemyIntegration(),
                ],
                default_integrations=False,
                auto_enabling_integrations=False,
            )

        app = FastAPI()
        request_log = logging.getLogger("z4j.brain.test.sentry")
        engine = create_engine("sqlite://")

        @app.post("/api/v1/auth/login")
        async def login(request: Request) -> dict[str, str]:
            body = await request.json()
            with engine.connect() as connection:
                found = connection.execute(text("SELECT :email"), {"email": body["email"]})
                assert found.scalar_one() == email
            request_log.info("sign-in attempt")
            request_log.error("sign-in refused")
            return {"status": "refused"}

        monkeypatch.setattr(sentry_sdk, "init", _init)
        settings = SimpleNamespace(
            sentry_dsn=SecretStr("https://public@sentry.example.invalid/1"),
            sentry_environment=None,
            sentry_traces_sample_rate=1.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=True,
            environment="production",
        )
        try:
            assert init_sentry(settings) is True
            asgi = httpx.ASGITransport(app=app, client=(client_ip, 40000))
            async with httpx.AsyncClient(
                transport=asgi, base_url="https://brain.example.com"
            ) as client:
                response = await client.post(
                    f"/api/v1/auth/login?token={query_token}",
                    json={"email": email, "password": password},
                    headers={
                        "Authorization": f"Bearer {bearer}",
                        "Cookie": f"z4j_session={cookie}",
                        "X-Forwarded-For": forwarded_ip,
                    },
                )
            sentry_sdk.flush()
        finally:
            _drop_client(sentry_sdk)
            engine.dispose()

        assert response.status_code == 200
        items = [item for env in transport.envelopes for item in env.items]
        shipped = [item.payload.json for item in items if item.payload.json is not None]
        assert shipped, "nothing was captured"
        # The query was recorded, only without its bound value.
        assert any("SELECT ?" in repr(payload) for payload in shipped)
        for payload in shipped:
            for value in never_sent:
                assert value not in repr(payload)
        errors = [e.get_event() for e in transport.envelopes if e.get_event()]
        assert len(errors) == 1
        if sdk3:
            assert [item.type for item in items if item.type == "log"] == []
            spans = [s for item in items if item.type == "span" for s in item.payload.json["items"]]
            (segment,) = [s for s in spans if s["is_segment"]]
            assert segment["name"] == "/api/v1/auth/login"
            for span in spans:
                assert client_ip not in repr(span)
                assert forwarded_ip not in repr(span)
        else:
            transactions = [
                e.get_transaction_event() for e in transport.envelopes if e.get_transaction_event()
            ]
            assert len(transactions) == 1
            assert transactions[0]["request"].get("data", _REDACTED) == _REDACTED

    @pytest.mark.parametrize("send_default_pii", [False, True], ids=["pii-off", "pii-on"])
    async def test_a_failed_statement_never_sends_its_bound_values(
        self,
        monkeypatch: pytest.MonkeyPatch,
        send_default_pii: bool,
    ) -> None:
        """An insert that breaks a unique constraint, left unhandled in a
        FastAPI route and logged with ``log.exception`` elsewhere. Both error
        events are sent; the values bound to the statement are in neither."""
        sentry_sdk = pytest.importorskip("sentry_sdk")
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.logging import LoggingIntegration
        from sentry_sdk.integrations.sqlalchemy import SqlalchemyIntegration
        from sentry_sdk.integrations.starlette import StarletteIntegration
        from sentry_sdk.transport import Transport
        from sqlalchemy import create_engine, text
        from sqlalchemy.pool import StaticPool

        # The checks look for the random part: on the old code a URL pass
        # percent-encoded the ``@`` of the whole address, hiding a leak.
        email_id = secrets.token_hex(6)
        email = "u-" + email_id + "@example.com"
        note = "note-" + secrets.token_hex(8)

        class _CapturingTransport(Transport):
            def __init__(self) -> None:
                super().__init__(None)
                self.envelopes: list[Any] = []

            def capture_envelope(self, envelope: Any) -> None:
                self.envelopes.append(envelope)

        transport = _CapturingTransport()
        real_init = sentry_sdk.init

        def _init(**kwargs: Any) -> Any:
            integrations = kwargs.pop("integrations", None) or [LoggingIntegration()]
            return real_init(
                **kwargs,
                transport=transport,
                integrations=[
                    *integrations,
                    StarletteIntegration(),
                    FastApiIntegration(),
                    SqlalchemyIntegration(),
                ],
                default_integrations=False,
                auto_enabling_integrations=False,
            )

        engine = create_engine("sqlite://", poolclass=StaticPool)
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE users (email TEXT UNIQUE, note TEXT)"))
            connection.execute(text("INSERT INTO users VALUES (:email, 'first')"), {"email": email})

        def insert_again() -> None:
            with engine.begin() as connection:
                connection.execute(
                    text("INSERT INTO users (email, note) VALUES (:email, :note)"),
                    {"email": email, "note": note},
                )

        app = FastAPI()
        failure_log = logging.getLogger("z4j.brain.test.sentry")

        @app.post("/api/v1/users")
        async def create_user() -> dict[str, str]:
            insert_again()
            return {"status": "created"}

        monkeypatch.setattr(sentry_sdk, "init", _init)
        settings = SimpleNamespace(
            sentry_dsn=SecretStr("https://public@sentry.example.invalid/1"),
            sentry_environment=None,
            sentry_traces_sample_rate=1.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=send_default_pii,
            environment="production",
        )
        try:
            assert init_sentry(settings) is True
            asgi = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(
                transport=asgi, base_url="https://brain.example.com"
            ) as client:
                response = await client.post("/api/v1/users")
            try:
                insert_again()
            except Exception:
                failure_log.exception("user insert failed")
            sentry_sdk.flush()
        finally:
            _drop_client(sentry_sdk)
            engine.dispose()

        assert response.status_code == 500
        errors = [e.get_event() for e in transport.envelopes if e.get_event()]
        assert len(errors) == 2
        for error in errors:
            values = error["exception"]["values"]
            assert any("UNIQUE constraint failed" in str(v.get("value")) for v in values)
        items = [item for env in transport.envelopes for item in env.items]
        for item in items:
            shipped = repr(item.payload.json) if item.payload.json is not None else ""
            assert email_id not in shipped
            assert note not in shipped

    def test_a_sentry_log_is_never_sent_on_sdk3(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """sentry-sdk 3 sends what ``sentry_sdk.logger`` records as a Sentry
        log, which no hook here scrubs; ``before_send_log`` drops it."""
        sentry_sdk = pytest.importorskip("sentry_sdk")
        if int(sentry_sdk.VERSION.split(".", 1)[0]) < 3:
            pytest.skip("sentry-sdk 2 has no Sentry logs on by default")
        from sentry_sdk.transport import Transport

        token = "tok-" + secrets.token_hex(8)

        class _CapturingTransport(Transport):
            def __init__(self) -> None:
                super().__init__(None)
                self.envelopes: list[Any] = []

            def capture_envelope(self, envelope: Any) -> None:
                self.envelopes.append(envelope)

        transport = _CapturingTransport()
        real_init = sentry_sdk.init
        monkeypatch.setattr(
            sentry_sdk,
            "init",
            lambda **kwargs: real_init(**kwargs, transport=transport, default_integrations=False),
        )
        settings = SimpleNamespace(
            sentry_dsn=SecretStr("https://public@sentry.example.invalid/1"),
            sentry_environment=None,
            sentry_traces_sample_rate=0.0,
            sentry_profiles_sample_rate=0.0,
            sentry_send_default_pii=False,
            environment="production",
        )
        try:
            assert init_sentry(settings) is True
            sentry_sdk.logger.info(f"dispatch token={token}")
            sentry_sdk.capture_message("a log was recorded")
            sentry_sdk.flush()
        finally:
            _drop_client(sentry_sdk)

        items = [item for env in transport.envelopes for item in env.items]
        # The event proves the client sent; the log never joins it.
        assert [item.type for item in items if item.type == "event"] == ["event"]
        assert [item.type for item in items if item.type == "log"] == []
        assert token not in repr([item.payload.json for item in items])


def test_a_per_version_run_imports_the_version_it_names() -> None:
    """CI runs this file once per sentry-sdk line and names the line in
    ``Z4J_EXPECT_SENTRY_SDK``. The real-SDK tests skip when the import
    fails, which would leave that run green; this test fails instead."""
    expected = os.environ.get("Z4J_EXPECT_SENTRY_SDK")
    if not expected:
        pytest.skip("not a per-version sentry-sdk run")
    import sentry_sdk

    assert expected == sentry_sdk.VERSION


def _installed_sdk_major() -> int:
    sentry_sdk = pytest.importorskip("sentry_sdk")
    return int(sentry_sdk.VERSION.split(".", 1)[0])


class TestSdkOptions:
    """The keyword set ``init_sentry`` hands the SDK for each SDK line."""

    def _settings(self, *, pii: bool = False, profiles: float = 0.25) -> SimpleNamespace:
        return SimpleNamespace(
            sentry_traces_sample_rate=0.5,
            sentry_profiles_sample_rate=profiles,
            sentry_send_default_pii=pii,
        )

    def test_every_option_is_one_the_installed_sdk_accepts(self) -> None:
        """3.0 raises ``TypeError: Unknown option`` for a removed option and
        init_sentry then runs without Sentry; the SDK's own table of options
        is the oracle, so the next removal fails here before it fails a
        deployment."""
        pytest.importorskip("sentry_sdk")
        from sentry_sdk.consts import DEFAULT_OPTIONS

        major = _installed_sdk_major()
        for pii in (False, True):
            options = sentry_mod._sdk_options(
                self._settings(pii=pii),
                major=major,
                dsn="https://abc@sentry.example.com/42",
                environment="x",
                release=None,
            )
            unknown = sorted(set(options) - set(DEFAULT_OPTIONS))
            assert unknown == []

    def test_legacy_options_keep_their_meaning(self) -> None:
        options = sentry_mod._sdk_options(
            self._settings(pii=True),
            major=2,
            dsn="d",
            environment=None,
            release=None,
        )
        assert options["profiles_sample_rate"] == 0.25
        assert options["send_default_pii"] is True
        assert options["include_local_variables"] is False
        assert options["before_send"] is scrub_event
        assert options["before_send_transaction"] is scrub_event
        assert "integrations" not in options

    def test_v3_options_carry_every_hook_and_default(self) -> None:
        if _installed_sdk_major() < 3:
            pytest.skip("builds the 3.x LoggingIntegration")
        options = sentry_mod._sdk_options(
            self._settings(),
            major=3,
            dsn="d",
            environment=None,
            release=None,
        )
        assert options["before_send"] is scrub_event
        assert options["before_send_span"] is sentry_mod.scrub_span
        assert options["profile_session_sample_rate"] == 0.25
        assert options["profile_lifecycle"] == "trace"
        collection = options["data_collection"]
        assert collection["stack_frame_variables"] is False
        assert collection["user_info"] is False
        assert collection["cookies"] == {"mode": "off"}
        assert collection["http_bodies"] == []
        assert collection["graphql"] == {"document": False, "variables": False}
        assert options["before_send_log"]({"body": "token=x"}, {}) is None
        (logging_integration,) = options["integrations"]
        assert logging_integration._event_handler.level == logging.ERROR
        assert logging_integration._breadcrumb_handler.level == logging.INFO

    def test_v3_operator_opt_in_to_pii_lifts_only_the_pii_limits(self) -> None:
        if _installed_sdk_major() < 3:
            pytest.skip("builds the 3.x LoggingIntegration")
        options = sentry_mod._sdk_options(
            self._settings(pii=True),
            major=3,
            dsn="d",
            environment=None,
            release=None,
        )
        # Bodies and SQL parameters stay off: the 2.x path sends neither
        # with PII on either.
        assert options["data_collection"] == {
            "stack_frame_variables": False,
            "http_bodies": [],
            "database_query_data": False,
        }

    def test_sdk_major_reads_the_version_and_defaults_to_the_legacy_line(self) -> None:
        assert sentry_mod._sdk_major(SimpleNamespace(VERSION="3.0.0")) == 3
        assert sentry_mod._sdk_major(SimpleNamespace(VERSION="2.73.0")) == 2
        assert sentry_mod._sdk_major(SimpleNamespace()) == 2
        assert sentry_mod._sdk_major(SimpleNamespace(VERSION="dev")) == 2


class TestScrubSpan:
    def test_name_url_and_header_attributes_are_scrubbed(self) -> None:
        span = {
            "name": "POST https://hooks.slack.com/services/T0ABC/B0DEF/SECRETSLACKPATH",
            "attributes": {
                "url.full": "https://brain.example.com/x?token=SECRETQUERY",
                "http.request.header.authorization": ["Bearer SECRETBEARER"],
                "http.request.header.x-z4j-signature": "SECRETSIGNATURE",
                "http.response.header.set-cookie": "SECRETCOOKIE",
                "http.request.header.accept": "application/json",
                "sentry.op": "http.client",
                "api_key": "SECRETKEY",
            },
        }
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)
        assert out["attributes"]["http.request.header.accept"] == "application/json"
        assert out["attributes"]["sentry.op"] == "http.client"

    def test_a_root_span_segment_name_is_scrubbed_like_its_name(self) -> None:
        """A root span's name is repeated as ``sentry.segment.name``."""
        url = "https://hooks.slack.com/services/T0ABC/B0DEF/SECRETSLACKPATH"
        span = {
            "name": f"POST {url}",
            "attributes": {
                "sentry.segment.name": f"POST {url}",
                "sentry.description": f"POST {url}?token=SECRETQUERY",
                "process.command_args": ["z4j", f"--hook={url}"],
            },
        }
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)
        assert out["attributes"]["sentry.segment.name"].startswith("POST https://hooks.slack.com/")

    def test_bodies_and_the_users_identity_are_stripped_as_on_the_legacy_path(self) -> None:
        span = {
            "name": "/api/v1/auth/login",
            "attributes": {
                "http.request.body.data": '{"email": "SECRETUSER@x", "password": "SECRETPW"}',
                "http.response.body.data": "SECRETRESPONSE",
                "user.email": "SECRETUSER@x",
                "user.name": "SECRETNAME",
                "user.username": "SECRETNAME",
                "user.ip_address": "198.51.100.7",
                "client.address": "198.51.100.7",
                "user.id": "0b8f6c1e",
                "http.route": "/api/v1/auth/login",
            },
        }
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)
        assert "198.51.100.7" not in repr(out)
        assert out["attributes"]["user.id"] == "0b8f6c1e"
        assert out["attributes"]["http.route"] == "/api/v1/auth/login"

    def test_a_url_fragment_is_dropped_as_attribute_and_from_the_url(self) -> None:
        span = {
            "name": "POST https://brain.example.com/callback#access_token=SECRETNAME",
            "attributes": {
                "url.fragment": "access_token=SECRETFRAGMENT",
                "url.full": "https://brain.example.com/callback#access_token=SECRETFULL",
            },
        }
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)
        assert out["attributes"]["url.fragment"] == "[REDACTED by z4j]"
        assert out["attributes"]["url.full"] == "https://brain.example.com/callback"
        assert out["name"] == "POST https://brain.example.com/callback"

    def test_a_path_that_looks_redacted_does_not_shield_the_query(self) -> None:
        url = "https://brain.example.com/[REDACTED/x?token=SECRETQUERY"
        span = {
            "name": f"POST {url}",
            "attributes": {"sentry.segment.name": f"POST {url}", "url.full": url},
        }
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)
        assert out["name"].startswith("POST https://brain.example.com/[REDACTED/x?token=")

    @pytest.mark.parametrize(
        "text",
        [
            "https://brain.example.com/x?token=SECRETQUERY/[REDACTED by z4j]",
            "https://hooks.slack.com/services/T0ABC/B0DEF/SECRETSLACKPATH/[REDACTED by z4j]",
            "https://user:SECRETPASSWORD@hooks.slack.com/[REDACTED by z4j]",
            "https://user:SECRETPASSWORD@hooks.slack.com/[redacted by z4j]",
        ],
    )
    def test_text_shaped_like_the_marker_does_not_shield_a_url(self, text: str) -> None:
        span = {"name": "dispatch", "attributes": {"note": text}}
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)

    def test_a_webhook_url_is_redacted_once(self) -> None:
        """The marker a webhook URL becomes is left as it is on a second pass."""
        url = "https://hooks.slack.com/services/T0ABC/B0DEF/SECRETSLACKPATH"
        span = {"name": f"POST {url}", "attributes": {"url.full": url, "note": f"to {url} done"}}
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)
        assert out["name"] == "POST https://hooks.slack.com/[REDACTED by z4j]"
        assert out["attributes"]["url.full"] == "https://hooks.slack.com/[REDACTED by z4j]"
        assert out["attributes"]["note"] == "to https://hooks.slack.com/[REDACTED by z4j] done"

    def test_a_url_that_cannot_be_parsed_takes_its_whole_value(self) -> None:
        """``_scrub_url`` returns an unparseable URL unchanged, so on a span
        the value that holds one is replaced whole."""
        broken = "https://[2001:db8::1/cb?token=SECRETQUERY"
        span = {
            "name": f"GET {broken}",
            "attributes": {
                "url.full": broken,
                "sentry.segment.name": f"GET {broken}",
                "http.route": "/cb",
            },
        }
        out = sentry_mod.scrub_span(span, {})
        assert "SECRET" not in repr(out)
        assert out["name"] == "[REDACTED by z4j]"
        assert out["attributes"]["url.full"] == "[REDACTED by z4j]"
        assert out["attributes"]["http.route"] == "/cb"

    def test_a_failing_scrub_ships_an_empty_span_not_the_original(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The SDK keeps the original span when the hook raises; the hook
        must never raise, and what it returns instead carries nothing."""

        def boom(_data: Any) -> None:
            raise RuntimeError("scrub failed")

        monkeypatch.setattr(sentry_mod, "_scrub_url_data", boom)
        out = sentry_mod.scrub_span(
            {"name": "POST https://h/SECRET", "attributes": {"url.full": "https://h/SECRET"}},
            {},
        )
        assert out == {"name": _REDACTED, "attributes": {}}

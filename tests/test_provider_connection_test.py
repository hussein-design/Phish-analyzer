"""Tests for POST /settings/providers/{name}/test.

All HTTP calls are mocked — no real network traffic.  Tests verify:
  - 200 OK with valid key returns ok=True
  - 401 returns ok=False, status="invalid_key"
  - 429 returns ok=False, status="rate_limited"
  - Timeout returns ok=False, status="timeout"
  - API key never appears in any response field or log output
"""

from __future__ import annotations

import logging

import httpx
import pytest
from pytest_mock import MockerFixture

from backend.services.provider_test_service import test_provider as _test_provider


# ── Fixtures ──────────────────────────────────────────────────────────────────

FAKE_KEY = "SECRETKEY_DO_NOT_ECHO_1234567890"


# ── Helper: build a mock httpx response ──────────────────────────────────────

class _FakeResponse:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


# ── Tests for each HTTP outcome ───────────────────────────────────────────────

@pytest.mark.asyncio
async def test_provider_ok(mocker: MockerFixture) -> None:
    """200 response → ok=True, status='ok'."""
    mock_get = mocker.AsyncMock(return_value=_FakeResponse(200))
    mocker.patch("httpx.AsyncClient.get", mock_get)

    result = await _test_provider("virustotal", FAKE_KEY)

    assert result["ok"] is True
    assert result["status"] == "ok"
    assert result["latency_ms"] is not None
    assert result["latency_ms"] >= 0


@pytest.mark.asyncio
async def test_provider_invalid_key_401(mocker: MockerFixture) -> None:
    """401 response → ok=False, status='invalid_key'."""
    mock_get = mocker.AsyncMock(return_value=_FakeResponse(401))
    mocker.patch("httpx.AsyncClient.get", mock_get)

    result = await _test_provider("abuseipdb", FAKE_KEY)

    assert result["ok"] is False
    assert result["status"] == "invalid_key"
    assert result["latency_ms"] is not None


@pytest.mark.asyncio
async def test_provider_invalid_key_403(mocker: MockerFixture) -> None:
    """403 response → ok=False, status='invalid_key'."""
    mock_get = mocker.AsyncMock(return_value=_FakeResponse(403))
    mocker.patch("httpx.AsyncClient.get", mock_get)

    result = await _test_provider("shodan", FAKE_KEY)

    assert result["ok"] is False
    assert result["status"] == "invalid_key"


@pytest.mark.asyncio
async def test_provider_rate_limited_429(mocker: MockerFixture) -> None:
    """429 response → ok=False, status='rate_limited'."""
    mock_get = mocker.AsyncMock(return_value=_FakeResponse(429))
    mocker.patch("httpx.AsyncClient.get", mock_get)

    result = await _test_provider("urlscan", FAKE_KEY)

    assert result["ok"] is False
    assert result["status"] == "rate_limited"
    assert result["latency_ms"] is not None


@pytest.mark.asyncio
async def test_provider_timeout(mocker: MockerFixture) -> None:
    """httpx.TimeoutException → ok=False, status='timeout', latency_ms=None."""
    mock_get = mocker.AsyncMock(side_effect=httpx.ReadTimeout("timed out", request=None))
    mocker.patch("httpx.AsyncClient.get", mock_get)

    result = await _test_provider("virustotal", FAKE_KEY)

    assert result["ok"] is False
    assert result["status"] == "timeout"
    assert result["latency_ms"] is None


@pytest.mark.asyncio
async def test_no_key_configured() -> None:
    """Falsy key → error immediately, no network call."""
    result = await _test_provider("virustotal", None)

    assert result["ok"] is False
    assert result["status"] == "error"
    assert result["latency_ms"] is None


@pytest.mark.asyncio
async def test_unknown_provider() -> None:
    """Unknown provider name → error, no network call."""
    result = await _test_provider("not_a_provider", FAKE_KEY)

    assert result["ok"] is False
    assert result["status"] == "error"


# ── Key-never-leaked assertion ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_key_never_in_response_or_logs(
    mocker: MockerFixture,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The API key must not appear in any response field or emitted log record.

    Covers both a successful 200 and a 401 path.
    """
    for status_code in (200, 401):
        mock_get = mocker.AsyncMock(return_value=_FakeResponse(status_code))
        mocker.patch("httpx.AsyncClient.get", mock_get)

        with caplog.at_level(logging.DEBUG, logger="backend.services.provider_test_service"):
            result = await _test_provider("virustotal", FAKE_KEY)

        # Check all string fields in the response dict
        for field, value in result.items():
            if isinstance(value, str):
                assert FAKE_KEY not in value, (
                    f"API key found in response field '{field}': {value!r}"
                )

        # Check all log messages emitted during this call
        for record in caplog.records:
            assert FAKE_KEY not in record.getMessage(), (
                f"API key found in log record: {record.getMessage()!r}"
            )
        caplog.clear()

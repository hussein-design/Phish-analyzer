"""Quota-safe connectivity tests for each external enrichment provider.

Each test hits the cheapest available endpoint that only validates auth
without spending any analysis/lookup quota.  Endpoints used:

  virustotal      GET https://www.virustotal.com/api/v3/users/current_user
                  — quota-free; returns account info on 200, 401 on bad key
  abuseipdb       GET https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8
                  — costs 1 lookup (no zero-cost ping exists); returns 200/401/429
  shodan          GET https://api.shodan.io/api-info?key=...
                  — quota-free account info endpoint
  urlscan         GET https://urlscan.io/user/quotas/
                  — quota-free; 200 on valid key, 401 on bad key
  anyrun          GET https://api.any.run/v1/user
                  — quota-free account info
  hybrid_analysis GET https://www.hybrid-analysis.com/api/v2/key/current
                  — quota-free key info

Return value shape (all providers):

    {
        "ok":         bool,          # True when the key is accepted by the API
        "status":     str,           # "ok" | "invalid_key" | "rate_limited" | "timeout" | "error"
        "latency_ms": int | None,    # round-trip ms, None on exception
        "message":    str,           # human-readable; NEVER echoes the key
    }

The API key is NEVER included in any returned field, log message, or
exception string.  HTTP 401/403 → "invalid_key", 429 → "rate_limited",
asyncio.TimeoutError / httpx.TimeoutException → "timeout".
"""

from __future__ import annotations

import asyncio
import logging
import time

import httpx

logger = logging.getLogger(__name__)

# Hard timeout for every test call.  10 s is generous — a reachable API
# should respond in well under 3 s.
_TIMEOUT = 10.0

_PROVIDERS = frozenset(
    {"virustotal", "abuseipdb", "shodan", "urlscan", "anyrun", "hybrid_analysis"}
)


def _result(
    ok: bool,
    status: str,
    latency_ms: int | None,
    message: str,
) -> dict:
    return {"ok": ok, "status": status, "latency_ms": latency_ms, "message": message}


async def test_provider(name: str, api_key: str | None) -> dict:
    """Dispatch a quota-safe connectivity test for *name*.

    Parameters
    ----------
    name:    Provider identifier — one of the keys in ``_PROVIDERS``.
    api_key: The key to test.  If falsy, returns immediately with
             ``status="error"`` and no network call is made.
    """
    if name not in _PROVIDERS:
        return _result(False, "error", None, f"Unknown provider '{name}'.")

    if not api_key:
        return _result(False, "error", None, "No API key is configured for this provider.")

    dispatch = {
        "virustotal":      _test_virustotal,
        "abuseipdb":       _test_abuseipdb,
        "shodan":          _test_shodan,
        "urlscan":         _test_urlscan,
        "anyrun":          _test_anyrun,
        "hybrid_analysis": _test_hybrid_analysis,
    }
    return await dispatch[name](api_key)


# ── Individual provider tests ─────────────────────────────────────────────────

async def _test_virustotal(api_key: str) -> dict:
    """GET /api/v3/users/current_user — quota-free account info."""
    url = "https://www.virustotal.com/api/v3/users/current_user"
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    return await _run_test("virustotal", url, headers=headers)


async def _test_abuseipdb(api_key: str) -> dict:
    """GET /api/v2/check?ipAddress=8.8.8.8 — costs 1 lookup (no free ping)."""
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": "8.8.8.8", "maxAgeInDays": "1"}
    headers = {"Key": api_key, "Accept": "application/json"}
    return await _run_test("abuseipdb", url, params=params, headers=headers)


async def _test_shodan(api_key: str) -> dict:
    """GET /api-info — quota-free account credit summary."""
    url = "https://api.shodan.io/api-info"
    params = {"key": api_key}
    return await _run_test("shodan", url, params=params)


async def _test_urlscan(api_key: str) -> dict:
    """GET /user/quotas/ — quota-free, returns scan rate limits."""
    url = "https://urlscan.io/user/quotas/"
    headers = {"API-Key": api_key, "Accept": "application/json"}
    return await _run_test("urlscan", url, headers=headers)


async def _test_anyrun(api_key: str) -> dict:
    """GET /v1/user — quota-free account info."""
    url = "https://api.any.run/v1/user"
    headers = {"Authorization": f"API-Key {api_key}", "Accept": "application/json"}
    return await _run_test("anyrun", url, headers=headers)


async def _test_hybrid_analysis(api_key: str) -> dict:
    """GET /api/v2/key/current — quota-free key info."""
    url = "https://www.hybrid-analysis.com/api/v2/key/current"
    headers = {"api-key": api_key, "accept": "application/json"}
    return await _run_test("hybrid_analysis", url, headers=headers)


# ── Generic HTTP test runner ──────────────────────────────────────────────────

async def _run_test(
    provider_name: str,
    url: str,
    *,
    headers: dict | None = None,
    params: dict | None = None,
) -> dict:
    """Make a GET request and map the response to the standard result shape.

    Security: the API key is ONLY in ``headers`` or ``params`` as supplied
    by the caller.  It is never included in log messages or returned fields.
    """
    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.get(url, headers=headers or {}, params=params or {})
        latency_ms = int((time.monotonic() - t0) * 1000)
    except (httpx.TimeoutException, asyncio.TimeoutError):
        logger.warning("Provider test %s: timeout after %.1f s", provider_name, _TIMEOUT)
        return _result(False, "timeout", None, "Connection timed out (10 s).")
    except Exception as exc:
        # MED-02: only expose the class name — the exception message may
        # contain the request URL which embeds API key query params (Shodan).
        logger.warning("Provider test %s: %s", provider_name, type(exc).__name__)
        return _result(False, "error", None, f"Connection failed ({type(exc).__name__}).")

    if resp.status_code in (401, 403):
        return _result(False, "invalid_key", latency_ms, "API key rejected (invalid or unauthorised).")

    if resp.status_code == 429:
        return _result(False, "rate_limited", latency_ms, "Rate limit or quota exceeded. Try again later.")

    if resp.status_code == 200:
        return _result(True, "ok", latency_ms, f"Connected successfully ({latency_ms} ms).")

    # Unexpected status — do not echo response body (may reflect auth headers)
    return _result(False, "error", latency_ms, f"Unexpected response (HTTP {resp.status_code}).")

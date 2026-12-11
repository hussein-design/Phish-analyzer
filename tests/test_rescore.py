"""Tests for POST /analyses/{id}/rescore and POST /analyses/rescore-all.

Coverage:
  1. analyst_label survives a rescore — the label and labeled_at are preserved
     unchanged after rescore() completes.
  2. No network calls — rescore() must not call any enrichment provider
     (VT, AbuseIPDB, Shodan, urlscan, sandbox). Verified by asserting that
     all provider functions are never called.
  3. Missing file is skipped — when stored_path points to a nonexistent file,
     rescore() returns skipped=True with a descriptive reason and does NOT
     raise; rescore_all() includes it in the skipped list.

All tests are self-contained.  No real network calls, no real DB on disk.
The stored .eml file is written to the system temp directory and cleaned up
after each test.
"""

from __future__ import annotations

import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


# ─────────────────────────────────────────────────────────────────────────────
# Minimal .eml bytes — valid enough for eml_parser_service to parse
# ─────────────────────────────────────────────────────────────────────────────

_MINIMAL_EML: bytes = (
    b"MIME-Version: 1.0\r\n"
    b"From: test@example.com\r\n"
    b"To: victim@corp.com\r\n"
    b"Subject: Test email\r\n"
    b"Date: Mon, 04 Nov 2026 10:00:00 +0000\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"\r\n"
    b"This is the body.\r\n"
)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _make_analysis(
    analysis_id: int = 1,
    stored_path: str = "",
    status: str = "DONE",
    verdict: str = "benign",
    score: int = 2,
    analyst_label: str | None = "phishing",
    labeled_at: datetime | None = None,
    created_at: datetime | None = None,
) -> MagicMock:
    """Build a minimal EmailAnalysis ORM mock for rescore tests."""
    a = MagicMock()
    a.id = analysis_id
    a.stored_path = stored_path
    a.status = status
    a.verdict = verdict
    a.score = score
    a.analyst_label = analyst_label
    a.labeled_at = labeled_at or _utcnow()
    a.created_at = created_at or _utcnow()
    a.filename = "test.eml"
    # Child relationship collections (empty for scoring-only tests)
    a.urls = []
    a.attachments = []
    a.reasons = []
    # Other fields accessed during rescore
    a.abuse_score = None
    a.abuse_total_reports = None
    a.abuse_country = None
    a.abuse_isp = None
    a.urlscan_status = "no_key"
    a.urlscan_verdict = None
    a.dynamic_attachment_status = "no_key"
    a.dynamic_attachment_verdict = None
    a.dynamic_attachment_score = None
    return a


def _make_session_factory(analysis: MagicMock) -> MagicMock:
    """Return an async_sessionmaker mock that yields sessions returning *analysis*."""
    repo_mock = AsyncMock()
    repo_mock.get_by_id = AsyncMock(return_value=analysis)
    repo_mock.save = AsyncMock(return_value=analysis)

    # execute() used by rescore_all for the DONE query
    scalars_mock = MagicMock()
    scalars_mock.all.return_value = [analysis]
    exec_result = MagicMock()
    exec_result.scalars.return_value = scalars_mock

    session_mock = AsyncMock()
    session_mock.__aenter__ = AsyncMock(return_value=session_mock)
    session_mock.__aexit__ = AsyncMock(return_value=False)
    session_mock.execute = AsyncMock(return_value=exec_result)

    factory = MagicMock()
    factory.return_value = session_mock
    return factory, session_mock, repo_mock


def _make_service(factory: MagicMock) -> "object":
    """Return an AnalysisService with the given session factory."""
    from backend.services.analysis_service import AnalysisService
    return AnalysisService(session_factory=factory)


def _minimal_settings() -> MagicMock:
    """Minimal settings object returned by SettingsRepository.get()."""
    s = MagicMock()
    s.virustotal_key = None
    s.abuseipdb_key = None
    s.shodan_key = None
    s.urlscan_key = None
    s.sandbox_provider = None
    s.sandbox_api_key = None
    s.scoring_weights = {
        "brand_mismatch": 2, "spf_fail": 2, "dkim_fail": 2, "dmarc_fail": 2,
        "header_issue": 1, "url_bad_keyword": 2, "url_ip_host": 3,
        "attachment_executable": 3, "vt_malicious_threshold": 3,
        "vt_malicious_points": 4, "abuseipdb_high_score": 50,
        "abuseipdb_points": 3, "brand_domain_lookalike": 3,
        "brand_domain_lookalike_threshold": 82, "suspicious_tld": 2,
        "punycode_domain": 3, "url_shortener": 1,
        "attachment_double_extension": 4, "body_urgency_keyword": 1,
        "lure_category": 2, "anchor_mismatch": 3,
        "redirect_suspicious": 3, "macro_enabled": 4,
        "embedded_executable": 5, "mime_magic_mismatch": 3,
        "vt_hash_malicious_points": 5,
        "urlscan_malicious": 4, "urlscan_suspicious": 2,
        "dynamic_attachment_malicious": 5, "dynamic_attachment_suspicious": 3,
    }
    s.brand_domains = {}
    s.url_suspicious_keywords = []
    s.suspicious_tlds = []
    s.url_shorteners = []
    s.urgency_keywords = []
    s.active_url_fetch = False
    return s


def _minimal_behavioral_result() -> MagicMock:
    b = MagicMock()
    b.behavioral_score = 0
    b.behavioral_reasons = []
    b.sig_first_time_sender = False
    b.sig_domain_age_anomaly = False
    b.sig_display_name_mismatch = False
    b.sig_reply_chain_break = False
    b.sig_send_time_anomaly = False
    b.domain_age_evidence = None
    b.first_time_sender_evidence = None
    b.reply_chain_break_evidence = None
    b.send_time_anomaly_evidence = None
    b.display_name_mismatch_evidence = None
    return b


def _minimal_bec_result() -> MagicMock:
    b = MagicMock()
    b.bec_score = 0
    b.bec_reasons = []
    b.sig_vip_impersonation = False
    b.sig_financial_request = False
    b.sig_vendor_fraud = False
    b.sig_authority_pressure = False
    b.vip_evidence = None
    b.financial_evidence = None
    return b


def _minimal_att_intel() -> MagicMock:
    i = MagicMock()
    i.is_macro_enabled = False
    i.has_embedded_executable = False
    i.is_archive = False
    i.mime_magic_mismatch = False
    i.file_metadata = None
    i.to_dict.return_value = {}
    return i


# ─────────────────────────────────────────────────────────────────────────────
# Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestRescoreLabelPreservation:
    """analyst_label and labeled_at must survive a rescore."""

    @pytest.mark.asyncio
    async def test_label_unchanged_after_rescore(self):
        """rescore() must not overwrite analyst_label or labeled_at."""
        with tempfile.NamedTemporaryFile(suffix=".eml", delete=False) as f:
            f.write(_MINIMAL_EML)
            eml_path = f.name

        try:
            original_label = "phishing"
            original_labeled_at = datetime(2026, 10, 1, 12, 0, 0, tzinfo=timezone.utc)

            analysis = _make_analysis(
                stored_path=eml_path,
                analyst_label=original_label,
                labeled_at=original_labeled_at,
            )
            factory, session_mock, repo_mock = _make_session_factory(analysis)

            with (
                patch("backend.services.analysis_service.AnalysisRepository",
                      return_value=repo_mock),
                patch("backend.services.analysis_service.SettingsRepository") as mock_sr,
                patch("backend.services.behavioral_signals_service.compute_behavioral_signals",
                      new=AsyncMock(return_value=_minimal_behavioral_result())),
                patch("backend.services.bec_signals_service.compute_bec_signals",
                      new=AsyncMock(return_value=_minimal_bec_result())),
                patch("backend.services.attachment_intelligence_service.analyse_attachment",
                      return_value=_minimal_att_intel()),
            ):
                mock_sr.return_value.get = AsyncMock(return_value=_minimal_settings())

                service = _make_service(factory)
                result = await service.rescore(analysis.id)

            # The save call receives the analysis object — analyst_label must not
            # have been reassigned during rescore.
            assert result["skipped"] is False, f"Unexpected skip: {result['skip_reason']}"
            # analyst_label and labeled_at on the mocked ORM object must be unchanged
            assert analysis.analyst_label == original_label
            assert analysis.labeled_at == original_labeled_at

        finally:
            Path(eml_path).unlink(missing_ok=True)


class TestRescoreNoNetworkCalls:
    """rescore() must make zero calls to any enrichment provider."""

    @pytest.mark.asyncio
    async def test_no_provider_calls(self):
        """No VT, AbuseIPDB, Shodan, urlscan, or sandbox calls during rescore."""
        with tempfile.NamedTemporaryFile(suffix=".eml", delete=False) as f:
            f.write(_MINIMAL_EML)
            eml_path = f.name

        try:
            analysis = _make_analysis(stored_path=eml_path)
            factory, session_mock, repo_mock = _make_session_factory(analysis)

            with (
                patch("backend.services.analysis_service.AnalysisRepository",
                      return_value=repo_mock),
                patch("backend.services.analysis_service.SettingsRepository") as mock_sr,
                patch("backend.services.behavioral_signals_service.compute_behavioral_signals",
                      new=AsyncMock(return_value=_minimal_behavioral_result())),
                patch("backend.services.bec_signals_service.compute_bec_signals",
                      new=AsyncMock(return_value=_minimal_bec_result())),
                patch("backend.services.attachment_intelligence_service.analyse_attachment",
                      return_value=_minimal_att_intel()),
                patch("backend.services.enrichment.virustotal_provider.enrich_urls",
                      new=AsyncMock()) as mock_vt_urls,
                patch("backend.services.enrichment.virustotal_provider.enrich_hashes",
                      new=AsyncMock()) as mock_vt_hashes,
                patch("backend.services.enrichment.abuseipdb_provider.enrich_ip",
                      new=AsyncMock()) as mock_abuse,
                patch("backend.services.enrichment.shodan_provider.enrich_ip",
                      new=AsyncMock()) as mock_shodan,
                patch("backend.services.enrichment.urlscan_provider.detonate_url",
                      new=AsyncMock()) as mock_urlscan,
                patch("backend.services.enrichment.sandbox_provider.submit_for_sandbox",
                      new=AsyncMock()) as mock_sandbox,
            ):
                mock_sr.return_value.get = AsyncMock(return_value=_minimal_settings())

                service = _make_service(factory)
                result = await service.rescore(analysis.id)

            assert result["skipped"] is False, f"Unexpected skip: {result['skip_reason']}"

            # No enrichment provider must have been called
            mock_vt_urls.assert_not_called()
            mock_vt_hashes.assert_not_called()
            mock_abuse.assert_not_called()
            mock_shodan.assert_not_called()
            mock_urlscan.assert_not_called()
            mock_sandbox.assert_not_called()

        finally:
            Path(eml_path).unlink(missing_ok=True)


class TestRescoreMissingFile:
    """rescore() and rescore_all() must skip analyses whose .eml file is absent."""

    @pytest.mark.asyncio
    async def test_single_rescore_skipped_when_file_missing(self):
        """rescore() returns skipped=True when stored_path does not exist."""
        missing_path = str(Path(tempfile.gettempdir()) / "nonexistent_rescore_test.eml")
        # Ensure the file really isn't there
        Path(missing_path).unlink(missing_ok=True)

        analysis = _make_analysis(
            stored_path=missing_path,
            verdict="suspicious",
            score=6,
        )
        factory, session_mock, repo_mock = _make_session_factory(analysis)

        with patch("backend.services.analysis_service.AnalysisRepository",
                   return_value=repo_mock):
            service = _make_service(factory)
            result = await service.rescore(analysis.id)

        assert result["skipped"] is True
        assert "missing" in result["skip_reason"].lower() or "file" in result["skip_reason"].lower()
        # Old verdict/score should still be returned for auditing
        assert result["old_verdict"] == "suspicious"
        assert result["old_score"] == 6
        # New verdict/score must be None (no scoring ran)
        assert result["new_verdict"] is None
        assert result["new_score"] is None

    @pytest.mark.asyncio
    async def test_rescore_all_skips_missing_file(self):
        """rescore_all() reports missing-file analyses in the skipped list."""
        missing_path = str(Path(tempfile.gettempdir()) / "nonexistent_rescore_all_test.eml")
        Path(missing_path).unlink(missing_ok=True)

        analysis = _make_analysis(
            analysis_id=42,
            stored_path=missing_path,
            verdict="benign",
            score=1,
        )
        factory, session_mock, repo_mock = _make_session_factory(analysis)

        with patch("backend.services.analysis_service.AnalysisRepository",
                   return_value=repo_mock):
            service = _make_service(factory)
            result = await service.rescore_all()

        assert result["queued"] == 0
        assert len(result["skipped"]) == 1
        skipped_item = result["skipped"][0]
        assert skipped_item["id"] == 42
        assert skipped_item["skipped"] is True
        assert skipped_item["new_verdict"] is None

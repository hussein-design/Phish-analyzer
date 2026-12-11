"""Tests for the three scoring-precision changes in scoring_service.

1. VT tiered scoring
   - base tier  (≥3 engines, <5):  pts_vt + 0  (default 4)
   - mid tier   (≥5 engines, <10): pts_vt + 1  (default 5)
   - high tier  (≥10 engines):     pts_vt + 2  (default 6)
   - A single URL with 6 engines reaches "suspicious" verdict (score ≥ 5).
   - Only one tier is applied per analysis regardless of URL count.

2. Redirect-chain scoring gate
   - Redirect-only chain (no VT malicious, no raw-IP host, no lookalike):
     → 0 pts, informational reason string.
   - Redirect chain + VT-malicious URL → pts_redirect scored.
   - Redirect chain + raw-IP URL → pts_redirect scored.
   - Redirect chain + lookalike sender → pts_redirect scored.

3. Header-issue (Reply-To / Return-Path) suppression
   - Same registered domain (growth.seceon.com vs seceon.com): 0 pts,
     reason still present.
   - ESP domain (hubspotemail.net): 0 pts, reason still present.
   - Genuinely different domain (attacker.com vs seceon.com): full pts.
   - Non-mismatch issues always score.

   Also: micros0ft-support.com (lookalike) still reaches "phishing".
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from backend.services.scoring_service import (
    compute_score,
    DEFAULT_ESP_DOMAINS,
    _registered_domain,
    _is_esp_domain,
    _should_score_header_issue,
)


# ─────────────────────────────────────────────────────────────────────────────
# Shared fixtures
# ─────────────────────────────────────────────────────────────────────────────

def _base_weights() -> dict:
    return {
        "brand_mismatch": 2, "spf_fail": 2, "dkim_fail": 2,
        "dmarc_fail": 2, "header_issue": 1, "url_bad_keyword": 2,
        "url_ip_host": 3, "attachment_executable": 3,
        "vt_malicious_threshold": 3, "vt_malicious_points": 4,
        "abuseipdb_high_score": 50, "abuseipdb_points": 3,
        "brand_domain_lookalike": 3, "brand_domain_lookalike_threshold": 82,
        "suspicious_tld": 2, "punycode_domain": 3, "url_shortener": 1,
        "attachment_double_extension": 4, "body_urgency_keyword": 1,
        "lure_category": 2, "anchor_mismatch": 3,
        "redirect_suspicious": 3, "macro_enabled": 4,
        "embedded_executable": 5, "mime_magic_mismatch": 3,
        "vt_hash_malicious_points": 5,
        "urlscan_malicious": 4, "urlscan_suspicious": 2,
        "dynamic_attachment_malicious": 5, "dynamic_attachment_suspicious": 3,
    }


def _score(
    *,
    header_issues=None,
    urls=None,
    from_domain="example.com",
    from_addr="sender@example.com",
    brand_domains=None,
    extra_weights=None,
) -> dict:
    weights = _base_weights()
    if extra_weights:
        weights.update(extra_weights)
    return compute_score(
        from_addr=from_addr,
        from_domain=from_domain,
        auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        header_issues=header_issues or [],
        urls=urls or [],
        attachments=[],
        abuse_result={},
        sender_ip=None,
        body_text="",
        scoring_weights=weights,
        brand_domains=brand_domains or {},
        url_suspicious_keywords=[],
        suspicious_tlds=[],
        url_shorteners=[],
        urgency_keywords=[],
    )


def _url(url="http://evil.com", vt_malicious=0, is_redirect_suspicious=False):
    return {
        "url": url,
        "vt_malicious": vt_malicious,
        "vt_harmless": 0,
        "vt_suspicious": 0,
        "is_suspicious_keyword": False,
        "is_ip_host": False,
        "is_shortener": False,
        "is_suspicious_tld": False,
        "is_punycode": False,
        "is_redirect_suspicious": is_redirect_suspicious,
        "expanded_url": None,
        "page_title": None,
        "redirect_count": 0,
        "final_status_code": None,
    }


# ─────────────────────────────────────────────────────────────────────────────
# 1. VT tiered scoring
# ─────────────────────────────────────────────────────────────────────────────

class TestVtTieredScoring:

    def test_below_threshold_no_points(self):
        result = _score(urls=[_url(vt_malicious=2)])
        assert result["score"] == 0

    def test_base_tier_exactly_threshold(self):
        """3 engines (= default vt_thresh) → base tier, pts_vt = 4."""
        result = _score(urls=[_url(vt_malicious=3)])
        assert result["score"] == 4

    def test_base_tier_four_engines(self):
        """4 engines (< 5) → base tier, pts_vt = 4."""
        result = _score(urls=[_url(vt_malicious=4)])
        assert result["score"] == 4

    def test_mid_tier_five_engines(self):
        """5 engines → mid tier, pts_vt + 1 = 5."""
        result = _score(urls=[_url(vt_malicious=5)])
        assert result["score"] == 5

    def test_mid_tier_nine_engines(self):
        """9 engines (< 10) → mid tier, pts_vt + 1 = 5."""
        result = _score(urls=[_url(vt_malicious=9)])
        assert result["score"] == 5

    def test_high_tier_ten_engines(self):
        """10 engines → high tier, pts_vt + 2 = 6."""
        result = _score(urls=[_url(vt_malicious=10)])
        assert result["score"] == 6

    def test_high_tier_many_engines(self):
        """50 engines → high tier, pts_vt + 2 = 6."""
        result = _score(urls=[_url(vt_malicious=50)])
        assert result["score"] == 6

    def test_single_url_6_engines_reaches_suspicious(self):
        """A single URL flagged by 6 engines scores 5 → verdict suspicious.

        This is the '72-style' test: previously 5 engines → 4 pts (benign),
        now 6 engines → 5 pts → suspicious.
        """
        result = _score(urls=[_url(vt_malicious=6)])
        assert result["score"] == 5
        assert result["verdict"] == "suspicious"

    def test_scored_once_despite_multiple_urls(self):
        """Three matching URLs still produce only one VT score entry."""
        urls = [
            _url("http://evil1.com", vt_malicious=5),
            _url("http://evil2.com", vt_malicious=6),
            _url("http://evil3.com", vt_malicious=7),
        ]
        result = _score(urls=urls)
        # First hit (5 engines) → mid tier → 5 pts; no triple-count
        assert result["score"] == 5
        vt_reasons = [r for r in result["reasons"] if "VirusTotal" in r and "flagged" in r]
        assert len(vt_reasons) == 1

    def test_high_tier_scored_once(self):
        """10-engine hit scored once even with a second URL at 3 engines."""
        urls = [
            _url("http://really-bad.com", vt_malicious=10),
            _url("http://also-bad.com", vt_malicious=3),
        ]
        result = _score(urls=urls)
        assert result["score"] == 6   # high tier only, scored once


# ─────────────────────────────────────────────────────────────────────────────
# 2. Redirect-chain scoring gate
# ─────────────────────────────────────────────────────────────────────────────

class TestRedirectChainGate:

    def test_redirect_only_chain_no_points(self):
        """Tracking redirect with clean final destination: 0 pts, informational reason."""
        urls = [_url("http://tracking.example.com/r?id=123", is_redirect_suspicious=True)]
        result = _score(urls=urls)
        # No VT malicious, no IP host, no lookalike → redirect not scored
        assert result["score"] == 0
        # Reason string must still be present
        redirect_reasons = [r for r in result["reasons"] if "redirect" in r.lower()]
        assert redirect_reasons, "Redirect informational reason must be present"
        assert "informational" in redirect_reasons[0].lower()

    def test_redirect_with_vt_malicious_scores(self):
        """Redirect chain + VT-malicious URL → pts_redirect scored."""
        urls = [
            _url("http://tracking.example.com/r", is_redirect_suspicious=True, vt_malicious=4),
        ]
        result = _score(urls=urls)
        # VT pts (4, base tier) + redirect pts (3) = 7
        assert result["score"] == 7
        scored = [r for r in result["reasons"] if "Suspicious redirect" in r and "informational" not in r]
        assert scored

    def test_redirect_with_ip_host_scores(self):
        """Redirect chain + raw-IP URL → pts_redirect scored."""
        urls = [
            # Raw-IP URL that is also the redirect source
            {"url": "http://1.2.3.4/evil", "vt_malicious": 0, "vt_harmless": 0,
             "vt_suspicious": 0, "is_suspicious_keyword": False, "is_ip_host": False,
             "is_shortener": False, "is_suspicious_tld": False, "is_punycode": False,
             "is_redirect_suspicious": True, "expanded_url": None, "page_title": None,
             "redirect_count": 1, "final_status_code": 200},
        ]
        result = _score(urls=urls)
        # ip_host is set by compute_score scanning the host → 3 pts
        # redirect is flagged final (ip_host_hit is set) → 3 pts
        # total = 6
        assert result["score"] == 6
        scored_redir = [r for r in result["reasons"]
                        if "redirect" in r.lower() and "informational" not in r.lower()]
        assert scored_redir

    def test_redirect_with_lookalike_sender_scores(self):
        """Redirect chain + lookalike sender domain → pts_redirect scored."""
        # micros0ft-support.com should trigger lookalike against microsoft.com
        brand = {"microsoft": ["microsoft.com"]}
        urls = [_url("http://tracking.redir.com/r", is_redirect_suspicious=True)]
        result = compute_score(
            from_addr="Support <help@micros0ft-support.com>",
            from_domain="micros0ft-support.com",
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            header_issues=[],
            urls=urls,
            attachments=[],
            abuse_result={},
            sender_ip=None,
            body_text="",
            scoring_weights=_base_weights(),
            brand_domains=brand,
            url_suspicious_keywords=[],
            suspicious_tlds=[],
            url_shorteners=[],
            urgency_keywords=[],
        )
        # lookalike fires → is_lookalike_domain = True → redirect scores
        assert result["header_flags"]["is_lookalike_domain"] is True
        scored_redir = [r for r in result["reasons"]
                        if "redirect" in r.lower() and "informational" not in r.lower()]
        assert scored_redir, "Redirect should score when sender is a lookalike"

    def test_redirect_not_present_no_effect(self):
        """No redirect flag → no redirect reason at all."""
        result = _score(urls=[_url()])
        redirect_reasons = [r for r in result["reasons"] if "redirect" in r.lower()]
        assert not redirect_reasons


# ─────────────────────────────────────────────────────────────────────────────
# 3. Header-issue suppression helpers
# ─────────────────────────────────────────────────────────────────────────────

class TestRegisteredDomainHelper:

    def test_subdomain_returns_root(self):
        assert _registered_domain("growth.seceon.com") == "seceon.com"

    def test_root_domain_unchanged(self):
        assert _registered_domain("seceon.com") == "seceon.com"

    def test_deep_subdomain(self):
        assert _registered_domain("a.b.c.evil.com") == "evil.com"

    def test_single_label(self):
        assert _registered_domain("localhost") == "localhost"

    def test_none(self):
        assert _registered_domain(None) == ""

    # ── multi-part suffix (co.za) ─────────────────────────────────────────────

    def test_co_za_two_different_domains_not_equal(self):
        """stedone.co.za and evil.co.za are different registered domains."""
        assert _registered_domain("stedone.co.za") != _registered_domain("evil.co.za")

    def test_co_za_subdomain_same_as_apex(self):
        """shop.stedone.co.za shares the registered domain stedone.co.za."""
        assert _registered_domain("shop.stedone.co.za") == _registered_domain("stedone.co.za")

    def test_co_za_registered_domain_includes_label(self):
        assert _registered_domain("stedone.co.za") == "stedone.co.za"

    def test_co_uk_registered_domain(self):
        assert _registered_domain("bbc.co.uk") == "bbc.co.uk"

    def test_co_uk_subdomain(self):
        assert _registered_domain("news.bbc.co.uk") == "bbc.co.uk"

    def test_co_uk_bare_suffix_returned_as_is(self):
        """A bare 'co.uk' with no registrable label is returned as-is."""
        assert _registered_domain("co.uk") == "co.uk"

    def test_com_au_registered_domain(self):
        assert _registered_domain("example.com.au") == "example.com.au"

    def test_com_au_subdomain(self):
        assert _registered_domain("mail.example.com.au") == "example.com.au"

    def test_org_uk(self):
        assert _registered_domain("charity.org.uk") == "charity.org.uk"

    def test_org_uk_subdomain(self):
        assert _registered_domain("www.charity.org.uk") == "charity.org.uk"


class TestEspDomainHelper:

    def test_exact_match(self):
        assert _is_esp_domain("hubspotemail.net", DEFAULT_ESP_DOMAINS) is True

    def test_sendgrid_exact(self):
        assert _is_esp_domain("sendgrid.net", DEFAULT_ESP_DOMAINS) is True

    def test_non_esp(self):
        assert _is_esp_domain("attacker.com", DEFAULT_ESP_DOMAINS) is False

    def test_none(self):
        assert _is_esp_domain(None, DEFAULT_ESP_DOMAINS) is False


class TestShouldScoreHeaderIssue:

    def _from_domain(self):
        return "seceon.com"

    def test_non_mismatch_issue_always_scores(self):
        """Any issue that is not a Reply-To/Return-Path mismatch always scores."""
        assert _should_score_header_issue(
            "SPF failed for this message", self._from_domain(), DEFAULT_ESP_DOMAINS
        ) is True

    def test_same_registered_domain_no_score(self):
        """growth.seceon.com shares registered domain with seceon.com → suppress."""
        issue = "Reply-To domain (growth.seceon.com) differs from From domain (seceon.com)"
        assert _should_score_header_issue(issue, "seceon.com", DEFAULT_ESP_DOMAINS) is False

    def test_return_path_same_registered_domain_no_score(self):
        issue = "Return-Path domain (bounce.seceon.com) differs from From domain (seceon.com)"
        assert _should_score_header_issue(issue, "seceon.com", DEFAULT_ESP_DOMAINS) is False

    def test_esp_domain_no_score(self):
        """hubspotemail.net is an ESP → suppress scoring."""
        issue = "Return-Path domain (hubspotemail.net) differs from From domain (seceon.com)"
        assert _should_score_header_issue(issue, "seceon.com", DEFAULT_ESP_DOMAINS) is False

    def test_attacker_domain_scores(self):
        """attacker.com is not same-reg-domain and not ESP → score."""
        issue = "Reply-To domain (attacker.com) differs from From domain (seceon.com)"
        assert _should_score_header_issue(issue, "seceon.com", DEFAULT_ESP_DOMAINS) is True

    def test_sendgrid_subdomain_suppressed(self):
        """A sub-domain of sendgrid.net used as bounce address → suppress."""
        issue = "Return-Path domain (em1234.sendgrid.net) differs from From domain (brand.com)"
        assert _should_score_header_issue(issue, "brand.com", DEFAULT_ESP_DOMAINS) is False


# ─────────────────────────────────────────────────────────────────────────────
# 3b. Header-issue suppression in full compute_score()
# ─────────────────────────────────────────────────────────────────────────────

class TestHeaderIssueSuppression:

    def test_same_registered_domain_zero_points_reason_present(self):
        """Same-registered-domain mismatch: 0 pts but reason still in list."""
        issue = "Reply-To domain (growth.seceon.com) differs from From domain (seceon.com)"
        result = _score(header_issues=[issue], from_domain="seceon.com")
        assert result["score"] == 0
        assert any("Reply-To domain" in r for r in result["reasons"])

    def test_esp_domain_zero_points_reason_present(self):
        """ESP-domain mismatch: 0 pts but reason still in list."""
        issue = "Return-Path domain (hubspotemail.net) differs from From domain (brand.com)"
        result = _score(header_issues=[issue], from_domain="brand.com")
        assert result["score"] == 0
        assert any("Return-Path domain" in r for r in result["reasons"])

    def test_attacker_domain_full_points(self):
        """Genuinely different domain: 1 pt (pts_header_issue)."""
        issue = "Reply-To domain (attacker.com) differs from From domain (seceon.com)"
        result = _score(header_issues=[issue], from_domain="seceon.com")
        assert result["score"] == 1

    def test_non_mismatch_issue_always_scores(self):
        """A generic header issue (non-mismatch) always scores."""
        result = _score(header_issues=["Unusual MIME boundary detected"])
        assert result["score"] == 1

    def test_sendgrid_return_path_zero_points(self):
        """sendgrid.net Return-Path mismatch → 0 pts."""
        issue = "Return-Path domain (sendgrid.net) differs from From domain (realco.com)"
        result = _score(header_issues=[issue], from_domain="realco.com")
        assert result["score"] == 0

    def test_multiple_issues_mixed(self):
        """Two issues: one ESP (0 pts), one attacker (1 pt) → total 1."""
        issues = [
            "Return-Path domain (amazonses.com) differs from From domain (brand.com)",
            "Reply-To domain (steal.example.com) differs from From domain (brand.com)",
        ]
        result = _score(header_issues=issues, from_domain="brand.com")
        assert result["score"] == 1  # only attacker.com issue scores
        assert len(result["reasons"]) == 2  # both present as reasons


# ─────────────────────────────────────────────────────────────────────────────
# 4. micros0ft-support.com still reaches phishing verdict
# ─────────────────────────────────────────────────────────────────────────────

class TestLookalikeSenderPhishing:

    _brand = {"microsoft": ["microsoft.com", "live.com", "office.com"]}

    def _score_lookalike(self, from_domain: str, extra_urls=None) -> dict:
        urls = extra_urls or []
        return compute_score(
            from_addr=f"Microsoft Support <support@{from_domain}>",
            from_domain=from_domain,
            auth={"spf": "fail", "dkim": "fail", "dmarc": "fail"},
            header_issues=[],
            urls=urls,
            attachments=[],
            abuse_result={},
            sender_ip=None,
            body_text="",
            scoring_weights=_base_weights(),
            brand_domains=self._brand,
            url_suspicious_keywords=[],
            suspicious_tlds=[],
            url_shorteners=[],
            urgency_keywords=[],
        )

    def test_micros0ft_support_is_phishing(self):
        """micros0ft-support.com is a typosquat → lookalike + auth fails → phishing."""
        result = self._score_lookalike("micros0ft-support.com")
        assert result["header_flags"]["is_lookalike_domain"] is True, (
            "micros0ft-support.com must be detected as a lookalike"
        )
        # lookalike=3, brand-in-display=2, dmarc_fail=2, spf_fail=2, dkim_fail=2 → 11
        assert result["verdict"] == "phishing", (
            f"Expected phishing, got {result['verdict']} (score={result['score']})"
        )
        assert result["score"] >= 9

    def test_microsoft_com_not_flagged(self):
        """microsoft.com itself must not be flagged as a lookalike."""
        result = self._score_lookalike("microsoft.com")
        assert result["header_flags"]["is_lookalike_domain"] is False

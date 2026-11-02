"""Tests for Microsoft brand-domain exemptions in find_lookalike_domain().

Covers:
- .microsoft branded TLD (e.g. teams.mail.microsoft) — must NOT be flagged
- microsoftonline.com, office365.com, sharepoint.com — must NOT be flagged
- micros0ft-support.com (leetspeak typosquat) — must still be flagged
- microsoft-login.com (combosquat) — must still be flagged

These tests use the DEFAULT_BRAND_DOMAINS dict, which is the authoritative
legit-domain list seeded into the DB on first run.  Tests pass the dict
directly to find_lookalike_domain() so they require no DB or app startup.
"""

from __future__ import annotations

from backend.core.defaults import DEFAULT_BRAND_DOMAINS
from backend.services.threat_signals import find_lookalike_domain

# Threshold used project-wide (DEFAULT_SCORING_WEIGHTS["brand_domain_lookalike_threshold"])
_THRESHOLD = 82


def _check(domain: str):
    """Call find_lookalike_domain with the real DEFAULT_BRAND_DOMAINS."""
    return find_lookalike_domain(domain, DEFAULT_BRAND_DOMAINS, _THRESHOLD)


# ── Legitimate Microsoft domains — must NOT be flagged ───────────────────────

class TestMicrosoftLegitExemptions:
    def test_microsoft_com_not_flagged(self):
        assert _check("microsoft.com") is None

    def test_subdomain_microsoft_com_not_flagged(self):
        """mail.microsoft.com is a real Microsoft subdomain."""
        assert _check("mail.microsoft.com") is None

    def test_live_com_not_flagged(self):
        assert _check("live.com") is None

    def test_office_com_not_flagged(self):
        assert _check("office.com") is None

    def test_microsoftonline_com_not_flagged(self):
        """microsoftonline.com hosts Azure AD / M365 sign-in."""
        assert _check("microsoftonline.com") is None

    def test_subdomain_microsoftonline_com_not_flagged(self):
        """login.microsoftonline.com is the real Azure AD login endpoint."""
        assert _check("login.microsoftonline.com") is None

    def test_office365_com_not_flagged(self):
        assert _check("office365.com") is None

    def test_subdomain_office365_com_not_flagged(self):
        assert _check("smtp.office365.com") is None

    def test_sharepoint_com_not_flagged(self):
        assert _check("sharepoint.com") is None

    def test_subdomain_sharepoint_com_not_flagged(self):
        assert _check("contoso.sharepoint.com") is None

    # ── .microsoft branded TLD ────────────────────────────────────────────────

    def test_bare_microsoft_tld_not_flagged(self):
        """A domain whose only label is 'microsoft' (the TLD itself)."""
        assert _check("microsoft") is None

    def test_teams_mail_microsoft_not_flagged(self):
        """teams.mail.microsoft lives under the .microsoft branded TLD — must
        NOT be flagged as a lookalike of microsoft.com."""
        assert _check("teams.mail.microsoft") is None, (
            "teams.mail.microsoft was wrongly flagged as a lookalike; "
            "the .microsoft branded TLD should be fully exempt."
        )

    def test_single_label_microsoft_tld_not_flagged(self):
        """outlook.microsoft — single subdomain under .microsoft TLD."""
        assert _check("outlook.microsoft") is None


# ── Typosquats and combosquats — must still be flagged ───────────────────────

class TestMicrosoftAttackerDomains:
    def test_leetspeak_typosquat_flagged(self):
        """micros0ft-support.com uses '0' for 'o' — classic typosquat."""
        result = _check("micros0ft-support.com")
        assert result is not None, (
            "micros0ft-support.com was NOT flagged — typosquat detection broken."
        )
        brand, _ = result
        assert brand == "microsoft"

    def test_combosquat_flagged(self):
        """microsoft-login.com contains the brand token in a non-exempt domain."""
        result = _check("microsoft-login.com")
        assert result is not None, (
            "microsoft-login.com was NOT flagged — combosquat detection broken."
        )
        brand, _ = result
        assert brand == "microsoft"

    def test_hyphen_prefix_combosquat_flagged(self):
        """support-microsoft.com — brand token present, not in legit list."""
        result = _check("support-microsoft.com")
        assert result is not None, (
            "support-microsoft.com was NOT flagged — combosquat detection broken."
        )

    def test_subdomain_of_attacker_domain_still_flagged(self):
        """login.micros0ft.com — subdomain of a typosquat, not of microsoft.com."""
        result = _check("login.micros0ft.com")
        assert result is not None, (
            "login.micros0ft.com was NOT flagged as a typosquat."
        )

    def test_similar_but_unrelated_domain_flagged(self):
        """microsft.com — high similarity to microsoft.com (one char deleted)."""
        result = _check("microsft.com")
        assert result is not None, "microsft.com (missing 'o') should be flagged"
        assert result[0] == "microsoft"

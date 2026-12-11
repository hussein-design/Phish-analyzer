"""Rules engine. Ports compute_score() from the original CLI and extends it
with several signals the CLI never had: lookalike/typosquat sender domains,
punycode/IDN homographs, suspicious TLDs, URL shorteners, dangerous/double
file extensions, and urgency language in the body. Reads weights from the
app_settings DB row (via the caller) instead of config.yaml.

Every url/attachment row-dict is mutated in place to record which indicator
tripped a rule, so the caller can persist those flags onto
UrlIndicator/AttachmentIndicator rows.

Scoring precision rules (applied on top of base weights):
  - VirusTotal malicious URL: base pts when ≥ vt_thresh; +1 bonus at ≥ 5 engines;
    +2 bonus at ≥ 10 engines (net: base+1 and base+2 respectively).
  - Suspicious redirect chain: points only when the final destination is also
    flagged (VT malicious, raw-IP host, or brand/look-alike mismatch). A
    tracking-only redirect chain that resolves to a clean domain scores 0 pts
    but the reason is still appended as informational.
  - Return-Path/From and Reply-To/From domain mismatches: no points when the
    two domains share a registered domain (last two labels), or when the
    mismatching domain belongs to a known ESP (configurable via
    ``esp_domains`` key in scoring_weights, defaulting to
    DEFAULT_ESP_DOMAINS). The reason string is still appended as
    informational so analysts can see it.
"""

from __future__ import annotations

import re

from backend.services import threat_signals

VERDICT_PHISHING = "phishing"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_BENIGN = "benign"

_IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# ── ESP allowlist ─────────────────────────────────────────────────────────────
# Domains used by legitimate Email Service Providers that routinely appear as
# Return-Path / bounce-address domains even when the From domain is the brand's
# own domain.  Scoring a Return-Path mismatch for these would produce
# false-positives on every marketing or transactional email sent through a
# reputable ESP.
#
# !! FALSE-POSITIVE RISK !!  A phisher who manages to abuse one of these ESPs
# (sending through SendGrid, etc.) will have the Return-Path mismatch
# suppressed.  Mitigation: the other signals (VT, lookalike domain, BEC) still
# fire independently.  The ESP list is intentionally narrow and kept to
# well-known providers; add only providers with strict abuse-reporting policies.
DEFAULT_ESP_DOMAINS: frozenset[str] = frozenset({
    "hubspotemail.net",
    "constantcontact.com",
    "sendgrid.net",
    "mailchimp.com",
    "sendersrv.com",
    "amazonses.com",
    "qwikcilver.com",
    # common SendGrid bounce-address sub-domains
    "em.example.com",   # placeholder pattern — callers supply via config
})


def _url_host(url: str) -> str:
    after_scheme = url.split("://", 1)[-1]
    return after_scheme.split("/", 1)[0].split(":", 1)[0]


# Known two-label public suffixes (second-level TLDs).  When the last two
# labels of a domain match one of these, the registered domain is the three
# labels to the right of any further subdomains — e.g.
#   shops.co.uk  → shops.co.uk  (the registrable part)
#   news.bbc.co.uk → bbc.co.uk
#
# tldextract is not a current dependency; this built-in list covers the
# most common multi-part PSL entries seen in enterprise email analysis.
# It is intentionally narrow — false negatives (treating a 2-label PSL
# entry as a single-label TLD) are much safer than false positives.
#
# Add entries here if a new region becomes relevant; keep sorted.
_TWO_LABEL_SUFFIXES: frozenset[str] = frozenset({
    "ac.uk",
    "co.in",
    "co.jp",
    "co.nz",
    "co.uk",
    "co.za",
    "com.au",
    "com.br",
    "com.cn",
    "com.my",
    "com.sg",
    "gov.uk",
    "ne.jp",
    "or.jp",
    "org.uk",
})


def _registered_domain(domain: str | None) -> str:
    """Return the registered domain of *domain*, respecting multi-part suffixes.

    Examples:
        growth.seceon.com   → seceon.com
        seceon.com          → seceon.com
        news.bbc.co.uk      → bbc.co.uk
        stedone.co.za       → stedone.co.za
        evil.co.za          → evil.co.za   (different from stedone.co.za)
        mail.google.co.uk   → google.co.uk

    When the last two labels form a known two-label public suffix (e.g. co.uk,
    co.za) the registered domain is label[-3] + suffix; otherwise it is the
    standard last-two-labels.  A bare suffix with no label in front
    (e.g. "co.uk" submitted directly) is returned as-is.
    """
    if not domain:
        return ""
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) == 1:
        return labels[0]

    suffix_candidate = ".".join(labels[-2:])
    if suffix_candidate in _TWO_LABEL_SUFFIXES:
        # Need at least one label in front of the 2-label suffix
        if len(labels) >= 3:
            return ".".join(labels[-3:])
        # Bare suffix (e.g. "co.uk" with no registrable label) — return as-is
        return suffix_candidate

    # Standard case: registered domain = last two labels
    return suffix_candidate


def _is_esp_domain(domain: str | None, esp_set: frozenset[str]) -> bool:
    """Return True if *domain* or any of its parent domains is in *esp_set*."""
    if not domain:
        return False
    domain = domain.lower()
    parts = domain.split(".")
    # Check the full domain and each progressively shorter suffix.
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in esp_set:
            return True
    return False


def _should_score_header_issue(
    issue: str,
    from_domain: str | None,
    esp_set: frozenset[str],
) -> bool:
    """Return True only when a Reply-To / Return-Path mismatch header issue
    should contribute points to the score.

    Returns False (informational-only, no points) when:
      (a) the mismatching domain shares a registered domain with *from_domain*
          (e.g. growth.seceon.com vs seceon.com), OR
      (b) the mismatching domain is a known ESP domain.

    Returns True for all other issue strings (including non-mismatch issues).

    !! FALSE-POSITIVE note: a phisher who also controls a subdomain of the
    victim's brand domain (registered-domain match) or sends through a major
    ESP would have this suppressed.  Both are edge cases; other signals still
    fire independently.  Document in README if adding new ESP entries.
    """
    # Only applies to the two mismatch patterns produced by analyze_headers()
    _MISMATCH_PREFIX = (
        "Reply-To domain (",
        "Return-Path domain (",
    )
    if not any(issue.startswith(p) for p in _MISMATCH_PREFIX):
        return True  # not a mismatch issue — score normally

    # Extract the domain inside the first parenthesis pair
    # e.g. "Reply-To domain (growth.seceon.com) differs from From domain (seceon.com)"
    m = re.search(r"\(([^)]+)\)", issue)
    if not m:
        return True  # can't parse — be conservative and score
    mismatch_domain = m.group(1).lower()

    # Suppression rule (a): same registered domain
    if (from_domain and
            _registered_domain(mismatch_domain) == _registered_domain(from_domain)):
        return False

    # Suppression rule (b): known ESP domain
    if _is_esp_domain(mismatch_domain, esp_set):
        return False

    return True


def compute_score(
    *,
    from_addr: str | None,
    from_domain: str | None,
    auth: dict,
    header_issues: list[str],
    urls: list[dict],
    attachments: list[dict],
    abuse_result: dict,
    sender_ip: str | None,
    body_text: str,
    scoring_weights: dict,
    brand_domains: dict,
    url_suspicious_keywords: list[str],
    suspicious_tlds: list[str],
    url_shorteners: list[str],
    urgency_keywords: list[str],
    # Phase 1 additions — optional so old callers don't break
    lure_categories: list[dict] | None = None,
    anchor_mismatches: list[dict] | None = None,
    # Phase 1 dynamic analysis additions — optional; None means "not run"
    url_detonation_result: dict | None = None,
    attachment_detonation_result: dict | None = None,
    # Phase 2 behavioral analysis — optional; None means "not run".
    # Pass the BehavioralResult namedtuple (or a plain dict with the same
    # keys) returned by behavioral_signals_service.compute_behavioral_signals().
    # behavioral_score is intentionally NOT merged into the combined score here:
    # behavioral signals are surfaced as a third independent column so the user
    # can see exactly how much of the total comes from content vs. behaviour.
    behavioral_result: "object | None" = None,
    # Phase 3 BEC detection — optional; None means "not run".
    # Pass the BecResult namedtuple (or dict) from bec_signals_service.
    bec_result: "object | None" = None,
) -> dict:
    score = 0
    reasons: list[str] = []

    pts_brand_mismatch = scoring_weights.get("brand_mismatch", 2)
    pts_spf_fail = scoring_weights.get("spf_fail", 2)
    pts_dkim_fail = scoring_weights.get("dkim_fail", 2)
    pts_dmarc_fail = scoring_weights.get("dmarc_fail", 2)
    pts_header_issue = scoring_weights.get("header_issue", 1)
    pts_url_keyword = scoring_weights.get("url_bad_keyword", 2)
    pts_url_ip_host = scoring_weights.get("url_ip_host", 3)
    pts_attach_exec = scoring_weights.get("attachment_executable", 3)
    vt_thresh = scoring_weights.get("vt_malicious_threshold", 3)
    vt_pts = scoring_weights.get("vt_malicious_points", 4)
    abuse_thresh = scoring_weights.get("abuseipdb_high_score", 50)
    abuse_pts = scoring_weights.get("abuseipdb_points", 3)
    pts_lookalike = scoring_weights.get("brand_domain_lookalike", 3)
    lookalike_threshold = scoring_weights.get("brand_domain_lookalike_threshold", 82)
    pts_suspicious_tld = scoring_weights.get("suspicious_tld", 2)
    pts_punycode = scoring_weights.get("punycode_domain", 3)
    pts_url_shortener = scoring_weights.get("url_shortener", 1)
    pts_double_ext = scoring_weights.get("attachment_double_extension", 4)
    pts_urgency = scoring_weights.get("body_urgency_keyword", 1)
    pts_lure_category = scoring_weights.get("lure_category", 2)
    pts_anchor_mismatch = scoring_weights.get("anchor_mismatch", 3)
    pts_macro_enabled = scoring_weights.get("macro_enabled", 4)
    pts_embedded_exe = scoring_weights.get("embedded_executable", 5)
    pts_mime_mismatch = scoring_weights.get("mime_magic_mismatch", 3)
    pts_vt_hash = scoring_weights.get("vt_hash_malicious_points", 5)
    pts_redirect_suspicious = scoring_weights.get("redirect_suspicious", 3)
    # Phase 1 dynamic analysis weights
    pts_urlscan_malicious   = scoring_weights.get("urlscan_malicious", 4)
    pts_urlscan_suspicious  = scoring_weights.get("urlscan_suspicious", 2)
    pts_dyn_att_malicious   = scoring_weights.get("dynamic_attachment_malicious", 5)
    pts_dyn_att_suspicious  = scoring_weights.get("dynamic_attachment_suspicious", 3)

    # ESP allowlist — configurable; defaults to DEFAULT_ESP_DOMAINS.
    # Callers may override by adding an "esp_domains" list to scoring_weights.
    _esp_override = scoring_weights.get("esp_domains")
    _esp_set: frozenset[str] = (
        frozenset(d.lower() for d in _esp_override)
        if isinstance(_esp_override, (list, tuple, set, frozenset))
        else DEFAULT_ESP_DOMAINS
    )

    from_addr = from_addr or ""

    # Brand impersonation via display name (requires the brand name to
    # appear in the From display, e.g. "Microsoft Support" <bad@evil.com>).
    if "@" in from_addr and from_domain:
        display_lower = from_addr.lower()
        for brand, legit_domains in brand_domains.items():
            if brand.lower() in display_lower:
                if not any(ld.lower() in from_domain for ld in legit_domains):
                    score += pts_brand_mismatch
                    reasons.append(
                        f"Brand '{brand}' in display but sender domain "
                        f"'{from_domain}' not in legit domains {legit_domains}"
                    )
                break

    # Lookalike/typosquat/combosquat sender domain -- catches spoofs even
    # when the brand name never appears in the display name at all.
    is_lookalike_domain = False
    lookalike_of: str | None = None
    lookalike = threat_signals.find_lookalike_domain(
        from_domain, brand_domains, lookalike_threshold
    )
    if lookalike:
        brand, legit = lookalike
        is_lookalike_domain = True
        lookalike_of = legit
        score += pts_lookalike
        reasons.append(
            f"Sender domain '{from_domain}' closely resembles legitimate "
            f"domain '{legit}' ({brand}) without being it"
        )

    is_punycode_domain = threat_signals.is_punycode_domain(from_domain)
    if is_punycode_domain:
        score += pts_punycode
        reasons.append(
            f"Sender domain '{from_domain}' uses punycode encoding "
            f"(possible IDN homograph spoof)"
        )

    is_suspicious_sender_tld = threat_signals.is_suspicious_tld(from_domain, suspicious_tlds)
    if is_suspicious_sender_tld:
        score += pts_suspicious_tld
        reasons.append(f"Sender domain '{from_domain}' uses a commonly abused TLD")

    # Auth failures
    # DMARC is scored independently of SPF/DKIM — it is the authoritative
    # aggregate verdict and is never suppressed.
    if auth.get("dmarc") == "fail":
        score += pts_dmarc_fail
        reasons.append("DMARC failed for this message")

    # SPF and DKIM are only scored when DMARC did NOT pass.
    # Rationale: DMARC pass means the receiving MTA has already verified the
    # message is aligned with the sender's policy, so individual SPF/DKIM
    # failures are either expected (DKIM re-sign by a mailing-list forwarder)
    # or informational (body hash changed in transit).  Scoring them on top of
    # a DMARC pass would double-penalise legitimate forwarded mail.
    #
    # dkim="none" means the message was not signed — treated as unsigned, not
    # as a cryptographic failure.  No points are added.
    dmarc_passed = auth.get("dmarc") == "pass"

    if auth.get("spf") == "fail":
        if dmarc_passed:
            # Informational only — record evidence but do not add points
            reasons.append(
                "SPF failed but DMARC passed; message alignment verified by DMARC"
            )
        else:
            score += pts_spf_fail
            reasons.append("SPF failed for this message")

    dkim_val = auth.get("dkim")
    if dkim_val == "fail":
        if dmarc_passed:
            # DKIM body-hash failure after DMARC pass is almost always a
            # forwarding / mailing-list modification, not an attack.
            reasons.append(
                "DKIM failed (body hash did not verify) but DMARC passed; "
                "likely modified in transit"
            )
        else:
            score += pts_dkim_fail
            reasons.append("DKIM failed for this message")
    # dkim="none" → message unsigned; no points, no reason string

    # Header issues — Reply-To/Return-Path mismatches are always appended as
    # informational reasons, but only score points when neither suppression
    # rule applies (same registered domain, or known ESP).
    for issue in header_issues:
        if _should_score_header_issue(issue, from_domain, _esp_set):
            score += pts_header_issue
        reasons.append(issue)

    # URL-based checks. Every qualifying URL gets its own flag set (so each
    # indicator row reflects its own state), but each rule only contributes
    # its point value once per analysis, not once per matching URL.
    keyword_hit = ip_host_hit = shortener_hit = url_tld_hit = url_punycode_hit = None
    redirect_suspicious_hit = None

    for u in urls:
        host = _url_host(u["url"])

        if any(k.lower() in u["url"].lower() for k in url_suspicious_keywords):
            u["is_suspicious_keyword"] = True
            keyword_hit = keyword_hit or u["url"]

        if _IP_HOST_RE.match(host):
            u["is_ip_host"] = True
            ip_host_hit = ip_host_hit or u["url"]

        if threat_signals.is_url_shortener(u["url"], url_shorteners):
            u["is_shortener"] = True
            shortener_hit = shortener_hit or u["url"]

        if threat_signals.is_suspicious_tld(host, suspicious_tlds):
            u["is_suspicious_tld"] = True
            url_tld_hit = url_tld_hit or u["url"]

        if threat_signals.is_punycode_domain(host):
            u["is_punycode"] = True
            url_punycode_hit = url_punycode_hit or u["url"]

        # Phase 4: redirect suspicious flag set by url_intelligence_service
        if u.get("is_redirect_suspicious") and not redirect_suspicious_hit:
            redirect_suspicious_hit = u["url"]

    if keyword_hit:
        score += pts_url_keyword
        reasons.append(f"URL contains suspicious keyword: {keyword_hit}")
    if ip_host_hit:
        score += pts_url_ip_host
        reasons.append(f"URL uses raw IP address as host: {ip_host_hit}")
    if shortener_hit:
        score += pts_url_shortener
        reasons.append(f"URL uses a link-shortening service: {shortener_hit}")
    if url_tld_hit:
        score += pts_suspicious_tld
        reasons.append(f"URL uses a commonly abused top-level domain: {url_tld_hit}")
    if url_punycode_hit:
        score += pts_punycode
        reasons.append(f"URL uses punycode encoding (possible IDN homograph): {url_punycode_hit}")
    if redirect_suspicious_hit:
        # Score only when the final destination is independently flagged.
        # A tracking redirect that resolves to a clean URL is informational only.
        #
        # "flagged final destination" criteria:
        #   (a) any URL in the chain is VT-malicious above threshold, OR
        #   (b) the final host is a raw IP address (already flagged above), OR
        #   (c) the sender domain is a lookalike/brand-mismatch (is_lookalike_domain)
        #
        # !! FALSE-POSITIVE note: a sophisticated phisher who chains through a
        # clean intermediate and only shows the malicious payload after the scan
        # will not trigger (a).  This is a known, managed limitation documented
        # in the README.
        _redirect_final_flagged = (
            # (a) any URL in the analysed set is VT-malicious
            any((u.get("vt_malicious", 0) or 0) >= vt_thresh for u in urls)
            # (b) any URL resolves to a raw IP host (already scored above)
            or bool(ip_host_hit)
            # (c) the sending domain itself is a lookalike/brand-spoof
            or is_lookalike_domain
        )
        if _redirect_final_flagged:
            score += pts_redirect_suspicious
            reasons.append(f"Suspicious redirect chain detected: {redirect_suspicious_hit}")
        else:
            # Informational only — chain exists but destination appears clean
            reasons.append(
                f"Redirect chain detected (informational — destination not independently flagged): "
                f"{redirect_suspicious_hit}"
            )

    # Attachment checks -- same "flag every match, score once per rule" shape.
    exec_hit = None
    double_ext_hit = None

    for att in attachments:
        filename = att.get("filename")
        mime = (att.get("content_type") or "").lower()

        if threat_signals.has_dangerous_extension(filename) or any(
            x in mime for x in ["exe", "msdownload", "script"]
        ):
            att["is_executable_like"] = True
            exec_hit = exec_hit or (filename, mime)

        if threat_signals.has_double_extension(filename):
            att["is_double_extension"] = True
            double_ext_hit = double_ext_hit or filename

    if exec_hit:
        fn, mime = exec_hit
        score += pts_attach_exec
        reasons.append(f"Executable-like attachment: {fn} ({mime})")
    if double_ext_hit:
        score += pts_double_ext
        reasons.append(f"Attachment uses a disguised double extension: {double_ext_hit}")

    # Phase 3: static attachment intelligence scoring
    macro_hit = mime_mismatch_hit = embedded_exe_hit = None
    vt_hash_hit = None

    for att in attachments:
        if att.get("is_macro_enabled") and not macro_hit:
            macro_hit = att.get("filename", "unknown")
        if att.get("mime_magic_mismatch") and not mime_mismatch_hit:
            mime_mismatch_hit = att.get("filename", "unknown")
        if att.get("has_embedded_executable") and not embedded_exe_hit:
            embedded_exe_hit = att.get("filename", "unknown")
        mal = att.get("vt_hash_malicious", 0) or 0
        if mal > 0 and not vt_hash_hit:
            vt_hash_hit = (att.get("filename", "unknown"), mal)

    if macro_hit:
        score += pts_macro_enabled
        reasons.append(f"Macro-enabled Office document attached: {macro_hit}")
    if embedded_exe_hit:
        score += pts_embedded_exe
        reasons.append(f"Embedded executable detected in attachment: {embedded_exe_hit}")
    if mime_mismatch_hit:
        score += pts_mime_mismatch
        reasons.append(
            f"MIME type magic-byte mismatch in attachment: {mime_mismatch_hit} "
            "(declared type does not match actual file signature)"
        )
    if vt_hash_hit:
        fn, mal = vt_hash_hit
        score += pts_vt_hash
        reasons.append(f"VirusTotal: attachment '{fn}' flagged malicious by {mal} engines")

    # VirusTotal-based scoring — tiered by engine count.
    # BUG-06 fix: score once per analysis, not once per matching URL.
    #
    # Tiers (on top of base threshold vt_thresh):
    #   ≥ vt_thresh (default 3) engines → vt_pts (default 4)
    #   ≥ 5 engines                     → vt_pts + 1  (stronger signal)
    #   ≥ 10 engines                    → vt_pts + 2  (near-certain malicious)
    #
    # FALSE-POSITIVE note: a URL with exactly vt_thresh detections may be a
    # marginal/grey verdict; the base tier keeps the same behaviour as before
    # this change so existing analyses are not retroactively affected.
    vt_url_hit: tuple[str, int] | None = None
    for u in urls:
        mal = u.get("vt_malicious", 0) or 0
        if mal >= vt_thresh and vt_url_hit is None:
            vt_url_hit = (u["url"], mal)
    if vt_url_hit:
        hit_url, hit_mal = vt_url_hit
        if hit_mal >= 10:
            vt_pts_actual = vt_pts + 2
        elif hit_mal >= 5:
            vt_pts_actual = vt_pts + 1
        else:
            vt_pts_actual = vt_pts
        score += vt_pts_actual
        reasons.append(f"VirusTotal: URL {hit_url} flagged malicious by {hit_mal} engines")

    # AbuseIPDB-based scoring
    if abuse_result:
        abuse_score = abuse_result.get("abuse_score")
        if abuse_score is not None and abuse_score >= abuse_thresh:
            score += abuse_pts
            reasons.append(f"AbuseIPDB: sender IP {sender_ip} abuse score {abuse_score}")

    # Body urgency/social-engineering language
    urgency_found = threat_signals.find_urgency_keywords(body_text, urgency_keywords)
    if urgency_found:
        score += pts_urgency
        reasons.append(f"Body contains urgency/pressure language: {', '.join(urgency_found)}")

    # Phase 1: Lure-category scoring.
    # Rules (matching detect_lure_categories contract):
    #   - At most 2 categories add points (exec_impersonation and account_takeover
    #     are already prioritised first by detect_lure_categories).
    #   - Categories beyond the first two are recorded as informational reasons
    #     with 0 points added.
    #   - A keyword that already scored under the urgency check must not also
    #     score under a lure category (no double-count); those keywords are still
    #     shown in the reason string for transparency.
    _HIGH_VALUE_LURES = {"exec_impersonation", "account_takeover"}
    _urgency_phrases = {kw.lower() for kw in urgency_found}
    if lure_categories:
        scored_count = 0
        for lure in lure_categories:
            cat = lure.get("category", "")
            kws = lure.get("matched_keywords", [])
            # Keywords not already counted under urgency
            new_kws = [kw for kw in kws if kw.lower() not in _urgency_phrases]
            if scored_count < 2 and new_kws:
                pts = pts_lure_category + (1 if cat in _HIGH_VALUE_LURES else 0)
                score += pts
                scored_count += 1
                reasons.append(
                    f"Lure category '{cat}' detected — keywords: {', '.join(kws[:4])}"
                    + (" …" if len(kws) > 4 else "")
                )
            else:
                # Informational only — no points
                reasons.append(
                    f"Lure category '{cat}' detected (informational, no additional points)"
                    f" — keywords: {', '.join(kws[:4])}"
                    + (" …" if len(kws) > 4 else "")
                )

    # Phase 1: Anchor text vs href mismatch — score once regardless of count.
    if anchor_mismatches:
        score += pts_anchor_mismatch
        first = anchor_mismatches[0]
        reasons.append(
            f"Anchor text/href mismatch: {first.get('reason', 'display text differs from href')}"
            + (f" (+{len(anchor_mismatches) - 1} more)" if len(anchor_mismatches) > 1 else "")
        )

    # ── Static sub-score is everything computed above ─────────────────────────
    static_score = score
    static_reasons = list(reasons)

    # ── Phase 1 dynamic analysis scoring ─────────────────────────────────────
    # Dynamic signals are scored separately and added to the total.  The split
    # is preserved in the return dict so callers can show a clear breakdown.
    dynamic_score = 0
    dynamic_reasons: list[str] = []

    # URL detonation (urlscan.io)
    if url_detonation_result and url_detonation_result.get("status") == "done":
        ud_verdict = (url_detonation_result.get("verdict") or "").lower()
        ud_score   = url_detonation_result.get("score")
        ud_url     = url_detonation_result.get("final_url") or "submitted URL"

        if ud_verdict == "malicious" or url_detonation_result.get("malicious"):
            dynamic_score += pts_urlscan_malicious
            dynamic_reasons.append(
                f"urlscan.io: URL detonation verdict malicious "
                f"(score={ud_score}) — {ud_url}"
            )
        elif ud_verdict == "suspicious":
            dynamic_score += pts_urlscan_suspicious
            dynamic_reasons.append(
                f"urlscan.io: URL detonation verdict suspicious "
                f"(score={ud_score}) — {ud_url}"
            )

    # Attachment detonation (Hybrid Analysis / Any.run behavioral report)
    if attachment_detonation_result and attachment_detonation_result.get("status") == "done":
        ad_verdict = (attachment_detonation_result.get("verdict") or "").lower()
        ad_score   = attachment_detonation_result.get("score")
        ad_procs   = attachment_detonation_result.get("processes") or []
        ad_net     = attachment_detonation_result.get("network_calls") or []

        detail_parts: list[str] = []
        if ad_procs:
            detail_parts.append(f"processes: {', '.join(ad_procs[:3])}")
        if ad_net:
            detail_parts.append(f"network: {', '.join(ad_net[:3])}")
        detail = "; ".join(detail_parts)

        if ad_verdict == "malicious":
            dynamic_score += pts_dyn_att_malicious
            dynamic_reasons.append(
                f"Sandbox detonation verdict malicious (score={ad_score})"
                + (f" — {detail}" if detail else "")
            )
        elif ad_verdict in ("suspicious",):
            dynamic_score += pts_dyn_att_suspicious
            dynamic_reasons.append(
                f"Sandbox detonation verdict suspicious (score={ad_score})"
                + (f" — {detail}" if detail else "")
            )

    # Merge dynamic signals into the combined totals
    score += dynamic_score
    reasons.extend(dynamic_reasons)

    # ── Phase 2 behavioral scoring ────────────────────────────────────────────
    # Behavioral signals are computed externally (they require an async DB
    # session) and passed in as a BehavioralResult namedtuple or dict.
    # They are stored and surfaced separately — NOT added to the combined score
    # so the caller can show a clear three-way breakdown:
    #   static_score | dynamic_score | behavioral_score
    #
    # The combined `score` and `verdict` therefore reflect only content-based
    # analysis (static + dynamic), keeping behavioral influence explicit and
    # auditable.  Phase 3 (BEC detection) will decide whether to gate on
    # behavioral_score independently.
    behavioral_score = 0
    behavioral_reasons: list[str] = []
    sig_first_time_sender: "bool | None" = None
    sig_domain_age_anomaly: "bool | None" = None
    sig_display_name_mismatch: "bool | None" = None
    sig_reply_chain_break: "bool | None" = None
    sig_send_time_anomaly: "bool | None" = None

    if behavioral_result is not None:
        # Support both namedtuple access and plain dict access
        def _get(obj, key, default=None):
            try:
                return getattr(obj, key)
            except AttributeError:
                return obj.get(key, default) if isinstance(obj, dict) else default

        behavioral_score         = _get(behavioral_result, "behavioral_score", 0) or 0
        behavioral_reasons       = list(_get(behavioral_result, "behavioral_reasons", []) or [])
        sig_first_time_sender    = _get(behavioral_result, "sig_first_time_sender")
        sig_domain_age_anomaly   = _get(behavioral_result, "sig_domain_age_anomaly")
        sig_display_name_mismatch = _get(behavioral_result, "sig_display_name_mismatch")
        sig_reply_chain_break    = _get(behavioral_result, "sig_reply_chain_break")
        sig_send_time_anomaly    = _get(behavioral_result, "sig_send_time_anomaly")

    # ── Phase 3 BEC scoring ───────────────────────────────────────────────────
    # BEC signals are computed externally (require an async DB session) and
    # passed in as a BecResult namedtuple or dict.  Like behavioral_score, they
    # are stored and surfaced separately so each signal category is auditable.
    bec_score = 0
    bec_reasons: list[str] = []
    sig_vip_impersonation: "bool | None" = None
    sig_financial_request: "bool | None" = None
    sig_vendor_fraud:      "bool | None" = None
    sig_authority_pressure:"bool | None" = None

    if bec_result is not None:
        def _get(obj, key, default=None):  # noqa: F811  (local shadow is fine here)
            try:
                return getattr(obj, key)
            except AttributeError:
                return obj.get(key, default) if isinstance(obj, dict) else default

        bec_score              = _get(bec_result, "bec_score", 0) or 0
        bec_reasons            = list(_get(bec_result, "bec_reasons", []) or [])
        sig_vip_impersonation  = _get(bec_result, "sig_vip_impersonation")
        sig_financial_request  = _get(bec_result, "sig_financial_request")
        sig_vendor_fraud       = _get(bec_result, "sig_vendor_fraud")
        sig_authority_pressure = _get(bec_result, "sig_authority_pressure")

    # ── UNIFIED VERDICT MERGE ─────────────────────────────────────────────────
    # Design rationale (Phase 3):
    #
    # content_score = static_score + dynamic_score  (unchanged — existing rules)
    #
    # BEC signals are given 2× weight because they are combinatorial:
    # authority_pressure_combo only fires when two or more weaker signals
    # co-occur, so a bec_score ≥ 4 represents converging evidence.  Doubling
    # its contribution places it on par with a known-malicious VT URL hit.
    #
    # Behavioral signals keep 1× weight — first_time_sender alone is weak
    # evidence; the 1× weight means a full behavioral_score=5 (all five signals)
    # contributes 5 combined points, which can push a borderline email but
    # cannot manufacture a phishing verdict from thin air.
    #
    # combined_score is what the user sees as "Score" in the UI.
    #
    # BEC_SUSPICIOUS_FLOOR: if bec_score ≥ floor and the formula still yields
    # "benign", force the verdict to "suspicious".  This handles the zero-link
    # zero-attachment BEC case where content_score=0 but impersonation+financial
    # language is strong.

    from backend.services.bec_signals_service import BEC_SUSPICIOUS_FLOOR

    combined_score = score + (bec_score * 2) + behavioral_score

    if combined_score >= 9:
        verdict = VERDICT_PHISHING
    elif combined_score >= 5:
        verdict = VERDICT_SUSPICIOUS
    else:
        verdict = VERDICT_BENIGN

    # BEC hard floor: prevent a clean-content BEC from staying "benign"
    if verdict == VERDICT_BENIGN and bec_score >= BEC_SUSPICIOUS_FLOOR:
        verdict = VERDICT_SUSPICIOUS

    return {
        # Combined score (static + dynamic + 2×BEC + behavioral) — shown to user
        "score":   combined_score,
        "verdict": verdict,
        "reasons": reasons,
        "header_flags": {
            "is_lookalike_domain": is_lookalike_domain,
            "lookalike_of": lookalike_of,
            "is_punycode_domain": is_punycode_domain,
            "is_suspicious_sender_tld": is_suspicious_sender_tld,
        },
        "urgency_keywords_found": urgency_found,
        # Static vs dynamic contribution (Phase 1)
        "static_score":    static_score,
        "static_reasons":  static_reasons,
        "dynamic_score":   dynamic_score,
        "dynamic_reasons": dynamic_reasons,
        # Phase 2 behavioral analysis (independent third category)
        "behavioral_score":            behavioral_score,
        "behavioral_reasons":          behavioral_reasons,
        "sig_first_time_sender":       sig_first_time_sender,
        "sig_domain_age_anomaly":      sig_domain_age_anomaly,
        "sig_display_name_mismatch":   sig_display_name_mismatch,
        "sig_reply_chain_break":       sig_reply_chain_break,
        "sig_send_time_anomaly":       sig_send_time_anomaly,
        # Phase 3 BEC detection (independent fourth category)
        "bec_score":              bec_score,
        "bec_reasons":            bec_reasons,
        "sig_vip_impersonation":  sig_vip_impersonation,
        "sig_financial_request":  sig_financial_request,
        "sig_vendor_fraud":       sig_vendor_fraud,
        "sig_authority_pressure": sig_authority_pressure,
    }

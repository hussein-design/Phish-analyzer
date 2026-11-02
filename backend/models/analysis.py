from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EmailAnalysis(Base):
    __tablename__ = "email_analyses"
    __table_args__ = (
        Index("ix_email_analyses_created_at", "created_at"),
        Index("ix_email_analyses_status", "status"),
        Index("ix_email_analyses_verdict", "verdict"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    filename: Mapped[str] = mapped_column(String(512))
    stored_path: Mapped[str] = mapped_column(String(1024))

    status: Mapped[str] = mapped_column(String(16), default="PENDING")
    error_message: Mapped[str | None] = mapped_column(Text, default=None)

    message_id: Mapped[str | None] = mapped_column(String(512), default=None)
    subject: Mapped[str | None] = mapped_column(Text, default=None)

    from_addr: Mapped[str | None] = mapped_column(Text, default=None)
    from_domain: Mapped[str | None] = mapped_column(String(255), default=None)
    reply_to: Mapped[str | None] = mapped_column(Text, default=None)
    reply_domain: Mapped[str | None] = mapped_column(String(255), default=None)
    return_path: Mapped[str | None] = mapped_column(Text, default=None)
    return_domain: Mapped[str | None] = mapped_column(String(255), default=None)
    sender_ip: Mapped[str | None] = mapped_column(String(64), default=None)

    spf: Mapped[str] = mapped_column(String(16), default="unknown")
    dkim: Mapped[str] = mapped_column(String(16), default="unknown")
    dmarc: Mapped[str] = mapped_column(String(16), default="unknown")
    auth_headers_raw: Mapped[list[str]] = mapped_column(JSON, default=list)
    header_issues: Mapped[list[str]] = mapped_column(JSON, default=list)

    is_lookalike_domain: Mapped[bool] = mapped_column(Boolean, default=False)
    lookalike_of: Mapped[str | None] = mapped_column(String(255), default=None)
    is_punycode_domain: Mapped[bool] = mapped_column(Boolean, default=False)
    is_suspicious_sender_tld: Mapped[bool] = mapped_column(Boolean, default=False)
    urgency_keywords_found: Mapped[list[str]] = mapped_column(JSON, default=list)

    # Enrichment status per provider.  Possible values:
    #   "no_key"     — API key not configured in Settings
    #   "ok"         — enrichment ran and produced data
    #   "no_data"    — enrichment ran but returned no hits (zero detections / no IP)
    #   "rate_limit" — provider returned HTTP 429 / quota exhausted
    #   "error"      — any other API or network error
    #   None         — analysis predates this field (treat as unknown)
    vt_enrichment_status: Mapped[str | None] = mapped_column(String(16), default=None)
    vt_enrichment_error: Mapped[str | None] = mapped_column(Text, default=None)
    abuse_enrichment_status: Mapped[str | None] = mapped_column(String(16), default=None)
    abuse_enrichment_error: Mapped[str | None] = mapped_column(Text, default=None)

    # Phase 2: Shodan enrichment status and results
    shodan_enrichment_status: Mapped[str | None] = mapped_column(String(16), default=None)
    shodan_enrichment_error: Mapped[str | None] = mapped_column(Text, default=None)
    shodan_data: Mapped[dict | None] = mapped_column(JSON, default=None)

    # Phase 5: Sandbox detonation results
    sandbox_status: Mapped[str | None] = mapped_column(String(16), default=None)
    sandbox_provider: Mapped[str | None] = mapped_column(String(32), default=None)
    sandbox_verdict: Mapped[str | None] = mapped_column(String(32), default=None)
    sandbox_score: Mapped[int | None] = mapped_column(Integer, default=None)
    sandbox_report_url: Mapped[str | None] = mapped_column(Text, default=None)
    sandbox_tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    sandbox_error: Mapped[str | None] = mapped_column(Text, default=None)

    # Phase 1 dynamic analysis: urlscan.io URL detonation
    urlscan_status: Mapped[str | None] = mapped_column(String(16), default=None)
    urlscan_error: Mapped[str | None] = mapped_column(Text, default=None)
    urlscan_screenshot_url: Mapped[str | None] = mapped_column(Text, default=None)
    urlscan_verdict: Mapped[str | None] = mapped_column(String(32), default=None)
    urlscan_redirect_chain: Mapped[list[str]] = mapped_column(JSON, default=list)

    # Phase 1 dynamic analysis: attachment behavioral detonation
    dynamic_attachment_status: Mapped[str | None] = mapped_column(String(16), default=None)
    dynamic_attachment_verdict: Mapped[str | None] = mapped_column(String(32), default=None)
    dynamic_attachment_score: Mapped[int | None] = mapped_column(Integer, default=None)
    dynamic_attachment_report_url: Mapped[str | None] = mapped_column(Text, default=None)
    dynamic_attachment_tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    dynamic_attachment_error: Mapped[str | None] = mapped_column(Text, default=None)

    # Phase 1 dynamic analysis: static vs dynamic score split
    static_score: Mapped[int | None] = mapped_column(Integer, default=None)
    dynamic_score: Mapped[int | None] = mapped_column(Integer, default=None)

    # Phase 2 behavioral analysis: independent behavioral_score and signal flags.
    # These are intentionally separate from static_score and dynamic_score —
    # they reflect sender/recipient relationship history, not email content.
    behavioral_score: Mapped[int | None] = mapped_column(Integer, default=None)
    behavioral_reasons: Mapped[list[str]] = mapped_column(JSON, default=list)

    # Individual behavioral signal flags — surfaced separately in the API
    # so the UI can show exactly which signals fired.
    sig_first_time_sender: Mapped[bool | None] = mapped_column(Boolean, default=None)
    sig_domain_age_anomaly: Mapped[bool | None] = mapped_column(Boolean, default=None)
    sig_display_name_mismatch: Mapped[bool | None] = mapped_column(Boolean, default=None)
    sig_reply_chain_break: Mapped[bool | None] = mapped_column(Boolean, default=None)
    sig_send_time_anomaly: Mapped[bool | None] = mapped_column(Boolean, default=None)

    # Phase B: per-stage pipeline progress tracking.
    # NULL = analysis predates Phase B (never render as "pending").
    # Non-NULL = dict of stage_key → status written at each phase boundary.
    # Stage keys: "static", "enrichment", "urlscan", "sandbox", "behavioral"
    # Status values: "pending" | "running" | "done" | "failed" | "timeout" | "skipped"
    pipeline_stages: Mapped[dict | None] = mapped_column(JSON, default=None)

    # Phase C: per-signal evidence data.
    # NULL = analysis predates Phase C.  Non-NULL = list of evidence dicts:
    #   [{"reason": str, "category": str, "signal": str, "evidence": dict}, ...]
    # Capped at 30 items; individual evidence values capped at 300 chars.
    reason_evidence: Mapped[list | None] = mapped_column(JSON, default=None)

    # Phase 3 BEC detection: independent bec_score and signal flags.
    bec_score: Mapped[int | None] = mapped_column(Integer, default=None)
    bec_reasons: Mapped[list[str]] = mapped_column(JSON, default=list)

    sig_vip_impersonation: Mapped[bool | None] = mapped_column(Boolean, default=None)
    sig_financial_request: Mapped[bool | None] = mapped_column(Boolean, default=None)
    sig_vendor_fraud: Mapped[bool | None] = mapped_column(Boolean, default=None)
    sig_authority_pressure: Mapped[bool | None] = mapped_column(Boolean, default=None)

    abuse_score: Mapped[int | None] = mapped_column(Integer, default=None)
    abuse_total_reports: Mapped[int | None] = mapped_column(Integer, default=None)
    abuse_country: Mapped[str | None] = mapped_column(String(8), default=None)
    abuse_isp: Mapped[str | None] = mapped_column(Text, default=None)

    global_hashes: Mapped[dict] = mapped_column(
        JSON, default=lambda: {"md5": [], "sha1": [], "sha256": []}
    )
    body_text: Mapped[str | None] = mapped_column(Text, default=None)

    # ── Phase 1: MIME structure ────────────────────────────────────────────────
    # List of MIME content-type strings for every part in the message,
    # e.g. ["text/plain", "text/html", "application/pdf"].
    mime_parts: Mapped[list[str]] = mapped_column(JSON, default=list)

    # ── Phase 1: Lure-category detection ─────────────────────────────────────
    # Serialised list of {"category": str, "matched_keywords": [str]} dicts.
    lure_categories: Mapped[list[dict]] = mapped_column(JSON, default=list)

    # ── Phase 1: HTML anchor-text vs href mismatches ──────────────────────────
    # Serialised list of {"display_text": str, "href": str, "reason": str}.
    anchor_mismatches: Mapped[list[dict]] = mapped_column(JSON, default=list)

    score: Mapped[int | None] = mapped_column(Integer, default=None)
    verdict: Mapped[str | None] = mapped_column(String(16), default=None)

    # Analyst labeling — set manually after automated analysis completes.
    # Allowed values: "phishing" | "spam_marketing" | "legitimate" | None
    # NULL means not yet labeled (the default for all analyses).
    analyst_label: Mapped[str | None] = mapped_column(String(20), default=None)
    labeled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )

    urls: Mapped[list["UrlIndicator"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", lazy="selectin"
    )
    attachments: Mapped[list["AttachmentIndicator"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", lazy="selectin"
    )
    reasons: Mapped[list["ScoreReason"]] = relationship(
        back_populates="analysis",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="ScoreReason.order_index",
    )


from backend.models.attachment_indicator import AttachmentIndicator  # noqa: E402
from backend.models.score_reason import ScoreReason  # noqa: E402
from backend.models.url_indicator import UrlIndicator  # noqa: E402

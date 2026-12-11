from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.exceptions import AnalysisNotFoundError
from backend.models.analysis import EmailAnalysis
from backend.repositories.analysis_repository import AnalysisRepository
from backend.routes.deps import get_analysis_service, get_session
from backend.services import report_service
from backend.services.analysis_service import AnalysisService
from shared.schemas import (
    AbuseResult,
    AnalysesListResponse,
    AnalystLabel,
    AttachmentIndicator as AttachmentIndicatorSchema,
    AuthResult,
    ConfusionCounts,
    EmailDetail,
    EmailSummary,
    GlobalHashes,
    HeaderInfo,
    LabelMetrics,
    LabelUpdate,
    RescoreAllResult,
    RescoreResult,
    ShodanResult,
    UploadAccepted,
    UrlIndicator as UrlIndicatorSchema,
)

router = APIRouter()


def _to_summary(a: EmailAnalysis) -> EmailSummary:
    _lbl = getattr(a, "analyst_label", None)
    return EmailSummary(
        id=a.id,
        filename=a.filename,
        subject=a.subject,
        from_addr=a.from_addr,
        status=a.status,
        verdict=a.verdict,
        score=a.score,
        created_at=a.created_at,
        analyst_label=_lbl if isinstance(_lbl, str) else None,
        labeled_at=getattr(a, "labeled_at", None),
    )


def _to_detail(a: EmailAnalysis) -> EmailDetail:
    return EmailDetail(
        id=a.id,
        filename=a.filename,
        subject=a.subject,
        from_addr=a.from_addr,
        status=a.status,
        verdict=a.verdict,
        score=a.score,
        created_at=a.created_at,
        updated_at=a.updated_at,
        message_id=a.message_id,
        error_message=a.error_message,
        header_info=HeaderInfo(
            from_addr=a.from_addr,
            reply_to=a.reply_to,
            return_path=a.return_path,
            from_domain=a.from_domain,
            reply_domain=a.reply_domain,
            return_domain=a.return_domain,
            sender_ip=a.sender_ip,
            auth=AuthResult(spf=a.spf, dkim=a.dkim, dmarc=a.dmarc),
            auth_headers=a.auth_headers_raw or [],
            issues=a.header_issues or [],
            is_lookalike_domain=a.is_lookalike_domain,
            lookalike_of=a.lookalike_of,
            is_punycode_domain=a.is_punycode_domain,
            is_suspicious_sender_tld=a.is_suspicious_sender_tld,
        ),
        urls=[
            UrlIndicatorSchema(
                url=u.url,
                vt_malicious=u.vt_malicious,
                vt_harmless=u.vt_harmless,
                vt_suspicious=u.vt_suspicious,
                is_suspicious_keyword=u.is_suspicious_keyword,
                is_ip_host=u.is_ip_host,
                is_shortener=u.is_shortener,
                is_suspicious_tld=u.is_suspicious_tld,
                is_punycode=u.is_punycode,
                expanded_url=getattr(u, "expanded_url", None),
                page_title=getattr(u, "page_title", None),
                redirect_count=getattr(u, "redirect_count", 0) or 0,
                final_status_code=getattr(u, "final_status_code", None),
                is_redirect_suspicious=getattr(u, "is_redirect_suspicious", False),
            )
            for u in a.urls
        ],
        attachments=[
            AttachmentIndicatorSchema(
                filename=att.filename,
                content_type=att.content_type,
                sha256=att.sha256,
                is_executable_like=att.is_executable_like,
                is_double_extension=att.is_double_extension,
                vt_hash_malicious=getattr(att, "vt_hash_malicious", 0) or 0,
                vt_hash_suspicious=getattr(att, "vt_hash_suspicious", 0) or 0,
                vt_hash_status=getattr(att, "vt_hash_status", None),
                is_macro_enabled=getattr(att, "is_macro_enabled", False),
                has_embedded_executable=getattr(att, "has_embedded_executable", False),
                is_archive=getattr(att, "is_archive", False),
                mime_magic_mismatch=getattr(att, "mime_magic_mismatch", False),
                file_metadata=getattr(att, "file_metadata", None),
            )
            for att in a.attachments
        ],
        global_hashes=GlobalHashes(
            **(a.global_hashes or {"md5": [], "sha1": [], "sha256": []})
        ),
        abuse_result=(
            AbuseResult(
                abuse_score=a.abuse_score,
                total_reports=a.abuse_total_reports,
                country_code=a.abuse_country,
                isp=a.abuse_isp,
            )
            if a.abuse_score is not None
            else None
        ),
        reasons=[r.reason_text for r in a.reasons],
        urgency_keywords_found=a.urgency_keywords_found or [],
        body_preview=(a.body_text[:2000] if a.body_text else None),
        vt_enrichment_status=a.vt_enrichment_status,
        vt_enrichment_error=a.vt_enrichment_error,
        abuse_enrichment_status=a.abuse_enrichment_status,
        abuse_enrichment_error=a.abuse_enrichment_error,
        mime_parts=a.mime_parts or [],
        lure_categories=a.lure_categories or [],
        anchor_mismatches=a.anchor_mismatches or [],
        # Phase 2 additions
        shodan_result=(
            ShodanResult(**(a.shodan_data or {}))
            if a.shodan_data else None
        ),
        shodan_enrichment_status=getattr(a, "shodan_enrichment_status", None),
        shodan_enrichment_error=getattr(a, "shodan_enrichment_error", None),
        sandbox_status=getattr(a, "sandbox_status", None),
        sandbox_provider=getattr(a, "sandbox_provider", None),
        sandbox_verdict=getattr(a, "sandbox_verdict", None),
        sandbox_score=getattr(a, "sandbox_score", None),
        sandbox_report_url=getattr(a, "sandbox_report_url", None),
        sandbox_tags=getattr(a, "sandbox_tags", None) or [],
        sandbox_error=getattr(a, "sandbox_error", None),
        # Phase 1 dynamic analysis: urlscan.io URL detonation
        urlscan_status=getattr(a, "urlscan_status", None),
        urlscan_error=getattr(a, "urlscan_error", None),
        urlscan_screenshot_url=getattr(a, "urlscan_screenshot_url", None),
        urlscan_verdict=getattr(a, "urlscan_verdict", None),
        urlscan_redirect_chain=getattr(a, "urlscan_redirect_chain", None) or [],
        # Phase 1 dynamic analysis: attachment behavioral detonation
        dynamic_attachment_status=getattr(a, "dynamic_attachment_status", None),
        dynamic_attachment_verdict=getattr(a, "dynamic_attachment_verdict", None),
        dynamic_attachment_score=getattr(a, "dynamic_attachment_score", None),
        dynamic_attachment_report_url=getattr(a, "dynamic_attachment_report_url", None),
        dynamic_attachment_tags=getattr(a, "dynamic_attachment_tags", None) or [],
        dynamic_attachment_error=getattr(a, "dynamic_attachment_error", None),
        # Phase 1 dynamic analysis: static vs dynamic score split
        static_score=getattr(a, "static_score", None),
        dynamic_score=getattr(a, "dynamic_score", None),
        # Phase 2 behavioral analysis: independent third signal category
        behavioral_score=getattr(a, "behavioral_score", None),
        behavioral_reasons=getattr(a, "behavioral_reasons", None) or [],
        sig_first_time_sender=getattr(a, "sig_first_time_sender", None),
        sig_domain_age_anomaly=getattr(a, "sig_domain_age_anomaly", None),
        sig_display_name_mismatch=getattr(a, "sig_display_name_mismatch", None),
        sig_reply_chain_break=getattr(a, "sig_reply_chain_break", None),
        sig_send_time_anomaly=getattr(a, "sig_send_time_anomaly", None),
        # Phase 3 BEC detection: independent fourth signal category
        bec_score=getattr(a, "bec_score", None),
        bec_reasons=getattr(a, "bec_reasons", None) or [],
        sig_vip_impersonation=getattr(a, "sig_vip_impersonation", None),
        sig_financial_request=getattr(a, "sig_financial_request", None),
        sig_vendor_fraud=getattr(a, "sig_vendor_fraud", None),
        sig_authority_pressure=getattr(a, "sig_authority_pressure", None),
        # Phase B: per-stage pipeline progress tracking.
        # getattr with None default ensures old analyses (no column yet) return
        # None, which the frontend renders as "no stage data" — not "pending".
        pipeline_stages=getattr(a, "pipeline_stages", None),
        # Phase C: per-signal evidence data.
        # NULL for pre-Phase-C rows — the frontend must not render NULL as
        # "no signals fired".
        reason_evidence=getattr(a, "reason_evidence", None),
        # Analyst labeling — NULL means not yet reviewed.
        # Guard: if analyst_label is not a plain str (e.g. MagicMock in tests),
        # coerce to None so Pydantic's enum validator never sees a non-string.
        analyst_label=getattr(a, "analyst_label", None) if isinstance(
            getattr(a, "analyst_label", None), str) else None,
        labeled_at=getattr(a, "labeled_at", None),
    )


@router.post("", response_model=UploadAccepted, status_code=202)
async def upload_email(
    file: UploadFile = File(...),
    service: AnalysisService = Depends(get_analysis_service),
) -> UploadAccepted:
    raw_bytes = await file.read()
    analysis = await service.submit_upload(file.filename or "upload.eml", raw_bytes)
    return UploadAccepted(
        id=analysis.id,
        filename=analysis.filename,
        status=analysis.status,
        created_at=analysis.created_at,
    )


@router.get("", response_model=AnalysesListResponse)
async def list_emails(
    session: AsyncSession = Depends(get_session),
    search: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    verdict: str | None = Query(default=None),
    label: str | None = Query(
        default=None,
        description=(
            "Filter by analyst label. "
            "Values: phishing | spam_marketing | legitimate | unlabeled. "
            "'unlabeled' returns analyses with no analyst label."
        ),
    ),
    sort_by: str = Query(default="created_at"),
    sort_dir: str = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> AnalysesListResponse:
    repo = AnalysisRepository(session)
    items, total = await repo.list_paginated(
        page=page,
        page_size=page_size,
        search=search,
        status=status_filter,
        verdict=verdict,
        label=label,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    return AnalysesListResponse(
        items=[_to_summary(a) for a in items], total=total, page=page, page_size=page_size
    )


@router.get("/metrics/labels", response_model=LabelMetrics)
async def get_label_metrics(
    session: AsyncSession = Depends(get_session),
) -> LabelMetrics:
    """Return confusion-matrix metrics computed over all labeled analyses.

    Only analyses with a non-null analyst_label are included.
    The confusion matrix is reported twice:
      - phishing_only: positive = automated verdict "phishing"
      - phishing_or_suspicious: positive = verdict "phishing" OR "suspicious"

    Positive ground-truth = analyst_label "phishing".
    Negative ground-truth = analyst_label "legitimate" OR "spam_marketing".
    spam_fp_count = spam_marketing-labeled emails with a positive automated verdict.
    """
    labeled = await AnalysisRepository(session).get_label_counts()

    by_label: dict[str, int] = {}
    by_verdict: dict[str, int] = {}

    # Confusion matrix accumulators for two positive-class definitions
    # Names: tp/fp/fn/tn for "phishing only" and "phishing or suspicious"
    po_tp = po_fp = po_fn = po_tn = 0   # phishing_only
    ps_tp = ps_fp = ps_fn = ps_tn = 0   # phishing_or_suspicious
    spam_fp = 0

    for a in labeled:
        lbl = a.analyst_label   # "phishing" | "spam_marketing" | "legitimate"
        verd = (a.verdict or "").lower()

        # Tally raw counts
        by_label[lbl] = by_label.get(lbl, 0) + 1
        if verd:
            by_verdict[verd] = by_verdict.get(verd, 0) + 1

        gt_positive = (lbl == AnalystLabel.PHISHING.value)
        gt_negative = not gt_positive   # includes spam_marketing + legitimate

        # ── phishing_only confusion (positive = verdict "phishing") ──────
        pred_positive_po = (verd == "phishing")
        if gt_positive and pred_positive_po:
            po_tp += 1
        elif gt_negative and pred_positive_po:
            po_fp += 1
        elif gt_positive and not pred_positive_po:
            po_fn += 1
        else:
            po_tn += 1

        # ── phishing_or_suspicious confusion ─────────────────────────────
        pred_positive_ps = verd in ("phishing", "suspicious")
        if gt_positive and pred_positive_ps:
            ps_tp += 1
        elif gt_negative and pred_positive_ps:
            ps_fp += 1
        elif gt_positive and not pred_positive_ps:
            ps_fn += 1
        else:
            ps_tn += 1

        # spam_fp: spam_marketing labeled but flagged as threat
        if lbl == AnalystLabel.SPAM_MARKETING.value and verd in ("phishing", "suspicious"):
            spam_fp += 1

    def _confusion(tp: int, fp: int, fn: int, tn: int) -> ConfusionCounts:
        prec = tp / (tp + fp) if (tp + fp) > 0 else None
        rec  = tp / (tp + fn) if (tp + fn) > 0 else None
        f1   = (
            2 * prec * rec / (prec + rec)
            if (prec is not None and rec is not None and (prec + rec) > 0)
            else None
        )
        return ConfusionCounts(tp=tp, fp=fp, fn=fn, tn=tn, precision=prec, recall=rec, f1=f1)

    return LabelMetrics(
        total_labeled=len(labeled),
        by_label=by_label,
        by_verdict=by_verdict,
        phishing_only=_confusion(po_tp, po_fp, po_fn, po_tn),
        phishing_or_suspicious=_confusion(ps_tp, ps_fp, ps_fn, ps_tn),
        spam_fp_count=spam_fp,
    )


@router.get("/{analysis_id}", response_model=EmailDetail)
async def get_email(
    analysis_id: int, session: AsyncSession = Depends(get_session)
) -> EmailDetail:
    analysis = await AnalysisRepository(session).get_by_id(analysis_id)
    if analysis is None:
        raise AnalysisNotFoundError(f"Analysis {analysis_id} not found")
    return _to_detail(analysis)


@router.patch("/{analysis_id}/label", response_model=EmailSummary)
async def set_analyst_label(
    analysis_id: int,
    body: LabelUpdate,
    session: AsyncSession = Depends(get_session),
) -> EmailSummary:
    """Set or clear the analyst label on a completed analysis.

    Pass ``{"analyst_label": "phishing"}`` to label, or
    ``{"analyst_label": null}`` to remove an existing label.

    Returns the updated EmailSummary so the frontend can refresh the list
    row without a full detail re-fetch.
    """
    from datetime import datetime, timezone

    repo = AnalysisRepository(session)
    analysis = await repo.get_by_id(analysis_id)
    if analysis is None:
        raise AnalysisNotFoundError(f"Analysis {analysis_id} not found")

    if body.analyst_label is None:
        analysis.analyst_label = None
        analysis.labeled_at = None
    else:
        analysis.analyst_label = body.analyst_label.value
        analysis.labeled_at = datetime.now(timezone.utc)

    await repo.save(analysis)
    return _to_summary(analysis)


@router.delete("", status_code=200)
async def clear_all_analyses(
    session: AsyncSession = Depends(get_session),
    confirm: bool = Query(default=False),
) -> dict:
    """Delete every analysis in the database and their stored .eml files.

    HIGH-05: a bare DELETE with no body is trivial to trigger accidentally
    (or via a CSRF-like request from a rogue local web page).  The caller
    must pass ``?confirm=true`` explicitly; omitting it returns 400.
    """
    if not confirm:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=400,
            detail=(
                "This action permanently deletes all analyses. "
                "Pass ?confirm=true to proceed."
            ),
        )
    count = await AnalysisRepository(session).delete_all()
    return {"deleted": count}


@router.delete("/{analysis_id}", status_code=204)
async def delete_email(analysis_id: int, session: AsyncSession = Depends(get_session)) -> None:
    repo = AnalysisRepository(session)
    analysis = await repo.get_by_id(analysis_id)
    if analysis is None:
        raise AnalysisNotFoundError(f"Analysis {analysis_id} not found")

    stored_path = analysis.stored_path
    await repo.delete(analysis)

    if stored_path:
        Path(stored_path).unlink(missing_ok=True)


@router.post("/{analysis_id}/re-enrich", response_model=EmailDetail)
async def re_enrich_analysis(
    analysis_id: int,
    service: AnalysisService = Depends(get_analysis_service),
    session: AsyncSession = Depends(get_session),
) -> EmailDetail:
    """Re-run VirusTotal + AbuseIPDB enrichment on an existing analysis using
    the API keys currently stored in the settings DB.

    Useful when a key wasn't configured at the time of the original analysis,
    or when you want a fresh scan after adding / updating a key.
    """
    try:
        analysis = await service.re_enrich(analysis_id)
    except RuntimeError as exc:
        from fastapi import HTTPException
        raise HTTPException(status_code=409, detail=str(exc))

    if analysis is None:
        raise AnalysisNotFoundError(f"Analysis {analysis_id} not found")

    # Reload through the route's own session so lazy-loaded relationships
    # (urls, attachments, reasons) are fully populated for the response.
    analysis = await AnalysisRepository(session).get_by_id(analysis_id)
    if analysis is None:
        raise AnalysisNotFoundError(f"Analysis {analysis_id} not found after re-enrich")
    return _to_detail(analysis)


@router.get("/{analysis_id}/report.docx")
async def download_report(
    analysis_id: int, session: AsyncSession = Depends(get_session)
) -> Response:
    analysis = await AnalysisRepository(session).get_by_id(analysis_id)
    if analysis is None:
        raise AnalysisNotFoundError(f"Analysis {analysis_id} not found")

    docx_bytes = report_service.build_docx_report(analysis)
    base_name = analysis.filename.rsplit(".", 1)[0] if analysis.filename else f"analysis-{analysis.id}"
    filename = f"{base_name}.docx"
    # HIGH-04: sanitize the filename before embedding it in the Content-Disposition
    # header to prevent header injection via double-quotes, newlines, or CR characters
    # that could split the HTTP response or smuggle additional headers.
    # RFC 6266 / RFC 5987: use the "filename*" (percent-encoded) parameter for
    # arbitrary names; for the legacy "filename" parameter we must strip all
    # characters that could break the quoted-string syntax.
    import re as _re
    safe_filename = _re.sub(r'[\x00-\x1f\x7f"\\]', "_", filename)
    return Response(
        content=docx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="{safe_filename}"'},
    )

@router.post("/{analysis_id}/rescore", response_model=RescoreResult)
async def rescore_analysis(
    analysis_id: int,
    service: AnalysisService = Depends(get_analysis_service),
) -> RescoreResult:
    """Re-parse the stored .eml and re-run static, behavioral, and BEC scoring.

    Reuses the existing enrichment columns (VT, AbuseIPDB, Shodan, urlscan,
    sandbox) — makes no new network calls.

    Preserves analyst_label, labeled_at, and created_at unchanged.

    Returns the old and new verdict/score for the analysis.
    If the .eml file is missing the result is returned with skipped=True.
    """
    result = await service.rescore(analysis_id)
    if result.get("skip_reason") == "not found":
        raise AnalysisNotFoundError(f"Analysis {analysis_id} not found")
    return RescoreResult(**result)


@router.post("/rescore-all", response_model=RescoreAllResult)
async def rescore_all_analyses(
    service: AnalysisService = Depends(get_analysis_service),
) -> RescoreAllResult:
    """Queue a rescore for every DONE analysis.

    For each DONE analysis whose .eml file exists, a background task is
    started that re-parses the file and re-runs static, behavioral, and BEC
    scoring reusing stored enrichment data (no network calls).

    Analyses whose .eml file is missing are reported immediately in the
    ``skipped`` list with a reason.

    Returns immediately with the number of tasks queued and any skipped items.
    """
    result = await service.rescore_all()
    return RescoreAllResult(
        queued=result["queued"],
        skipped=[RescoreResult(**s) for s in result["skipped"]],
    )

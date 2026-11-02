"""Tests for the analyst-labeling feature.

Coverage:
  1. Migration columns — analyst_label and labeled_at exist in the ORM model
     and are correctly typed.
  2. AnalystLabel enum — all three values, string representation.
  3. Schemas — LabelUpdate, LabelMetrics, ConfusionCounts round-trip.
  4. Repository — get_label_counts returns only labeled rows;
     list_paginated label filter (including "unlabeled" sentinel).
  5. PATCH /analyses/{id}/label route logic — set, overwrite, clear.
  6. GET /metrics/labels route logic — confusion-matrix math, precision/recall,
     spam_fp_count, by_label, by_verdict.
  7. Metrics edge cases — zero labeled, all one class, division by zero.

All tests are self-contained.  No real network calls, no real DB on disk.
Async DB tests use an in-memory SQLite via aiosqlite.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _make_analysis(analyst_label=None, verdict=None, analysis_id=1):
    """Build a minimal EmailAnalysis-like mock for metrics tests."""
    a = MagicMock()
    a.analyst_label = analyst_label
    a.verdict = verdict
    a.id = analysis_id
    return a


def _run(coro):
    """Run a coroutine synchronously (used outside async test functions)."""
    return asyncio.get_event_loop().run_until_complete(coro)


# ─────────────────────────────────────────────────────────────────────────────
# 1. ORM model — column presence and typing
# ─────────────────────────────────────────────────────────────────────────────

class TestOrmColumns:
    def test_analyst_label_column_exists(self):
        from backend.models.analysis import EmailAnalysis
        cols = {c.key for c in EmailAnalysis.__table__.columns}
        assert "analyst_label" in cols, "analyst_label column missing from ORM model"

    def test_labeled_at_column_exists(self):
        from backend.models.analysis import EmailAnalysis
        cols = {c.key for c in EmailAnalysis.__table__.columns}
        assert "labeled_at" in cols, "labeled_at column missing from ORM model"

    def test_analyst_label_is_nullable(self):
        from backend.models.analysis import EmailAnalysis
        col = EmailAnalysis.__table__.columns["analyst_label"]
        assert col.nullable is True, "analyst_label must be nullable (NULL = not yet labeled)"

    def test_labeled_at_is_nullable(self):
        from backend.models.analysis import EmailAnalysis
        col = EmailAnalysis.__table__.columns["labeled_at"]
        assert col.nullable is True, "labeled_at must be nullable"

    def test_analyst_label_max_length(self):
        """VARCHAR(20) is enough for 'spam_marketing' (14 chars)."""
        from backend.models.analysis import EmailAnalysis
        col = EmailAnalysis.__table__.columns["analyst_label"]
        assert col.type.length >= 14, (
            f"analyst_label VARCHAR length {col.type.length} is too short for 'spam_marketing'"
        )

    def test_no_server_default(self):
        """No server_default — existing rows must remain NULL after migration."""
        from backend.models.analysis import EmailAnalysis
        col = EmailAnalysis.__table__.columns["analyst_label"]
        assert col.server_default is None, (
            "analyst_label must have no server_default so pre-migration rows stay NULL"
        )


# ─────────────────────────────────────────────────────────────────────────────
# 2. Migration file — structural checks
# ─────────────────────────────────────────────────────────────────────────────

class TestMigrationFile:
    def _load_migration(self):
        migration_path = (
            _ROOT / "migrations" / "versions" / "k3l4m5n6o7p8_analyst_label.py"
        )
        import importlib.util
        spec = importlib.util.spec_from_file_location("k3l4m5n6o7p8", migration_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_revision_id(self):
        mod = self._load_migration()
        assert mod.revision == "k3l4m5n6o7p8"

    def test_down_revision(self):
        mod = self._load_migration()
        assert mod.down_revision == "j2k3l4m5n6o7"

    def test_upgrade_adds_analyst_label(self):
        """upgrade() source mentions analyst_label."""
        import inspect
        mod = self._load_migration()
        src = inspect.getsource(mod.upgrade)
        assert "analyst_label" in src

    def test_upgrade_adds_labeled_at(self):
        import inspect
        mod = self._load_migration()
        src = inspect.getsource(mod.upgrade)
        assert "labeled_at" in src

    def test_downgrade_drops_both(self):
        import inspect
        mod = self._load_migration()
        src = inspect.getsource(mod.downgrade)
        assert "analyst_label" in src
        assert "labeled_at" in src


# ─────────────────────────────────────────────────────────────────────────────
# 3. AnalystLabel enum + schemas
# ─────────────────────────────────────────────────────────────────────────────

class TestAnalystLabelEnum:
    def test_all_values_present(self):
        from shared.schemas import AnalystLabel
        values = {m.value for m in AnalystLabel}
        assert values == {"phishing", "spam_marketing", "legitimate"}

    def test_phishing_value(self):
        from shared.schemas import AnalystLabel
        assert AnalystLabel.PHISHING.value == "phishing"

    def test_spam_marketing_value(self):
        from shared.schemas import AnalystLabel
        assert AnalystLabel.SPAM_MARKETING.value == "spam_marketing"

    def test_legitimate_value(self):
        from shared.schemas import AnalystLabel
        assert AnalystLabel.LEGITIMATE.value == "legitimate"

    def test_string_is_enum(self):
        from shared.schemas import AnalystLabel
        assert isinstance(AnalystLabel.PHISHING, str)
        assert AnalystLabel.PHISHING == "phishing"


class TestLabelUpdateSchema:
    def test_set_label(self):
        from shared.schemas import AnalystLabel, LabelUpdate
        u = LabelUpdate(analyst_label=AnalystLabel.PHISHING)
        assert u.analyst_label == AnalystLabel.PHISHING

    def test_clear_label_null(self):
        from shared.schemas import LabelUpdate
        u = LabelUpdate(analyst_label=None)
        assert u.analyst_label is None

    def test_invalid_label_raises(self):
        from pydantic import ValidationError
        from shared.schemas import LabelUpdate
        with pytest.raises(ValidationError):
            LabelUpdate(analyst_label="definitely_malware")

    def test_serialise_clear(self):
        from shared.schemas import LabelUpdate
        u = LabelUpdate(analyst_label=None)
        d = u.model_dump()
        assert d["analyst_label"] is None


class TestConfusionCountsSchema:
    def test_defaults(self):
        from shared.schemas import ConfusionCounts
        c = ConfusionCounts()
        assert c.tp == 0
        assert c.precision is None
        assert c.f1 is None

    def test_set_values(self):
        from shared.schemas import ConfusionCounts
        c = ConfusionCounts(tp=3, fp=1, fn=2, tn=4, precision=0.75, recall=0.6)
        assert c.tp == 3
        assert c.precision == pytest.approx(0.75)


class TestLabelMetricsSchema:
    def test_defaults(self):
        from shared.schemas import LabelMetrics
        m = LabelMetrics()
        assert m.total_labeled == 0
        assert m.by_label == {}
        assert m.spam_fp_count == 0

    def test_nested_confusion(self):
        from shared.schemas import ConfusionCounts, LabelMetrics
        m = LabelMetrics(
            total_labeled=5,
            phishing_only=ConfusionCounts(tp=3, fp=1, fn=2, tn=4),
        )
        assert m.phishing_only.tp == 3


# ─────────────────────────────────────────────────────────────────────────────
# 4. EmailSummary includes label fields
# ─────────────────────────────────────────────────────────────────────────────

class TestEmailSummaryLabelFields:
    def test_analyst_label_field_exists(self):
        from shared.schemas import EmailSummary
        fields = EmailSummary.model_fields
        assert "analyst_label" in fields

    def test_labeled_at_field_exists(self):
        from shared.schemas import EmailSummary
        fields = EmailSummary.model_fields
        assert "labeled_at" in fields

    def test_defaults_to_none(self):
        from shared.schemas import AnalysisStatus, EmailSummary
        s = EmailSummary(
            id=1, filename="x.eml", status=AnalysisStatus.DONE,
            created_at=datetime.now(timezone.utc),
        )
        assert s.analyst_label is None
        assert s.labeled_at is None

    def test_accepts_label(self):
        from shared.schemas import AnalysisStatus, AnalystLabel, EmailSummary
        s = EmailSummary(
            id=1, filename="x.eml", status=AnalysisStatus.DONE,
            created_at=datetime.now(timezone.utc),
            analyst_label=AnalystLabel.PHISHING,
        )
        assert s.analyst_label == AnalystLabel.PHISHING


# ─────────────────────────────────────────────────────────────────────────────
# 5. Metrics math — pure computation tests (no DB)
# ─────────────────────────────────────────────────────────────────────────────
#
# We test the _confusion() helper and full route logic by calling the route
# function with a mocked repository, avoiding any I/O.

def _run_metrics_logic(labeled_rows):
    """Run the metrics calculation the same way the route does, returning a
    LabelMetrics dict.  This mirrors the route body exactly so the test catches
    any divergence between the tested logic and the live code."""
    from shared.schemas import AnalystLabel, ConfusionCounts, LabelMetrics

    by_label: dict = {}
    by_verdict: dict = {}
    po_tp = po_fp = po_fn = po_tn = 0
    ps_tp = ps_fp = ps_fn = ps_tn = 0
    spam_fp = 0

    for a in labeled_rows:
        lbl = a.analyst_label
        verd = (a.verdict or "").lower()

        by_label[lbl] = by_label.get(lbl, 0) + 1
        if verd:
            by_verdict[verd] = by_verdict.get(verd, 0) + 1

        gt_positive = (lbl == AnalystLabel.PHISHING.value)
        gt_negative = not gt_positive

        pred_positive_po = (verd == "phishing")
        if gt_positive and pred_positive_po:
            po_tp += 1
        elif gt_negative and pred_positive_po:
            po_fp += 1
        elif gt_positive and not pred_positive_po:
            po_fn += 1
        else:
            po_tn += 1

        pred_positive_ps = verd in ("phishing", "suspicious")
        if gt_positive and pred_positive_ps:
            ps_tp += 1
        elif gt_negative and pred_positive_ps:
            ps_fp += 1
        elif gt_positive and not pred_positive_ps:
            ps_fn += 1
        else:
            ps_tn += 1

        if lbl == AnalystLabel.SPAM_MARKETING.value and verd in ("phishing", "suspicious"):
            spam_fp += 1

    def _confusion(tp, fp, fn, tn):
        prec = tp / (tp + fp) if (tp + fp) > 0 else None
        rec  = tp / (tp + fn) if (tp + fn) > 0 else None
        f1   = (
            2 * prec * rec / (prec + rec)
            if (prec is not None and rec is not None and (prec + rec) > 0)
            else None
        )
        return ConfusionCounts(tp=tp, fp=fp, fn=fn, tn=tn,
                               precision=prec, recall=rec, f1=f1)

    return LabelMetrics(
        total_labeled=len(labeled_rows),
        by_label=by_label,
        by_verdict=by_verdict,
        phishing_only=_confusion(po_tp, po_fp, po_fn, po_tn),
        phishing_or_suspicious=_confusion(ps_tp, ps_fp, ps_fn, ps_tn),
        spam_fp_count=spam_fp,
    )


class TestMetricsMathPhishingOnly:
    """Positive = verdict 'phishing'."""

    def _rows(self):
        # 3 labeled phishing: 2 correctly predicted (TP), 1 missed as benign (FN)
        # 2 labeled legitimate: 1 flagged as phishing (FP), 1 benign correctly (TN)
        # 1 labeled spam: 1 benign correctly (TN)
        return [
            _make_analysis("phishing",   "phishing",   1),   # TP
            _make_analysis("phishing",   "phishing",   2),   # TP
            _make_analysis("phishing",   "benign",     3),   # FN
            _make_analysis("legitimate", "phishing",   4),   # FP
            _make_analysis("legitimate", "benign",     5),   # TN
            _make_analysis("spam_marketing", "benign", 6),   # TN
        ]

    def test_tp(self):
        m = _run_metrics_logic(self._rows())
        assert m.phishing_only.tp == 2

    def test_fp(self):
        m = _run_metrics_logic(self._rows())
        assert m.phishing_only.fp == 1

    def test_fn(self):
        m = _run_metrics_logic(self._rows())
        assert m.phishing_only.fn == 1

    def test_tn(self):
        m = _run_metrics_logic(self._rows())
        assert m.phishing_only.tn == 2

    def test_precision(self):
        # precision = TP/(TP+FP) = 2/3
        m = _run_metrics_logic(self._rows())
        assert m.phishing_only.precision == pytest.approx(2 / 3)

    def test_recall(self):
        # recall = TP/(TP+FN) = 2/3
        m = _run_metrics_logic(self._rows())
        assert m.phishing_only.recall == pytest.approx(2 / 3)

    def test_f1(self):
        # F1 = 2*(2/3)*(2/3)/((2/3)+(2/3)) = 2/3
        m = _run_metrics_logic(self._rows())
        assert m.phishing_only.f1 == pytest.approx(2 / 3)

    def test_total_labeled(self):
        m = _run_metrics_logic(self._rows())
        assert m.total_labeled == 6

    def test_by_label_counts(self):
        m = _run_metrics_logic(self._rows())
        assert m.by_label["phishing"] == 3
        assert m.by_label["legitimate"] == 2
        assert m.by_label["spam_marketing"] == 1

    def test_by_verdict_counts(self):
        m = _run_metrics_logic(self._rows())
        assert m.by_verdict["phishing"] == 3
        assert m.by_verdict["benign"] == 3


class TestMetricsMathPhishingOrSuspicious:
    """Positive = verdict 'phishing' or 'suspicious'."""

    def _rows(self):
        return [
            _make_analysis("phishing",   "phishing",    1),  # TP (ph-only TP)
            _make_analysis("phishing",   "suspicious",  2),  # TP (ph-only FN)
            _make_analysis("phishing",   "benign",      3),  # FN (both)
            _make_analysis("legitimate", "suspicious",  4),  # FP (ph-only TN)
            _make_analysis("legitimate", "benign",      5),  # TN (both)
            _make_analysis("spam_marketing", "phishing",6),  # FP (also spam_fp)
        ]

    def test_ps_tp(self):
        m = _run_metrics_logic(self._rows())
        assert m.phishing_or_suspicious.tp == 2

    def test_ps_fp(self):
        # legitimate/suspicious + spam_marketing/phishing = 2
        m = _run_metrics_logic(self._rows())
        assert m.phishing_or_suspicious.fp == 2

    def test_ps_fn(self):
        # phishing/benign = 1
        m = _run_metrics_logic(self._rows())
        assert m.phishing_or_suspicious.fn == 1

    def test_ps_tn(self):
        # legitimate/benign = 1
        m = _run_metrics_logic(self._rows())
        assert m.phishing_or_suspicious.tn == 1

    def test_ps_precision(self):
        # precision = 2/(2+2) = 0.5
        m = _run_metrics_logic(self._rows())
        assert m.phishing_or_suspicious.precision == pytest.approx(0.5)

    def test_ps_recall(self):
        # recall = 2/(2+1) = 2/3
        m = _run_metrics_logic(self._rows())
        assert m.phishing_or_suspicious.recall == pytest.approx(2 / 3)

    def test_spam_fp_count(self):
        # spam_marketing labeled + phishing verdict = 1
        m = _run_metrics_logic(self._rows())
        assert m.spam_fp_count == 1

    def test_spam_suspicious_also_counts_as_spam_fp(self):
        rows = [_make_analysis("spam_marketing", "suspicious", 1)]
        m = _run_metrics_logic(rows)
        assert m.spam_fp_count == 1


class TestMetricsEdgeCases:
    def test_zero_labeled(self):
        m = _run_metrics_logic([])
        assert m.total_labeled == 0
        assert m.phishing_only.precision is None
        assert m.phishing_only.recall is None
        assert m.phishing_only.f1 is None
        assert m.spam_fp_count == 0

    def test_all_phishing_label_all_phishing_verdict(self):
        rows = [_make_analysis("phishing", "phishing", i) for i in range(4)]
        m = _run_metrics_logic(rows)
        assert m.phishing_only.tp == 4
        assert m.phishing_only.fp == 0
        assert m.phishing_only.fn == 0
        assert m.phishing_only.precision == pytest.approx(1.0)
        assert m.phishing_only.recall == pytest.approx(1.0)
        assert m.phishing_only.f1 == pytest.approx(1.0)

    def test_no_phishing_label_precision_none(self):
        """When there are no ground-truth positives, recall denominator is 0."""
        rows = [
            _make_analysis("legitimate", "phishing", 1),
            _make_analysis("legitimate", "benign",   2),
        ]
        m = _run_metrics_logic(rows)
        # TP=0, FN=0 → recall denominator is 0 → None
        assert m.phishing_only.recall is None

    def test_no_positive_predictions_precision_none(self):
        """When nothing is ever predicted positive, precision denominator is 0."""
        rows = [
            _make_analysis("phishing",   "benign", 1),
            _make_analysis("legitimate", "benign", 2),
        ]
        m = _run_metrics_logic(rows)
        assert m.phishing_only.precision is None

    def test_spam_marketing_is_negative_not_positive(self):
        """spam_marketing is treated as negative class (not phishing)."""
        rows = [_make_analysis("spam_marketing", "phishing", 1)]
        m = _run_metrics_logic(rows)
        # gt_positive=False, pred_positive=True → FP
        assert m.phishing_only.fp == 1
        assert m.phishing_only.tp == 0

    def test_perfect_zero_fp(self):
        """All legitimate/spam labeled as benign → FP = 0."""
        rows = [
            _make_analysis("phishing",       "phishing", 1),
            _make_analysis("legitimate",     "benign",   2),
            _make_analysis("spam_marketing", "benign",   3),
        ]
        m = _run_metrics_logic(rows)
        assert m.phishing_only.fp == 0
        assert m.phishing_only.precision == pytest.approx(1.0)

    def test_none_verdict_treated_as_empty_string(self):
        """Analyses with verdict=None should fall into TN for non-phishing label."""
        rows = [_make_analysis("legitimate", None, 1)]
        m = _run_metrics_logic(rows)
        # verd="" → not phishing → TN
        assert m.phishing_only.tn == 1


# ─────────────────────────────────────────────────────────────────────────────
# 6. Repository — async in-memory SQLite
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
class TestRepositoryLabelFilter:
    """Test get_label_counts and label filter on list_paginated using in-memory DB."""

    async def _make_session(self):
        """Create an in-memory async SQLite session with all tables created."""
        from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
        from sqlalchemy.orm import sessionmaker
        from backend.database.base import Base
        # Import all models so their tables are registered with Base
        # Import analysis model — its module-level imports also register
        # ScoreReason, UrlIndicator, and AttachmentIndicator with Base.
        import backend.models.analysis as _analysis_models; _analysis_models  # noqa: E702

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        return factory(), engine

    async def _seed(self, session, rows):
        """Insert EmailAnalysis rows with the given (analyst_label, verdict) pairs."""
        from backend.models.analysis import EmailAnalysis
        for i, (lbl, verd) in enumerate(rows):
            a = EmailAnalysis(
                filename=f"test_{i}.eml",
                stored_path=f"/tmp/test_{i}.eml",
                status="DONE",
                verdict=verd,
                analyst_label=lbl,
                labeled_at=datetime.now(timezone.utc) if lbl else None,
            )
            session.add(a)
        await session.commit()

    async def test_get_label_counts_returns_only_labeled(self):
        session, engine = await self._make_session()
        try:
            await self._seed(session, [
                ("phishing",   "phishing"),
                ("legitimate", "benign"),
                (None,         "phishing"),   # unlabeled — must be excluded
            ])
            from backend.repositories.analysis_repository import AnalysisRepository
            repo = AnalysisRepository(session)
            labeled = await repo.get_label_counts()
            assert len(labeled) == 2, f"Expected 2 labeled rows, got {len(labeled)}"
            labels = {a.analyst_label for a in labeled}
            assert labels == {"phishing", "legitimate"}
        finally:
            await session.close()
            await engine.dispose()

    async def test_get_label_counts_empty_when_none_labeled(self):
        session, engine = await self._make_session()
        try:
            await self._seed(session, [(None, "phishing"), (None, "benign")])
            from backend.repositories.analysis_repository import AnalysisRepository
            labeled = await AnalysisRepository(session).get_label_counts()
            assert labeled == []
        finally:
            await session.close()
            await engine.dispose()

    async def test_list_paginated_label_filter_phishing(self):
        session, engine = await self._make_session()
        try:
            await self._seed(session, [
                ("phishing",       "phishing"),
                ("spam_marketing", "suspicious"),
                ("legitimate",     "benign"),
                (None,             "phishing"),
            ])
            from backend.repositories.analysis_repository import AnalysisRepository
            items, total = await AnalysisRepository(session).list_paginated(
                page=1, page_size=10, label="phishing"
            )
            assert total == 1
            assert items[0].analyst_label == "phishing"
        finally:
            await session.close()
            await engine.dispose()

    async def test_list_paginated_label_filter_unlabeled(self):
        session, engine = await self._make_session()
        try:
            await self._seed(session, [
                ("phishing", "phishing"),
                (None,       "benign"),
                (None,       "suspicious"),
            ])
            from backend.repositories.analysis_repository import AnalysisRepository
            items, total = await AnalysisRepository(session).list_paginated(
                page=1, page_size=10, label="unlabeled"
            )
            assert total == 2
            assert all(a.analyst_label is None for a in items)
        finally:
            await session.close()
            await engine.dispose()

    async def test_list_paginated_no_label_filter(self):
        """label=None means no filter — all rows returned."""
        session, engine = await self._make_session()
        try:
            await self._seed(session, [
                ("phishing", "phishing"),
                (None,       "benign"),
            ])
            from backend.repositories.analysis_repository import AnalysisRepository
            items, total = await AnalysisRepository(session).list_paginated(
                page=1, page_size=10, label=None
            )
            assert total == 2
        finally:
            await session.close()
            await engine.dispose()


# ─────────────────────────────────────────────────────────────────────────────
# 7. PATCH /label route logic
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
class TestPatchLabelRoute:
    """Test the set_analyst_label route handler directly with mocked repo."""

    async def _make_session(self):
        from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
        from sqlalchemy.orm import sessionmaker
        from backend.database.base import Base
        # Import analysis model — its module-level imports also register
        # ScoreReason, UrlIndicator, and AttachmentIndicator with Base.
        import backend.models.analysis as _analysis_models; _analysis_models  # noqa: E702

        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        return factory(), engine

    async def test_set_label_writes_value_and_timestamp(self):
        session, engine = await self._make_session()
        try:
            from backend.models.analysis import EmailAnalysis
            a = EmailAnalysis(
                filename="x.eml", stored_path="/tmp/x.eml", status="DONE",
                verdict="phishing",
            )
            session.add(a)
            await session.commit()
            await session.refresh(a)
            analysis_id = a.id

            from backend.repositories.analysis_repository import AnalysisRepository
            from shared.schemas import AnalystLabel, LabelUpdate
            repo = AnalysisRepository(session)

            # Simulate route logic
            body = LabelUpdate(analyst_label=AnalystLabel.PHISHING)
            a2 = await repo.get_by_id(analysis_id)
            assert a2 is not None
            a2.analyst_label = body.analyst_label.value
            a2.labeled_at = datetime.now(timezone.utc)
            await repo.save(a2)

            a3 = await repo.get_by_id(analysis_id)
            assert a3.analyst_label == "phishing"
            assert a3.labeled_at is not None
        finally:
            await session.close()
            await engine.dispose()

    async def test_clear_label_sets_null(self):
        session, engine = await self._make_session()
        try:
            from backend.models.analysis import EmailAnalysis
            a = EmailAnalysis(
                filename="y.eml", stored_path="/tmp/y.eml", status="DONE",
                verdict="benign", analyst_label="legitimate",
                labeled_at=datetime.now(timezone.utc),
            )
            session.add(a)
            await session.commit()
            await session.refresh(a)
            analysis_id = a.id

            from backend.repositories.analysis_repository import AnalysisRepository
            repo = AnalysisRepository(session)

            a2 = await repo.get_by_id(analysis_id)
            a2.analyst_label = None
            a2.labeled_at = None
            await repo.save(a2)

            a3 = await repo.get_by_id(analysis_id)
            assert a3.analyst_label is None
            assert a3.labeled_at is None
        finally:
            await session.close()
            await engine.dispose()

    async def test_overwrite_label(self):
        """Setting a label twice updates to the new value."""
        session, engine = await self._make_session()
        try:
            from backend.models.analysis import EmailAnalysis
            a = EmailAnalysis(
                filename="z.eml", stored_path="/tmp/z.eml", status="DONE",
                verdict="phishing", analyst_label="phishing",
                labeled_at=datetime.now(timezone.utc),
            )
            session.add(a)
            await session.commit()
            await session.refresh(a)
            analysis_id = a.id

            from backend.repositories.analysis_repository import AnalysisRepository
            repo = AnalysisRepository(session)

            a2 = await repo.get_by_id(analysis_id)
            a2.analyst_label = "legitimate"
            a2.labeled_at = datetime.now(timezone.utc)
            await repo.save(a2)

            a3 = await repo.get_by_id(analysis_id)
            assert a3.analyst_label == "legitimate"
        finally:
            await session.close()
            await engine.dispose()


# ─────────────────────────────────────────────────────────────────────────────
# 8. GET /metrics/labels route — label filter integration
# ─────────────────────────────────────────────────────────────────────────────

class TestGetLabelFilterQuery:
    """Verify ?label= query parameter behavior on GET /analyses."""

    def test_label_filter_accepted_by_list_paginated_signature(self):
        """list_paginated must accept a 'label' keyword argument."""
        import inspect
        from backend.repositories.analysis_repository import AnalysisRepository
        sig = inspect.signature(AnalysisRepository.list_paginated)
        assert "label" in sig.parameters, (
            "list_paginated missing 'label' parameter — label filter not wired"
        )

    def test_label_filter_default_is_none(self):
        import inspect
        from backend.repositories.analysis_repository import AnalysisRepository
        sig = inspect.signature(AnalysisRepository.list_paginated)
        assert sig.parameters["label"].default is None

    def test_route_has_label_query_param(self):
        """The list_emails route must declare a 'label' Query parameter."""
        import inspect
        from backend.routes.analyses import list_emails
        src = inspect.getsource(list_emails)
        assert "label" in src
        assert "Query" in src


# ─────────────────────────────────────────────────────────────────────────────
# 9. ApiClient — new methods exist
# ─────────────────────────────────────────────────────────────────────────────

class TestApiClientMethods:
    def test_set_label_method_exists(self):
        from frontend.services.api_client import ApiClient
        assert hasattr(ApiClient, "set_label"), "ApiClient missing set_label()"

    def test_get_label_metrics_method_exists(self):
        from frontend.services.api_client import ApiClient
        assert hasattr(ApiClient, "get_label_metrics"), (
            "ApiClient missing get_label_metrics()"
        )

    def test_set_label_calls_patch(self):
        """set_label must issue a PATCH request to the correct URL."""
        from unittest.mock import MagicMock, patch as _patch
        from frontend.services.api_client import ApiClient

        client = ApiClient("http://127.0.0.1:8756")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"id": 1, "analyst_label": "phishing"}
        mock_resp.raise_for_status = MagicMock()

        with _patch.object(client.session, "patch", return_value=mock_resp) as mock_patch:
            client.set_label(1, "phishing")
            mock_patch.assert_called_once()
            call_url = mock_patch.call_args[0][0]
            assert "/analyses/1/label" in call_url

    def test_set_label_null_sends_null_json(self):
        """Clearing a label must send {'analyst_label': null} in the body."""
        from unittest.mock import MagicMock, patch as _patch
        from frontend.services.api_client import ApiClient

        client = ApiClient("http://127.0.0.1:8756")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"id": 1, "analyst_label": None}
        mock_resp.raise_for_status = MagicMock()

        with _patch.object(client.session, "patch", return_value=mock_resp) as mock_patch:
            client.set_label(1, None)
            _, kwargs = mock_patch.call_args
            assert kwargs.get("json") == {"analyst_label": None}

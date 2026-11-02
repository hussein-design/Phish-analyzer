"""Pure DB access for EmailAnalysis and its child rows.

No business/scoring logic lives here -- that belongs in services/. This
layer only knows how to build queries and persist the ORM graph handed to it.
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models.analysis import EmailAnalysis

SORTABLE_COLUMNS = {
    "created_at": EmailAnalysis.created_at,
    "score": EmailAnalysis.score,
    "verdict": EmailAnalysis.verdict,
    "filename": EmailAnalysis.filename,
}


class AnalysisRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def mark_interrupted(self) -> int:
        """Mark every PENDING or RUNNING analysis as FAILED.

        Called once at startup so rows left in an incomplete state by a
        previous process (e.g. a crash, a forced-quit, or a machine restart)
        never stay stuck as "Analyzing…" in the UI.

        Returns the number of rows updated.
        """
        from sqlalchemy import update as _update

        stmt = (
            _update(EmailAnalysis)
            .where(EmailAnalysis.status.in_(("PENDING", "RUNNING")))
            .values(
                status="FAILED",
                error_message="Analysis interrupted — the app was closed before it could finish.",
            )
        )
        result = await self.session.execute(stmt)
        await self.session.commit()
        return result.rowcount  # type: ignore[return-value]

    async def create_pending(self, *, filename: str, stored_path: str) -> EmailAnalysis:
        analysis = EmailAnalysis(filename=filename, stored_path=stored_path, status="PENDING")
        self.session.add(analysis)
        await self.session.commit()
        await self.session.refresh(analysis)
        return analysis

    async def get_by_id(self, analysis_id: int) -> EmailAnalysis | None:
        return await self.session.get(EmailAnalysis, analysis_id)

    async def save(self, analysis: EmailAnalysis) -> EmailAnalysis:
        self.session.add(analysis)
        await self.session.commit()
        await self.session.refresh(analysis)
        return analysis

    async def delete(self, analysis: EmailAnalysis) -> None:
        await self.session.delete(analysis)
        await self.session.commit()

    async def delete_all(self) -> int:
        """Delete every analysis row (and their stored .eml files) and return
        the count removed."""
        all_items = (await self.session.execute(select(EmailAnalysis))).scalars().all()
        count = len(all_items)
        stored_paths = [item.stored_path for item in all_items if item.stored_path]
        for item in all_items:
            await self.session.delete(item)
        await self.session.commit()
        # Clean up uploaded .eml files after the DB commit succeeds
        for path_str in stored_paths:
            Path(path_str).unlink(missing_ok=True)
        return count

    async def list_paginated(
        self,
        *,
        page: int,
        page_size: int,
        search: str | None = None,
        status: str | None = None,
        verdict: str | None = None,
        label: str | None = None,
        sort_by: str = "created_at",
        sort_dir: str = "desc",
    ) -> tuple[list[EmailAnalysis], int]:
        stmt = select(EmailAnalysis)
        count_stmt = select(func.count()).select_from(EmailAnalysis)

        if search:
            like = f"%{search}%"
            condition = (
                EmailAnalysis.filename.ilike(like)
                | EmailAnalysis.subject.ilike(like)
                | EmailAnalysis.from_addr.ilike(like)
            )
            stmt = stmt.where(condition)
            count_stmt = count_stmt.where(condition)
        if status:
            stmt = stmt.where(EmailAnalysis.status == status)
            count_stmt = count_stmt.where(EmailAnalysis.status == status)
        if verdict:
            stmt = stmt.where(EmailAnalysis.verdict == verdict)
            count_stmt = count_stmt.where(EmailAnalysis.verdict == verdict)
        if label is not None:
            if label == "unlabeled":
                # Special sentinel: filter to rows with no analyst label
                stmt = stmt.where(EmailAnalysis.analyst_label.is_(None))
                count_stmt = count_stmt.where(EmailAnalysis.analyst_label.is_(None))
            else:
                stmt = stmt.where(EmailAnalysis.analyst_label == label)
                count_stmt = count_stmt.where(EmailAnalysis.analyst_label == label)

        column = SORTABLE_COLUMNS.get(sort_by, EmailAnalysis.created_at)
        stmt = stmt.order_by(column.desc() if sort_dir == "desc" else column.asc())
        stmt = stmt.offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_stmt)).scalar_one()
        items = (await self.session.execute(stmt)).scalars().all()
        return list(items), total

    async def get_label_counts(self) -> list[EmailAnalysis]:
        """Return all labeled analyses (analyst_label IS NOT NULL).

        Fetches only the columns needed for metrics: verdict + analyst_label.
        Returns the full ORM objects so callers can access any field without
        a separate query — the table is small enough that this is fine.
        """
        stmt = select(EmailAnalysis).where(
            EmailAnalysis.analyst_label.is_not(None)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

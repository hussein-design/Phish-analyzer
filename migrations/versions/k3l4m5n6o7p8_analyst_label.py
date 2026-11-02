"""Add analyst_label and labeled_at to email_analyses.

Revision ID: k3l4m5n6o7p8
Revises: j2k3l4m5n6o7
Create Date: 2026-11-02

Schema additions
----------------
email_analyses.analyst_label  VARCHAR(20), nullable
    Allowed values: "phishing" | "spam_marketing" | "legitimate"
    NULL means not yet labeled — the default for all existing and new rows.
    Enforcement of the allowed-value set is done at the application layer
    (FastAPI route + Pydantic enum), not in the DB, so this column has no
    CHECK constraint.  This matches the project's pattern for other
    controlled-vocabulary string columns (verdict, status).

email_analyses.labeled_at  DATETIME (timezone-aware), nullable
    Set to the current UTC timestamp whenever analyst_label is written.
    Cleared to NULL when analyst_label is cleared (set to null).

Both columns have no server_default so pre-existing rows remain NULL — the
NULL sentinel means "not yet labeled", which is the correct interpretation
for all analyses that predate this migration.

Downgrade: drops both columns.
"""

import sqlalchemy as sa
from alembic import op


# revision identifiers, used by Alembic.
revision = "k3l4m5n6o7p8"
down_revision = "j2k3l4m5n6o7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("email_analyses", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "analyst_label",
                sa.String(length=20),
                nullable=True,
                # No server_default — old rows stay NULL
                # (NULL = not yet labeled).
            )
        )
        batch_op.add_column(
            sa.Column(
                "labeled_at",
                sa.DateTime(timezone=True),
                nullable=True,
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("email_analyses", schema=None) as batch_op:
        batch_op.drop_column("labeled_at")
        batch_op.drop_column("analyst_label")

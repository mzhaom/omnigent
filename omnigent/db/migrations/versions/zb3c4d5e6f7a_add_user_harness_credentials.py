"""Add per-user harness credentials.

Revision ID: zb3c4d5e6f7a
Revises: e5d9bc8ac650
Create Date: 2026-08-16 00:00:00.000000

Creates ``user_harness_credentials``, holding each user's own model / git
credential (``CLAUDE_CODE_OAUTH_TOKEN``, ``CODEX_ACCESS_TOKEN``, …) for
projection into the managed sandbox their sessions run in. Values are stored
Fernet-encrypted; the key lives outside the database in
``OMNIGENT_CREDENTIALS_KEK``.

Additive. Deployments that never set a per-user credential keep using the
deployment-wide credential and leave this table empty.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "zb3c4d5e6f7a"
down_revision: str | None = "e5d9bc8ac650"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the ``user_harness_credentials`` table."""
    op.create_table(
        "user_harness_credentials",
        sa.Column("workspace_id", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("user_id", sa.String(128), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        sa.Column("hint", sa.String(8), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        # (workspace_id, user_id) leads the PK so the hot query — "every
        # credential for this user at launch" — is a prefix scan rather than a
        # full-table scan; `name` trails to complete the key.
        sa.PrimaryKeyConstraint("workspace_id", "user_id", "name"),
    )


def downgrade() -> None:
    """Drop the ``user_harness_credentials`` table."""
    op.drop_table("user_harness_credentials")

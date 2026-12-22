"""Scans, findings, evidence and finding history.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("profile", sa.String(length=32), nullable=False, server_default="full"),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="queued"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("summary", JSONType, nullable=True),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.CheckConstraint(
            "status in ('queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_scans_status_valid",
        ),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], name="fk_scans_requested_by_users", ondelete="SET NULL"),
    )
    op.create_index("ix_scans_target_status", "scans", ["target_id", "status"])
    op.create_index("ix_scans_created_at", "scans", ["created_at"])

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("check_id", sa.String(length=96), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("cvss_vector", sa.String(length=128), nullable=False),
        sa.Column("owasp_category", sa.String(length=16), nullable=False),
        sa.Column("endpoint", sa.String(length=300), nullable=True),
        sa.Column("method", sa.String(length=10), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="open"),
        sa.Column("assignee_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("last_scan_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.CheckConstraint(
            "severity in ('critical', 'high', 'medium', 'low', 'informational')",
            name="ck_findings_severity_valid",
        ),
        sa.CheckConstraint(
            "status in ('open', 'in_progress', 'fixed', 'verified', 'accepted_risk', 'false_positive')",
            name="ck_findings_status_valid",
        ),
        sa.ForeignKeyConstraint(["assignee_id"], ["users.id"], name="fk_findings_assignee_id_users", ondelete="SET NULL"),
        sa.UniqueConstraint("target_id", "fingerprint", name="uq_findings_target_id_fingerprint"),
    )
    op.create_index("ix_findings_target_status", "findings", ["target_id", "status"])
    op.create_index("ix_findings_severity", "findings", ["severity"])

    op.create_table(
        "evidence",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("request", sa.Text(), nullable=True),
        sa.Column("response", sa.Text(), nullable=True),
        sa.Column("steps", JSONType, nullable=True),
        sa.Column("expected", sa.Text(), nullable=True),
        sa.Column("actual", sa.Text(), nullable=True),
        sa.Column("curl", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], name="fk_evidence_finding_id_findings", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name="fk_evidence_scan_id_scans", ondelete="CASCADE"),
    )
    op.create_index("ix_evidence_finding_scan", "evidence", ["finding_id", "scan_id"])

    op.create_table(
        "finding_history",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("from_status", sa.String(length=16), nullable=True),
        sa.Column("to_status", sa.String(length=16), nullable=False),
        sa.Column("actor_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("note", sa.String(length=1000), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], name="fk_finding_history_finding_id_findings", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], name="fk_finding_history_actor_id_users", ondelete="SET NULL"),
    )
    op.create_index("ix_finding_history_finding", "finding_history", ["finding_id", "created_at"])


def downgrade() -> None:
    op.drop_table("finding_history")
    op.drop_table("evidence")
    op.drop_table("findings")
    op.drop_table("scans")

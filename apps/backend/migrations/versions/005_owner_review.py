"""Separate owner declarations from fixture results."""
from alembic import op

revision = "005"
down_revision = "004"


def upgrade():
    op.execute("""
    ALTER TABLE assessments DROP CONSTRAINT assessments_source_check,
        ADD CONSTRAINT assessments_source_check CHECK (
            (source='fixture' AND ruleset='fixture-1.0') OR
            (source='owner' AND ruleset='owner-1.0'));
    GRANT INSERT(source) ON assessments TO zt_app;
    """)


def downgrade():
    # Refuse to discard or relabel any imported evidence.
    op.execute("""
    ALTER TABLE assessments DROP CONSTRAINT assessments_source_check,
        ADD CONSTRAINT assessments_source_check CHECK (source='fixture');
    REVOKE INSERT(source) ON assessments FROM zt_app;
    """)

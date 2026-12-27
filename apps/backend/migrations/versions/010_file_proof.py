"""Bind each challenge to one proof method."""
from alembic import op

revision = "010"
down_revision = "009"


def upgrade():
    op.execute("""
        ALTER TABLE targets ADD COLUMN proof_method text NOT NULL DEFAULT 'dns'
            CHECK (proof_method IN ('dns','file'));
        GRANT UPDATE(proof_method) ON targets TO zt_app;
    """)


def downgrade():
    op.execute("""
        UPDATE targets SET verified_until=NULL, challenge_until=now(), challenge='',
            grant_id=NULL, granted_at=NULL, granted_by=NULL, revoked_at=NULL
            WHERE proof_method='file';
        ALTER TABLE targets DROP COLUMN proof_method;
    """)

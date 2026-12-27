"""Workspace history, with atomic sanitized check records per simulation."""
from alembic import op

revision = "004"
down_revision = "003"


def upgrade():
    op.execute("""
    CREATE TABLE assessments (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        target_id uuid NOT NULL,
        FOREIGN KEY (tenant_id,target_id) REFERENCES targets(tenant_id,id),
        actor uuid NOT NULL REFERENCES app_users,
        grant_id uuid NOT NULL,
        source text NOT NULL DEFAULT 'fixture' CHECK(source='fixture'),
        ruleset text NOT NULL,
        status text NOT NULL DEFAULT 'queued'
          CHECK(status IN ('queued','running','completed','partial','cancelled','failed')),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        started_at timestamptz,
        finished_at timestamptz,
        reason text,
        coverage integer CHECK(coverage BETWEEN 0 AND 100),
        checks jsonb NOT NULL DEFAULT '[]' CHECK(jsonb_typeof(checks)='array')
    );
    CREATE UNIQUE INDEX one_active ON assessments(target_id)
        WHERE status IN ('queued','running');
    CREATE INDEX recent_assessments ON assessments(tenant_id,created_at DESC);
    ALTER TABLE assessments ENABLE ROW LEVEL SECURITY;
    ALTER TABLE assessments FORCE ROW LEVEL SECURITY;
    CREATE POLICY scoped ON assessments TO zt_app
        USING (EXISTS (SELECT FROM tenants WHERE id=assessments.tenant_id));
    CREATE POLICY requester ON assessments AS RESTRICTIVE FOR INSERT TO zt_app
        WITH CHECK (actor=zt_actor());
    GRANT SELECT, INSERT(tenant_id,target_id,actor,grant_id,ruleset),
        UPDATE(status,started_at,finished_at,reason,coverage,checks)
        ON assessments TO zt_app;
    """)


def downgrade():
    op.drop_table("assessments")

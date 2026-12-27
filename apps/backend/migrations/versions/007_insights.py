"""Append-only supplemental evidence, isolated from assessment checks."""
from alembic import op

revision = "007"
down_revision = "006"


def upgrade():
    op.execute("""
    CREATE TABLE enrichments (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id uuid NOT NULL, assessment_id uuid NOT NULL,
        FOREIGN KEY (tenant_id,assessment_id) REFERENCES assessments(tenant_id,id),
        actor uuid NOT NULL REFERENCES app_users,
        kind text NOT NULL CHECK (kind IN ('summary','explanation','dependencies')),
        slot integer NOT NULL CHECK (
          (kind='explanation' AND slot BETWEEN 1 AND 200) OR
          (kind<>'explanation' AND slot=0)),
        provider text NOT NULL, revision text NOT NULL,
        result jsonb NOT NULL CHECK(jsonb_typeof(result)='object'),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp()
    );
    CREATE INDEX enrichment_recent ON enrichments(assessment_id,kind,slot,id DESC);
    ALTER TABLE enrichments ENABLE ROW LEVEL SECURITY;
    ALTER TABLE enrichments FORCE ROW LEVEL SECURITY;
    CREATE POLICY enrichment_scope ON enrichments TO zt_app
        USING (EXISTS (SELECT FROM tenants WHERE id=enrichments.tenant_id))
        WITH CHECK (actor=zt_actor() AND EXISTS (
            SELECT FROM assessments a WHERE a.id=enrichments.assessment_id
            AND a.tenant_id=enrichments.tenant_id));
    GRANT SELECT,INSERT(tenant_id,assessment_id,actor,kind,slot,provider,revision,result)
        ON enrichments TO zt_app;
    """)


def downgrade():
    op.drop_table("enrichments")

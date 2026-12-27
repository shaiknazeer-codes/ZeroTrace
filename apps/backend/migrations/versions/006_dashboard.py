"""Import provenance and append-only remediation decisions."""
from alembic import op

revision = "006"
down_revision = "005"


def upgrade():
    op.execute("""
    ALTER TABLE assessments DROP CONSTRAINT assessments_source_check,
        ADD COLUMN file_sha256 text,
        ADD UNIQUE (tenant_id,id),
        ADD CONSTRAINT assessments_source_check CHECK (
            (file_sha256 IS NULL AND (
                (source='fixture' AND ruleset='fixture-1.0') OR
                (source='owner' AND ruleset='owner-1.0'))) OR
            (source='import' AND file_sha256 IS NOT NULL AND file_sha256 ~ '^[0-9a-f]{64}$'
                AND ruleset IN ('zerotrace-1','cyclonedx-1.5','cyclonedx-1.6')));
    GRANT INSERT(file_sha256) ON assessments TO zt_app;

    CREATE TABLE remediation_events (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id uuid NOT NULL, assessment_id uuid NOT NULL,
        FOREIGN KEY(tenant_id,assessment_id) REFERENCES assessments(tenant_id,id),
        rule text NOT NULL, actor uuid NOT NULL REFERENCES app_users,
        status text NOT NULL CHECK(status IN ('open','in_progress','resolved','accepted')),
        changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
    );
    CREATE INDEX remediation_latest ON remediation_events(assessment_id,rule,id DESC);
    ALTER TABLE remediation_events ENABLE ROW LEVEL SECURITY;
    ALTER TABLE remediation_events FORCE ROW LEVEL SECURITY;
    CREATE POLICY scoped ON remediation_events TO zt_app
        USING (EXISTS (SELECT FROM tenants WHERE id=remediation_events.tenant_id))
        WITH CHECK (actor=zt_actor() AND EXISTS (
            SELECT FROM assessments a WHERE a.id=remediation_events.assessment_id
              AND a.tenant_id=remediation_events.tenant_id
              AND a.checks @> jsonb_build_array(jsonb_build_object(
                  'rule',remediation_events.rule,'outcome','observed'))));
    GRANT SELECT,INSERT(tenant_id,assessment_id,rule,actor,status) ON remediation_events TO zt_app;
    """)


def downgrade():
    op.execute("""
    ALTER TABLE assessments DROP CONSTRAINT assessments_source_check,
        ADD CONSTRAINT assessments_source_check CHECK (
            (source='fixture' AND ruleset='fixture-1.0') OR
            (source='owner' AND ruleset='owner-1.0'));
    DROP TABLE remediation_events;
    ALTER TABLE assessments DROP COLUMN file_sha256, DROP CONSTRAINT assessments_tenant_id_id_key;
    """)

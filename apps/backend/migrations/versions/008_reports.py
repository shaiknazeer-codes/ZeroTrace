"""Immutable, private report pairs bound to the original assessment grant."""
from alembic import op

revision = "008"
down_revision = "007"


def upgrade():
    op.execute("""
    CREATE TABLE reports (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        assessment_id uuid NOT NULL,
        FOREIGN KEY(tenant_id,assessment_id) REFERENCES assessments(tenant_id,id),
        actor uuid NOT NULL REFERENCES app_users,
        generated_at timestamptz NOT NULL,
        document jsonb NOT NULL CHECK(jsonb_typeof(document)='object'
            AND octet_length(document::text)<=1048576),
        pdf bytea NOT NULL CHECK(octet_length(pdf) BETWEEN 1 AND 3145728)
    );
    CREATE INDEX reports_recent ON reports(tenant_id,generated_at DESC);
    ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
    ALTER TABLE reports FORCE ROW LEVEL SECURITY;
    CREATE POLICY report_access ON reports TO zt_app USING (
        EXISTS (SELECT FROM assessments a JOIN targets t
            ON t.id=a.target_id AND t.tenant_id=a.tenant_id
            WHERE a.id=reports.assessment_id AND a.tenant_id=reports.tenant_id
              AND t.grant_id=a.grant_id AND t.revoked_at IS NULL
              AND t.verified_until>clock_timestamp())
    );
    CREATE POLICY author ON reports AS RESTRICTIVE FOR INSERT TO zt_app
        WITH CHECK(actor=zt_actor());
    GRANT SELECT,INSERT ON reports TO zt_app;
    """)


def downgrade():
    op.drop_table("reports")

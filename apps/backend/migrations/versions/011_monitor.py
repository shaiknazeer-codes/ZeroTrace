"""Bounded availability observations isolated from assessment evidence."""
from alembic import op

revision = "011"
down_revision = "010"


def upgrade():
    op.execute("""
    CREATE TABLE monitor_checks (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL, target_id uuid NOT NULL, grant_id uuid NOT NULL,
        actor uuid NOT NULL REFERENCES app_users,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        due_at timestamptz NOT NULL, finished_at timestamptz,
        outcome text NOT NULL DEFAULT 'queued' CHECK (outcome IN
            ('queued','cancelled','blocked','inconclusive','response','timeout','tls_error','unreachable')),
        http_status smallint CHECK (http_status BETWEEN 200 AND 599),
        latency_ms integer CHECK (latency_ms>=0),
        certificate_until timestamptz,
        FOREIGN KEY(tenant_id,target_id) REFERENCES targets(tenant_id,id)
    );
    CREATE INDEX monitor_recent ON monitor_checks(tenant_id,target_id,due_at DESC);
    CREATE INDEX monitor_expiry ON monitor_checks(created_at);
    ALTER TABLE monitor_checks ENABLE ROW LEVEL SECURITY;
    ALTER TABLE monitor_checks FORCE ROW LEVEL SECURITY;
    CREATE POLICY monitor_scope ON monitor_checks TO zt_app USING (
        created_at >= now()-interval '30 days' AND EXISTS (
        SELECT FROM targets t WHERE t.tenant_id=monitor_checks.tenant_id
          AND t.id=monitor_checks.target_id AND t.grant_id=monitor_checks.grant_id
          AND t.revoked_at IS NULL AND t.verified_until>clock_timestamp()));
    GRANT SELECT, INSERT(tenant_id,target_id,grant_id,actor,due_at),
        UPDATE(outcome,finished_at,http_status,latency_ms,certificate_until) ON monitor_checks TO zt_app;
    CREATE FUNCTION public.zt_monitor_cleanup() RETURNS integer
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      DECLARE removed int;
      BEGIN
        DELETE FROM public.monitor_checks WHERE id IN (
            SELECT id FROM public.monitor_checks WHERE created_at<now()-interval '30 days'
            ORDER BY created_at LIMIT 500 FOR UPDATE SKIP LOCKED);
        GET DIAGNOSTICS removed = ROW_COUNT;
        RETURN removed;
      END $$;
    REVOKE ALL ON FUNCTION public.zt_monitor_cleanup() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION public.zt_monitor_cleanup() TO zt_app;
    """)


def downgrade():
    op.execute("DROP FUNCTION public.zt_monitor_cleanup(); DROP TABLE monitor_checks;")

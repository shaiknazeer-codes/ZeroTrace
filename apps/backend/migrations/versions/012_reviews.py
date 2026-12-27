"""Short-lived, grant-scoped snapshots of stored evidence."""
from alembic import op

revision = "012"
down_revision = "011"


def upgrade():
    op.execute("""
    CREATE TABLE evidence_reviews (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL, target_id uuid NOT NULL, grant_id uuid NOT NULL,
        actor uuid NOT NULL DEFAULT zt_actor() REFERENCES app_users,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        scheduled boolean NOT NULL,
        summary jsonb NOT NULL CHECK(jsonb_typeof(summary)='object' AND octet_length(summary::text)<=32768),
        FOREIGN KEY(tenant_id,target_id) REFERENCES targets(tenant_id,id)
    );
    CREATE INDEX review_history ON evidence_reviews(tenant_id,target_id,created_at DESC);
    CREATE INDEX review_expiry ON evidence_reviews(created_at);
    ALTER TABLE evidence_reviews ENABLE ROW LEVEL SECURITY;
    ALTER TABLE evidence_reviews FORCE ROW LEVEL SECURITY;
    CREATE POLICY active_review ON evidence_reviews TO zt_app USING (
      created_at >= now()-interval '30 days' AND EXISTS (
        SELECT FROM targets t WHERE t.id=evidence_reviews.target_id
        AND t.tenant_id=evidence_reviews.tenant_id AND t.grant_id=evidence_reviews.grant_id
        AND t.revoked_at IS NULL AND t.verified_until>clock_timestamp()));
    GRANT SELECT, INSERT(tenant_id,target_id,grant_id,scheduled,summary) ON evidence_reviews TO zt_app;
    CREATE FUNCTION public.zt_review_cleanup() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE removed int;
    BEGIN
        DELETE FROM public.evidence_reviews WHERE id IN (
            SELECT id FROM public.evidence_reviews WHERE created_at<now()-interval '30 days'
            ORDER BY created_at LIMIT 500 FOR UPDATE SKIP LOCKED);
        GET DIAGNOSTICS removed = ROW_COUNT;
        RETURN removed;
    END $$;
    REVOKE ALL ON FUNCTION public.zt_review_cleanup() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION public.zt_review_cleanup() TO zt_app;
    """)


def downgrade():
    op.execute("DROP FUNCTION public.zt_review_cleanup(); DROP TABLE evidence_reviews;")

"""Bounded cleanup with fixed cutoffs. No arbitrary delete rights for the app."""
from alembic import op

revision = "009"
down_revision = "008"


def upgrade():
    op.execute("""
    CREATE INDEX reports_expiry ON reports(generated_at);
    CREATE INDEX enrichment_expiry ON enrichments(created_at);
    CREATE INDEX assessment_expiry ON assessments(created_at);
    CREATE INDEX audit_expiry ON audit_events(occurred_at);
    CREATE FUNCTION public.zt_cleanup() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE
        removed int := 0;
        affected int;
        old_ids uuid[];
    BEGIN
        IF NOT pg_try_advisory_xact_lock(64217899) THEN RETURN 0; END IF;
        DELETE FROM public.reports WHERE id IN (
            SELECT id FROM public.reports WHERE generated_at < now()-interval '30 days'
            ORDER BY generated_at LIMIT 500);
        GET DIAGNOSTICS removed = ROW_COUNT;
        DELETE FROM public.enrichments WHERE id IN (
            SELECT id FROM public.enrichments WHERE created_at < now()-interval '30 days'
            ORDER BY created_at LIMIT 500);
        GET DIAGNOSTICS affected = ROW_COUNT;
        removed := removed + affected;
        SELECT array_agg(id) INTO old_ids FROM (
            SELECT a.id FROM public.assessments a
            WHERE a.created_at < now()-interval '180 days'
            AND NOT EXISTS (SELECT FROM public.reports r WHERE r.assessment_id=a.id)
            AND NOT EXISTS (SELECT FROM public.enrichments e WHERE e.assessment_id=a.id)
            ORDER BY a.created_at LIMIT 200 FOR UPDATE SKIP LOCKED
        ) batch;
        DELETE FROM public.remediation_events WHERE assessment_id=ANY(old_ids);
        DELETE FROM public.assessments WHERE id=ANY(old_ids);
        GET DIAGNOSTICS affected = ROW_COUNT;
        removed := removed + affected;
        DELETE FROM public.audit_events WHERE id IN (
            SELECT id FROM public.audit_events WHERE occurred_at < now()-interval '365 days'
            ORDER BY occurred_at LIMIT 1000);
        GET DIAGNOSTICS affected = ROW_COUNT;
        removed := removed + affected;
        UPDATE public.targets SET challenge='' WHERE id IN (
            SELECT id FROM public.targets WHERE challenge<>''
              AND coalesce(verified_until,challenge_until)<now()
            LIMIT 500 FOR UPDATE SKIP LOCKED);
        GET DIAGNOSTICS affected = ROW_COUNT;
        RETURN removed+affected;
    END $$;
    REVOKE ALL ON FUNCTION public.zt_cleanup() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION public.zt_cleanup() TO zt_app;
    ALTER POLICY report_access ON reports USING (
        generated_at >= now()-interval '30 days' AND EXISTS (
            SELECT FROM assessments a JOIN targets t ON t.id=a.target_id AND t.tenant_id=a.tenant_id
            WHERE a.id=reports.assessment_id AND a.tenant_id=reports.tenant_id
            AND t.grant_id=a.grant_id AND t.revoked_at IS NULL AND t.verified_until>clock_timestamp()));
    CREATE POLICY fresh_enrichment ON enrichments AS RESTRICTIVE FOR SELECT TO zt_app
        USING (created_at >= now()-interval '30 days');
    """)


def downgrade():
    op.execute("""
    DROP POLICY fresh_enrichment ON enrichments;
    ALTER POLICY report_access ON reports USING (EXISTS (
        SELECT FROM assessments a JOIN targets t ON t.id=a.target_id AND t.tenant_id=a.tenant_id
        WHERE a.id=reports.assessment_id AND a.tenant_id=reports.tenant_id
        AND t.grant_id=a.grant_id AND t.revoked_at IS NULL AND t.verified_until>clock_timestamp()));
    DROP FUNCTION public.zt_cleanup();
    DROP INDEX reports_expiry,enrichment_expiry,assessment_expiry,audit_expiry;
    """)

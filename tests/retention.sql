\set ON_ERROR_STOP on
BEGIN;
DO $$
DECLARE
    member uuid := gen_random_uuid();
    org uuid := gen_random_uuid();
    site uuid := gen_random_uuid();
    old_scan uuid := gen_random_uuid();
    recent uuid := gen_random_uuid();
    grant_key uuid := gen_random_uuid();
BEGIN
    INSERT INTO app_users(id,email) VALUES(member,'retention@fixture.invalid');
    INSERT INTO tenants VALUES(org,'Retention test');
    INSERT INTO memberships VALUES(member,org);
    INSERT INTO targets(id,tenant_id,hostname,challenge,challenge_until)
      VALUES(site,org,'retention.invalid','expired',now()-interval '1 day');
    INSERT INTO assessments(id,tenant_id,target_id,actor,grant_id,ruleset,created_at,status)
      VALUES(old_scan,org,site,member,grant_key,'fixture-1.0',now()-interval '181 days','completed'),
            (recent,org,site,member,grant_key,'fixture-1.0',now(),'completed');
    INSERT INTO remediation_events(tenant_id,assessment_id,rule,actor,status)
      VALUES(org,old_scan,'TEST',member,'resolved');
    INSERT INTO reports(id,tenant_id,assessment_id,actor,generated_at,document,pdf)
      SELECT gen_random_uuid(),org,recent,member,d,'{}','x'
      FROM (VALUES (now()-interval '31 days'),(now())) AS v(d);
    INSERT INTO enrichments(tenant_id,assessment_id,actor,kind,slot,provider,revision,result,created_at)
      SELECT org,recent,member,'summary',0,'test','test','{}',d
      FROM (VALUES (now()-interval '31 days'),(now())) AS v(d);
    INSERT INTO audit_events(actor,tenant_id,action,occurred_at)
      VALUES(member,org,'login',now()-interval '366 days'),(member,org,'login',now());
    INSERT INTO monitor_checks(tenant_id,target_id,actor,grant_id,due_at,created_at)
      SELECT org,site,member,grant_key,d,d
      FROM (VALUES (now()-interval '31 days'),(now())) AS v(d);
    INSERT INTO evidence_reviews(tenant_id,target_id,actor,grant_id,scheduled,summary,created_at)
      SELECT org,site,member,grant_key,true,'{}',d
      FROM (VALUES (now()-interval '31 days'),(now())) AS v(d);
    SET LOCAL ROLE zt_app;
    PERFORM public.zt_review_cleanup();
    PERFORM public.zt_monitor_cleanup();
    PERFORM public.zt_cleanup();
    PERFORM public.zt_cleanup();
    RESET ROLE;
    IF (SELECT count(*) FROM evidence_reviews WHERE tenant_id=org)<>1
        OR (SELECT count(*) FROM monitor_checks WHERE tenant_id=org)<>1
        OR (SELECT count(*) FROM reports WHERE tenant_id=org)<>1
        OR EXISTS(SELECT FROM reports WHERE tenant_id=org AND generated_at<now())
        OR (SELECT count(*) FROM enrichments WHERE tenant_id=org)<>1
        OR EXISTS(SELECT FROM enrichments WHERE tenant_id=org AND created_at<now())
        OR EXISTS(SELECT FROM assessments WHERE id=old_scan)
        OR NOT EXISTS(SELECT FROM assessments WHERE id=recent)
        OR (SELECT count(*) FROM audit_events WHERE tenant_id=org)<>1
        OR (SELECT challenge FROM targets WHERE id=site)<>'' THEN
        RAISE EXCEPTION 'Retention regression';
    END IF;
END $$;
ROLLBACK;

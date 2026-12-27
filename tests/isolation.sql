\set ON_ERROR_STOP on
BEGIN;
SELECT gen_random_uuid() AS alice, gen_random_uuid() AS bob \gset
SET LOCAL ROLE zt_app;
SELECT set_config('zt.actor', :'bob', true);
SELECT onboard('bob@fixture.invalid');
SELECT tenant_id AS other FROM memberships \gset
SELECT set_config('zt.actor', :'alice', true);
SELECT onboard('alice@fixture.invalid');
SELECT set_config('zt.tenant', :'other', true);
DO $$
BEGIN
  IF EXISTS (SELECT FROM tenants) OR EXISTS (SELECT FROM audit_events) THEN
    RAISE EXCEPTION 'Foreign workspace visible';
  END IF;
  PERFORM set_config('zt.tenant',(SELECT tenant_id::text FROM memberships),true);
  IF (SELECT count(*) FROM tenants) <> 1 OR (SELECT count(*) FROM audit_events) <> 1 THEN
    RAISE EXCEPTION 'Membership scope failed';
  END IF;
END $$;
ROLLBACK;

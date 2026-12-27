"""Local organizations reuse tenants. Only onboarding can create membership."""
from alembic import op

revision = "002"
down_revision = "001"


def upgrade():
    op.execute("""
    CREATE TABLE app_users (
        id uuid PRIMARY KEY, email text NOT NULL, created_at timestamptz DEFAULT now()
    );
    CREATE TABLE memberships (
        user_id uuid REFERENCES app_users, tenant_id uuid REFERENCES tenants,
        PRIMARY KEY(user_id, tenant_id)
    );
    CREATE TABLE audit_events (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        actor uuid NOT NULL REFERENCES app_users,
        tenant_id uuid NOT NULL REFERENCES tenants,
        action text NOT NULL CHECK (action IN ('workspace.created','login','logout')),
        occurred_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX audit_recent ON audit_events(tenant_id, occurred_at DESC);
    CREATE FUNCTION zt_actor() RETURNS uuid LANGUAGE sql STABLE AS
    $$ SELECT nullif(current_setting('zt.actor',true),'')::uuid $$;

    ALTER TABLE app_users ENABLE ROW LEVEL SECURITY;
    ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
    ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
    CREATE POLICY self ON app_users FOR SELECT USING (id=zt_actor());
    CREATE POLICY own ON memberships FOR SELECT USING (user_id=zt_actor());
    ALTER POLICY tenant_scope ON tenants USING (
        id=nullif(current_setting('zt.tenant',true),'')::uuid
        AND EXISTS (SELECT FROM memberships WHERE tenant_id=tenants.id)
    );
    CREATE POLICY scoped ON audit_events FOR SELECT USING (
        EXISTS (SELECT FROM tenants WHERE id=audit_events.tenant_id)
    );
    CREATE POLICY record ON audit_events FOR INSERT WITH CHECK (
        actor=zt_actor() AND action IN ('login','logout')
        AND EXISTS (SELECT FROM tenants WHERE id=audit_events.tenant_id)
    );
    GRANT SELECT ON app_users,memberships,audit_events TO zt_app;
    GRANT INSERT(actor,tenant_id,action) ON audit_events TO zt_app;

    CREATE FUNCTION onboard(address text) RETURNS void LANGUAGE plpgsql
    SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
    DECLARE uid uuid := public.zt_actor(); workspace uuid := gen_random_uuid();
    BEGIN
        INSERT INTO public.app_users VALUES(uid,address,now()) ON CONFLICT DO NOTHING;
        IF FOUND THEN
            INSERT INTO public.tenants VALUES(workspace,'My workspace');
            INSERT INTO public.memberships VALUES(uid,workspace);
            INSERT INTO public.audit_events(actor,tenant_id,action)
                VALUES(uid,workspace,'workspace.created');
        ELSE
            UPDATE public.app_users SET email=address WHERE id=uid AND email<>address;
        END IF;
    END $$;
    REVOKE ALL ON FUNCTION onboard(text) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION onboard(text) TO zt_app;
    """)


def downgrade():
    op.execute("""
    ALTER POLICY tenant_scope ON tenants USING (
        id=nullif(current_setting('zt.tenant',true),'')::uuid
    );
    DROP FUNCTION onboard(text);
    DROP TABLE audit_events,memberships,app_users;
    DROP FUNCTION zt_actor();
    """)

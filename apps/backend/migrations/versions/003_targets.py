"""Exact-host target lifecycle and tenant-scoped audit references."""
from alembic import op

revision = "003"
down_revision = "002"


def upgrade():
    op.execute("""
    CREATE TABLE targets (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL REFERENCES tenants,
        hostname text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        challenge text NOT NULL,
        challenge_until timestamptz NOT NULL,
        verified_until timestamptz,
        grant_id uuid UNIQUE,
        granted_by uuid REFERENCES app_users,
        granted_at timestamptz,
        revoked_at timestamptz,
        UNIQUE(tenant_id,hostname), UNIQUE(tenant_id,id),
        CHECK (grant_id IS NULL OR
          (verified_until IS NOT NULL AND granted_at IS NOT NULL AND granted_by IS NOT NULL))
    );
    ALTER TABLE targets ENABLE ROW LEVEL SECURITY;
    ALTER TABLE targets FORCE ROW LEVEL SECURITY;
    CREATE POLICY member ON targets TO zt_app USING
        (EXISTS (SELECT FROM tenants WHERE id=targets.tenant_id));
    GRANT SELECT, INSERT(tenant_id,hostname,challenge,challenge_until),
        UPDATE(challenge,challenge_until,verified_until,grant_id,granted_at,granted_by,revoked_at)
        ON targets TO zt_app;

    ALTER TABLE audit_events ADD COLUMN target_id uuid,
        ADD COLUMN authorization_id uuid,
        ADD FOREIGN KEY(tenant_id,target_id) REFERENCES targets(tenant_id,id),
        DROP CONSTRAINT audit_events_action_check;
    ALTER TABLE audit_events ADD CONSTRAINT audit_events_action_check CHECK (
        (target_id IS NULL AND action IN ('workspace.created','login','logout')) OR
        (target_id IS NOT NULL AND action IN ('target.registered','challenge.renewed',
        'ownership.verified','ownership.failed','authorization.granted','authorization.revoked')));
    GRANT INSERT(target_id,authorization_id) ON audit_events TO zt_app;
    ALTER POLICY record ON audit_events WITH CHECK (
        actor=zt_actor() AND action <> 'workspace.created'
        AND EXISTS (SELECT FROM tenants WHERE id=audit_events.tenant_id)
    );
    """)


def downgrade():
    op.execute("""
    ALTER POLICY record ON audit_events WITH CHECK (
        actor=zt_actor() AND action IN ('login','logout')
        AND EXISTS (SELECT FROM tenants WHERE id=audit_events.tenant_id)
    );
    ALTER TABLE audit_events DROP CONSTRAINT audit_events_action_check,
        DROP COLUMN target_id, DROP COLUMN authorization_id;
    ALTER TABLE audit_events ADD CONSTRAINT audit_events_action_check
        CHECK (action IN ('workspace.created','login','logout')) NOT VALID;
    DROP TABLE targets;
    """)

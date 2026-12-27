"""Deny tenant reads without transaction-local scope."""
from alembic import op
import sqlalchemy as sa

revision = "001"
down_revision = None


def upgrade():
    op.create_table("tenants",
                    sa.Column("id", sa.UUID(), primary_key=True),
                    sa.Column("name", sa.Text(), nullable=False))
    op.execute("ALTER TABLE tenants ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenants FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY tenant_scope ON tenants TO zt_app
        USING (id = nullif(current_setting('zt.tenant', true), '')::uuid)
    """)
    op.execute("GRANT SELECT ON tenants TO zt_app")


def downgrade():
    op.drop_table("tenants")

from uuid import uuid4

import pytest
from sqlalchemy import text

from app.db import engine, tenant_transaction


def test_scope():
    with pytest.raises(ValueError):
        with tenant_transaction(None):
            pass
    tenant = uuid4()
    with tenant_transaction(tenant) as conn:
        assert conn.scalar(text("SELECT current_setting('zt.tenant')")) == str(tenant)
        assert conn.scalar(text("SELECT row_security_active('tenants')"))
    with engine.connect() as conn:
        assert not conn.scalar(text("SELECT current_setting('zt.tenant',true)"))
        assert not conn.execute(text("SELECT id FROM tenants")).all()

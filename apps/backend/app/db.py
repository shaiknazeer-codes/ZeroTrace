from app.config import database_url
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import create_engine, text

engine = create_engine(database_url(), hide_parameters=True, pool_pre_ping=True,
                       connect_args={"connect_timeout": 3, "options":"-c statement_timeout=30000 -c lock_timeout=5000"})


@contextmanager
def tenant_transaction(authorized_id: UUID):
    """Caller must resolve membership before opening this transaction."""
    if not isinstance(authorized_id, UUID):
        raise ValueError("Authorized tenant required")
    with engine.begin() as conn:
        conn.execute(text("SELECT set_config('zt.tenant', :id, true)"),
                     {"id": str(authorized_id)})
        yield conn

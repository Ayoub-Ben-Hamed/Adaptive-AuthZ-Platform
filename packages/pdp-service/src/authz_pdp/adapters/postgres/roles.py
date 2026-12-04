"""The runtime login role (plan A3): created or updated by the schema owner from the runtime URL itself, so
the user name and password live in one setting (``AUTHZ_DATABASE_URL``)."""

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

RUNTIME_ROLE = "authz_runtime"


class RoleError(ValueError):
    """The URLs do not describe a separate runtime user."""


async def ensure_runtime_login(owner_url: str, runtime_url: str) -> str:
    """Create the runtime URL's user (or reset its password) as a member of ``authz_runtime``; returns its
    name. DDL takes no bound parameters, so the statement is built by Postgres's own ``format`` with
    ``%I`` and ``%L``, which quote identifiers and literals: no string building on this side."""
    owner, runtime = make_url(owner_url), make_url(runtime_url)
    user, password = runtime.username, runtime.password
    if not user or not password:
        raise RoleError("AUTHZ_DATABASE_URL must contain the runtime user and its password")
    if user == owner.username:
        raise RoleError(
            "AUTHZ_DATABASE_URL names the owner: set it to the runtime user (authz_app) and put the owner "
            "in AUTHZ_OWNER_DATABASE_URL"
        )
    engine = create_async_engine(owner_url)
    try:
        async with engine.begin() as conn:
            exists = await conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :u"), {"u": user})
            statements = await conn.execute(
                text(
                    "SELECT format(CAST(:create AS text), CAST(:u AS text), CAST(:p AS text)), "
                    "format('GRANT %I TO %I', CAST(:group AS text), CAST(:u AS text))"
                ),
                {
                    "create": ("ALTER" if exists else "CREATE") + " ROLE %I LOGIN PASSWORD %L",
                    "u": user,
                    "p": password,
                    "group": RUNTIME_ROLE,
                },
            )
            for statement in statements.one():
                await conn.exec_driver_sql(statement)  # no bind parsing: a ':' in the password stays text
    finally:
        await engine.dispose()
    return user

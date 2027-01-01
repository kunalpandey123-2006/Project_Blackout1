"""Secure Read-Only Database Connector for MySQL and PostgreSQL.

Security Guarantees:
- Never logs or returns plaintext passwords in error messages or summaries.
- Enforces read-only session/transaction modes and SELECT-only table reads.
- Validates database and table identifiers strictly against server metadata
  before quoting them in SQL statements.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote_plus

import pandas as pd


SUPPORTED_DB_TYPES = {
    "PostgreSQL": {"driver": "postgresql+psycopg2", "default_port": 5432},
    "MySQL": {"driver": "mysql+pymysql", "default_port": 3306},
}

SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.\-$]+$")


def mask_connection_summary(db_type: str, host: str, port: int, username: str, database: str = "") -> str:
    """Build a password-free display string for UI and logs."""
    db_part = f"/{database}" if database else ""
    return f"{db_type}://{username}:***@{host}:{port}{db_part} (read-only)"


def _scrub_secret(msg: str, password: str) -> str:
    if password and password in msg:
        msg = msg.replace(password, "***")
    if password:
        encoded = quote_plus(password)
        if encoded in msg:
            msg = msg.replace(encoded, "***")
    return msg


def _build_engine(
    db_type: str,
    host: str,
    port: int,
    username: str,
    password: str,
    database: Optional[str] = None,
    connect_timeout: int = 8,
):
    from sqlalchemy import create_engine, event
    from sqlalchemy.engine import URL

    if db_type not in SUPPORTED_DB_TYPES:
        raise ValueError(f"Unsupported database type: {db_type}. Choose PostgreSQL or MySQL.")
    host_clean = host.strip()
    user_clean = username.strip()
    if not host_clean or not user_clean:
        raise ValueError("Host and username are required.")

    meta = SUPPORTED_DB_TYPES[db_type]
    db_name = database.strip() if database else ("postgres" if db_type == "PostgreSQL" else None)

    url = URL.create(
        drivername=meta["driver"],
        username=user_clean,
        password=password,
        host=host_clean,
        port=int(port),
        database=db_name,
    )

    connect_args: Dict[str, Any] = {"connect_timeout": connect_timeout}
    if db_type == "PostgreSQL":
        connect_args["options"] = "-c default_transaction_read_only=on"

    engine = create_engine(url, connect_args=connect_args, pool_pre_ping=True, hide_parameters=True)

    @event.listens_for(engine, "connect")
    def _enforce_readonly(dbapi_conn, _conn_record):
        cur = dbapi_conn.cursor()
        try:
            if db_type == "MySQL":
                cur.execute("SET SESSION TRANSACTION READ ONLY")
            else:
                cur.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
        finally:
            cur.close()

    return engine


def verify_db_connection(
    db_type: str,
    host: str,
    port: int,
    username: str,
    password: str,
    database: str = "",
) -> Tuple[bool, str, List[str]]:
    """Test read-only connectivity and return (ok, message, available_databases)."""
    engine = None
    try:
        from sqlalchemy import text

        engine = _build_engine(db_type, host, port, username, password, database or None)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            if db_type == "PostgreSQL":
                rows = conn.execute(
                    text("SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname")
                ).fetchall()
            else:
                rows = conn.execute(text("SHOW DATABASES")).fetchall()
        dbs = [str(r[0]) for r in rows if r[0]]
        summary = mask_connection_summary(db_type, host, port, username, database)
        return True, f"Connected successfully to {summary}. Found {len(dbs)} database(s).", dbs
    except ModuleNotFoundError as exc:
        return False, f"Database driver not installed ({exc.name}). Install SQLAlchemy and driver packages.", []
    except Exception as exc:
        safe_err = _scrub_secret(str(exc), password)
        return False, f"Connection failed: {safe_err}", []
    finally:
        if engine is not None:
            engine.dispose()


def list_db_tables(
    db_type: str,
    host: str,
    port: int,
    username: str,
    password: str,
    database: str,
) -> Tuple[List[str], Dict[str, List[Dict[str, str]]]]:
    """List tables and column metadata using SQLAlchemy Inspector (read-only)."""
    engine = None
    try:
        from sqlalchemy import inspect

        engine = _build_engine(db_type, host, port, username, password, database)
        insp = inspect(engine)
        tables = sorted(insp.get_table_names())
        col_meta: Dict[str, List[Dict[str, str]]] = {}
        for tbl in tables:
            cols = insp.get_columns(tbl)
            col_meta[tbl] = [{"column": str(c["name"]), "type": str(c["type"])} for c in cols]
        return tables, col_meta
    except Exception as exc:
        raise RuntimeError(_scrub_secret(str(exc), password)) from None
    finally:
        if engine is not None:
            engine.dispose()


def load_db_table_readonly(
    db_type: str,
    host: str,
    port: int,
    username: str,
    password: str,
    database: str,
    table_name: str,
    row_limit: int = 5000,
) -> pd.DataFrame:
    """Safely load up to `row_limit` rows from a verified table in read-only mode."""
    engine = None
    try:
        from sqlalchemy import inspect, text

        if not SAFE_IDENT_RE.match(table_name):
            raise ValueError("Invalid table name characters.")

        engine = _build_engine(db_type, host, port, username, password, database)
        insp = inspect(engine)
        valid_tables = set(insp.get_table_names())
        if table_name not in valid_tables:
            raise ValueError(f"Table '{table_name}' not found in database '{database}'.")

        preparer = engine.dialect.identifier_preparer
        quoted_tbl = preparer.quote(table_name)
        limit_int = max(1, min(int(row_limit), 50000))
        query = text(f"SELECT * FROM {quoted_tbl} LIMIT :lim")

        with engine.connect() as conn:
            df = pd.read_sql_query(query, conn, params={"lim": limit_int})
        return df
    except Exception as exc:
        raise RuntimeError(_scrub_secret(str(exc), password)) from None
    finally:
        if engine is not None:
            engine.dispose()

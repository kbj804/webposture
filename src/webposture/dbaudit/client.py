"""How a DBMS check reaches the database: a small read-only query interface.

A check calls :meth:`DbClient.rows` with a SQL statement that begins with a ``/* key */``
comment. The real clients run the statement read-only; :class:`FakeClient` matches the key
to canned rows, so the checks are unit-tested with no database. The real clients refuse any
statement that is not a plain read (SELECT/SHOW/WITH), so a check can never change the
database. Password hashes and other secrets are never selected by any check.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Any

from webposture.dbaudit.model import Product

_KEY = re.compile(r"^\s*/\*\s*(?P<key>[\w.-]+)\s*\*/")
_READ_ONLY = re.compile(r"^(?:select|show|with|table|values|explain)\b", re.IGNORECASE)


def query_key(sql: str) -> str:
    """The ``/* key */`` tag at the start of a statement; "" when there is none."""
    match = _KEY.match(sql)
    return match.group("key") if match else ""


def _body(sql: str) -> str:
    """The statement with its leading ``/* key */`` comment and whitespace removed."""
    return _KEY.sub("", sql, count=1).strip()


def assert_read_only(sql: str) -> None:
    """Refuse anything that is not a plain read. The audit never writes to the database."""
    body = _body(sql)
    if not _READ_ONLY.match(body):
        raise ValueError("the DBMS audit runs read-only statements only")


class DbClient(ABC):
    """A read-only handle on one database, tagged with its product."""

    product: Product

    @abstractmethod
    def server_version(self) -> str:
        """The server version string the database reports (carries no secret)."""

    @abstractmethod
    def rows(self, sql: str) -> list[tuple[Any, ...]]:
        """The rows a read-only statement returns, each as a tuple."""

    def scalar(self, sql: str) -> Any:
        """The first column of the first row, or ``None`` when there is none."""
        rows = self.rows(sql)
        if rows and len(rows[0]) > 0:
            return rows[0][0]
        return None


class FakeClient(DbClient):
    """A client that answers from canned results, for unit tests.

    ``results`` maps a query key (the ``/* key */`` tag) to the rows to return, or to an
    exception to raise (to stand for a permission error or a missing view). A key the check
    asks for that is not in the map raises :class:`LookupError`, so a test must declare every
    query its check makes.
    """

    def __init__(
        self,
        product: Product,
        version: str,
        results: dict[str, list[tuple[Any, ...]] | Exception],
    ) -> None:
        self.product = product
        self._version = version
        self._results = results

    def server_version(self) -> str:
        return self._version

    def rows(self, sql: str) -> list[tuple[Any, ...]]:
        key = query_key(sql)
        if key not in self._results:
            raise LookupError(f"FakeClient has no canned result for query key {key!r}")
        value = self._results[key]
        if isinstance(value, Exception):
            raise value
        return value


class PostgresClient(DbClient):
    """A read-only PostgreSQL connection (psycopg). Requires the ``dbaudit`` extra."""

    product = Product.POSTGRESQL

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    @classmethod
    def connect(
        cls, *, host: str, port: int, dbname: str, user: str, password: str | None
    ) -> PostgresClient:
        try:
            import psycopg
        except ImportError as exc:  # pragma: no cover - exercised via the CLI message
            raise RuntimeError(
                "psycopg is not installed; install the DBMS audit extra: "
                "pip install 'webposture[dbaudit]' (when the command is run with uvx, "
                "name the extra in --from, for example --from 'webposture[dbaudit]')"
            ) from exc
        conn = psycopg.connect(
            host=host, port=port, dbname=dbname, user=user, password=password, autocommit=True
        )
        conn.read_only = True
        return cls(conn)

    def server_version(self) -> str:
        return str(self.scalar("/* server_version */ SHOW server_version"))

    def rows(self, sql: str) -> list[tuple[Any, ...]]:
        assert_read_only(sql)
        with self._conn.cursor() as cur:
            cur.execute(sql)
            if cur.description is None:
                return []
            return [tuple(row) for row in cur.fetchall()]

    def close(self) -> None:
        self._conn.close()


class MySQLClient(DbClient):
    """A read-only MySQL/MariaDB connection (PyMySQL). Requires the ``dbaudit`` extra."""

    product = Product.MYSQL

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    @classmethod
    def connect(
        cls, *, host: str, port: int, database: str | None, user: str, password: str | None
    ) -> MySQLClient:
        try:
            import pymysql
        except ImportError as exc:  # pragma: no cover - exercised via the CLI message
            raise RuntimeError(
                "PyMySQL is not installed; install the DBMS audit extra: "
                "pip install 'webposture[dbaudit]' (when the command is run with uvx, "
                "name the extra in --from, for example --from 'webposture[dbaudit]')"
            ) from exc
        conn = pymysql.connect(
            host=host, port=port, database=database, user=user, password=password, autocommit=True
        )
        with conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY")
        return cls(conn)

    def server_version(self) -> str:
        return str(self.scalar("/* server_version */ SELECT VERSION()"))

    def rows(self, sql: str) -> list[tuple[Any, ...]]:
        assert_read_only(sql)
        with self._conn.cursor() as cur:
            cur.execute(sql)
            result = cur.fetchall()
            return [tuple(row) for row in (result or [])]

    def close(self) -> None:
        self._conn.close()

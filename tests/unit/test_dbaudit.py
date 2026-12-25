"""Unit tests for the DBMS audit, driven by a fake read-only client (no database needed)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from webposture.dbaudit.client import FakeClient, assert_read_only, query_key
from webposture.dbaudit.model import AUDITED_CODES, DB_ITEMS, Product
from webposture.dbaudit.run import CHECKS_BY_PRODUCT, render_db_audit, run_db_audit
from webposture.serverside.model import ItemStatus

Rows = dict[str, list[tuple[Any, ...]] | Exception]

PG_OK: Rows = {
    "d01_login_roles": [("postgres", True), ("app", True)],
    "d02_roles": [("postgres",), ("app",)],
    "d04_superusers": [("postgres",)],
    "d08_password_encryption": [("scram-sha-256",)],
    "d08_hash_kinds": [(True, 2)],
    "d10_listen": [("localhost",)],
    "d10_hba": [("host", "127.0.0.1/32", "scram-sha-256")],
    "d11_sys_grants": [],
    "d14_datadir": [("/var/lib/postgresql/16/main",)],
    "d20_nonsuper_owners": [("public", 4)],
    "d25_version": [("16.2",)],
    "d26_collector": [("on",)],
    "d26_log_statement": [("ddl",)],
    "d26_log_connections": [("on",)],
}

MYSQL_OK: Rows = {
    "d01_users": [("root", "localhost", "caching_sha2_password", True)],
    "d02_users": [("root", "localhost")],
    "d03_validate": [("validate_password.policy", "MEDIUM"), ("validate_password.length", "8")],
    "d03_lifetime": [("default_password_lifetime", "0")],
    "d04_super": [("'root'@'localhost'",)],
    "d08_plugins": [("caching_sha2_password", 1)],
    "d10_any_host": [],
    "d11_mysql_grants": [],
    "d14_datadir": [("/var/lib/mysql/",)],
    "d21_grant_priv": [("root", "localhost")],
    "d25_version": [("8.0.40",)],
}


def pg(**override: list[tuple[Any, ...]] | Exception) -> FakeClient:
    return FakeClient(Product.POSTGRESQL, "PostgreSQL 16.2", {**PG_OK, **override})


def my(**override: list[tuple[Any, ...]] | Exception) -> FakeClient:
    return FakeClient(Product.MYSQL, "8.0.40", {**MYSQL_OK, **override})


def status_of(audit: Any, code: str) -> ItemStatus:
    return next(f.status for f in audit.findings if f.code == code)


def test_read_only_guard_allows_reads_and_refuses_writes() -> None:
    assert_read_only("/* k */ SELECT 1")
    assert_read_only("SHOW VARIABLES LIKE 'x'")
    for bad in (
        "/* k */ UPDATE t SET x=1",
        "DELETE FROM t",
        "DROP TABLE t",
        "INSERT INTO t VALUES(1)",
    ):
        with pytest.raises(ValueError):
            assert_read_only(bad)


def test_query_key_is_read_from_the_leading_comment() -> None:
    assert query_key("/* d01_login_roles */ SELECT 1") == "d01_login_roles"
    assert query_key("SELECT 1") == ""


@pytest.mark.parametrize("product", [Product.POSTGRESQL, Product.MYSQL])
def test_every_item_is_judged_once(product: Product) -> None:
    client = pg() if product is Product.POSTGRESQL else my()
    audit = run_db_audit(client)
    assert [f.code for f in audit.findings] == list(AUDITED_CODES)
    assert len(audit.findings) == 26


@pytest.mark.parametrize("product", [Product.POSTGRESQL, Product.MYSQL])
def test_items_not_in_scope_are_not_applicable(product: Product) -> None:
    client = pg() if product is Product.POSTGRESQL else my()
    audit = run_db_audit(client)
    for f in audit.findings:
        in_scope = product in DB_ITEMS[f.code].products
        built = f.code in CHECKS_BY_PRODUCT[product]
        if not in_scope:
            assert f.status is ItemStatus.NOT_APPLICABLE, f.code
        elif built:
            assert f.status is not ItemStatus.NOT_APPLICABLE, f.code


def test_every_in_scope_item_has_a_check() -> None:
    # Guards against forgetting to build a check for an item the product targets.
    for product in (Product.POSTGRESQL, Product.MYSQL):
        in_scope = [c for c in AUDITED_CODES if product in DB_ITEMS[c].products]
        built = CHECKS_BY_PRODUCT[product]
        assert set(in_scope) == set(built), (product, set(in_scope) ^ set(built))


# --- PostgreSQL verdicts ---


def test_pg_d01_fails_when_a_login_role_has_no_password() -> None:
    audit = run_db_audit(pg(d01_login_roles=[("postgres", True), ("weak", False)]))
    assert status_of(audit, "D-01") is ItemStatus.FAIL


def test_pg_d01_passes_when_all_have_passwords() -> None:
    assert status_of(run_db_audit(pg()), "D-01") is ItemStatus.PASS


def test_pg_d08_fails_on_md5_hashes() -> None:
    audit = run_db_audit(pg(d08_hash_kinds=[(True, 1), (False, 2)]))
    assert status_of(audit, "D-08") is ItemStatus.FAIL


def test_pg_d08_fails_when_encryption_is_md5() -> None:
    audit = run_db_audit(pg(d08_password_encryption=[("md5",)]))
    assert status_of(audit, "D-08") is ItemStatus.FAIL


def test_pg_d10_fails_on_a_host_rule_open_to_all() -> None:
    audit = run_db_audit(pg(d10_hba=[("host", "0.0.0.0/0", "md5")]))
    assert status_of(audit, "D-10") is ItemStatus.FAIL


def test_pg_d10_passes_when_a_broad_rule_is_rejected() -> None:
    audit = run_db_audit(pg(d10_hba=[("host", "0.0.0.0/0", "reject")]))
    assert status_of(audit, "D-10") is ItemStatus.PASS


def test_pg_d08_evidence_has_no_password_hash() -> None:
    audit = run_db_audit(pg())
    d08 = next(f for f in audit.findings if f.code == "D-08")
    joined = " ".join(d08.evidence)
    assert "SCRAM-SHA-256$" not in joined and "md5" not in joined.replace("md5 roles", "")


def test_pg_operational_items_are_review() -> None:
    audit = run_db_audit(pg())
    for code in ("D-02", "D-04", "D-06", "D-20", "D-25", "D-26"):
        assert status_of(audit, code) is ItemStatus.REVIEW, code


# --- MySQL verdicts ---


def test_mysql_d01_fails_on_empty_password_for_a_password_plugin() -> None:
    audit = run_db_audit(my(d01_users=[("root", "localhost", "caching_sha2_password", False)]))
    assert status_of(audit, "D-01") is ItemStatus.FAIL


def test_mysql_d08_fails_on_native_password() -> None:
    audit = run_db_audit(my(d08_plugins=[("mysql_native_password", 2)]))
    assert status_of(audit, "D-08") is ItemStatus.FAIL


def test_mysql_d10_fails_on_any_host_account() -> None:
    audit = run_db_audit(my(d10_any_host=[("app", "%")]))
    assert status_of(audit, "D-10") is ItemStatus.FAIL


def test_mysql_d03_fails_without_validate_password() -> None:
    audit = run_db_audit(my(d03_validate=[]))
    assert status_of(audit, "D-03") is ItemStatus.FAIL


def test_mysql_d03_passes_with_a_policy() -> None:
    assert status_of(run_db_audit(my()), "D-03") is ItemStatus.PASS


# --- rendering ---


def test_render_is_valid_json_with_all_findings() -> None:
    audit = run_db_audit(pg())
    doc = json.loads(render_db_audit(audit))
    assert doc["kind"] == "webposture-db-audit"
    assert doc["product"] == "postgresql"
    assert len(doc["findings"]) == 26

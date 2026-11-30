"""Tests for the four-gate evaluator, store and report enforcement."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bbkit.finding import (  # noqa: E402
    Finding,
    Severity,
    evaluate,
    suggest_severity,
    verdict,
)
from bbkit.gates import Gate, Verdict  # noqa: E402
from bbkit.report import GateFailure, build_report  # noqa: E402
from bbkit.store import Store  # noqa: E402


def good_finding(**overrides) -> Finding:
    """A finding that clears all four gates: real IDOR with data + impact + scope."""
    base = dict(
        title="IDOR exposes other users' email addresses",
        asset="https://api.target.tld/api/v1/users/1002",
        vuln_class="idor",
        request="GET /api/v1/users/1002 HTTP/1.1\nHost: api.target.tld",
        status_code=200,
        response_headers="Content-Type: application/json",
        response_body='{"id":1002,"email":"victim@example.com","role":"user"}',
        leaks="other users' email addresses and roles",
        impact="Attacker can read the email address of any user by incrementing the id",
        impact_proof="GET /api/v1/users/1003 returns a different user's email",
        program="Acme",
        scope_asset="api.target.tld",
        bounty_eligible=True,
    )
    base.update(overrides)
    return Finding(**base)


# --- gate 1: reachable ------------------------------------------------------
def test_gate1_pass_with_request_and_status():
    f = good_finding()
    r = evaluate(f, [Gate.REACHABLE]).result_for(Gate.REACHABLE)
    assert r.passed


def test_gate1_fails_without_request():
    f = good_finding(request="")
    r = evaluate(f, [Gate.REACHABLE]).result_for(Gate.REACHABLE)
    assert not r.passed and "no request" in r.reason


def test_gate1_fails_without_status_code():
    f = good_finding(status_code=None)
    r = evaluate(f, [Gate.REACHABLE]).result_for(Gate.REACHABLE)
    assert not r.passed


def test_gate1_fails_on_5xx():
    f = good_finding(status_code=500)
    r = evaluate(f, [Gate.REACHABLE]).result_for(Gate.REACHABLE)
    assert not r.passed and "server error" in r.reason


def test_gate1_fails_on_403_without_auth_declaration():
    f = good_finding(status_code=403)
    r = evaluate(f, [Gate.REACHABLE]).result_for(Gate.REACHABLE)
    assert not r.passed and "denied" in r.reason


def test_gate1_fails_when_auth_needed_but_role_unnamed():
    f = good_finding(requires_auth=True, auth_role="")
    r = evaluate(f, [Gate.REACHABLE]).result_for(Gate.REACHABLE)
    assert not r.passed and "account/role" in r.reason


def test_gate1_passes_when_auth_role_named():
    f = good_finding(status_code=200, requires_auth=True, auth_role="free-tier user")
    r = evaluate(f, [Gate.REACHABLE]).result_for(Gate.REACHABLE)
    assert r.passed


# --- gate 2: sensitive ------------------------------------------------------
def test_gate2_detects_email():
    r = evaluate(good_finding(), [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert r.passed and "email address" in r.reason


def test_gate2_detects_jwt():
    f = good_finding(response_body="token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123")
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert r.passed and "JWT" in r.reason


def test_gate2_detects_aws_key():
    f = good_finding(response_body='{"key":"AKIAIOSFODNN7EXAMPLE"}')
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert r.passed


def test_gate2_detects_private_key():
    f = good_finding(response_body="-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert r.passed and "private key" in r.reason


def test_gate2_detects_open_s3_bucket_listing():
    """An open bucket listing invoice PDFs is a data leak, not an info finding."""
    f = good_finding(
        title="Open S3 bucket lists customer invoices",
        response_body='<ListBucketResult><Contents><Key>invoice-2026-001.pdf</Key>'
                      '</Contents></ListBucketResult>',
        leaks="customer invoice filenames",
        impact="Attacker can download every customer invoice",
    )
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert r.passed
    assert "object listing" in r.reason or "financial document" in r.reason


def test_gate2_detects_customer_identity_fields():
    f = good_finding(
        response_body='{"customer_id":991,"phone":"+628123456789","address":"Jl. Merdeka 1"}',
        leaks="customer identity fields",
    )
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert r.passed


def test_gate2_rejects_robots_txt():
    f = good_finding(response_body="User-agent: *\nDisallow: /admin",
                     leaks="/robots.txt exposes hidden paths")
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert not r.passed and "robots.txt" in r.reason


def test_gate2_rejects_swagger():
    f = good_finding(response_body='{"openapi":"3.0.0","paths":{}}',
                     leaks="swagger spec exposed")
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert not r.passed


def test_gate2_rejects_version_header_only():
    f = good_finding(response_body="", response_headers="Server: nginx/1.18.0",
                     leaks="Server: nginx/1.18.0 disclosed")
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert not r.passed


def test_gate2_fails_with_no_evidence():
    f = good_finding(response_body="", response_headers="", leaks="")
    r = evaluate(f, [Gate.SENSITIVE]).result_for(Gate.SENSITIVE)
    assert not r.passed


# --- gate 3: impact ---------------------------------------------------------
def test_gate3_pass_with_capability_sentence():
    r = evaluate(good_finding(), [Gate.IMPACT]).result_for(Gate.IMPACT)
    assert r.passed


def test_gate3_fails_on_existence_claim():
    f = good_finding(impact="The file exists on the server")
    r = evaluate(f, [Gate.IMPACT]).result_for(Gate.IMPACT)
    assert not r.passed and "existence" in r.reason


def test_gate3_fails_without_proof():
    f = good_finding(impact_proof="")
    r = evaluate(f, [Gate.IMPACT]).result_for(Gate.IMPACT)
    assert not r.passed and "no proof" in r.reason


def test_gate3_fails_without_capability_verb():
    f = good_finding(impact="This is a security issue that should be fixed")
    r = evaluate(f, [Gate.IMPACT]).result_for(Gate.IMPACT)
    assert not r.passed


# --- gate 4: scope ----------------------------------------------------------
def test_gate4_pass():
    r = evaluate(good_finding(), [Gate.IN_SCOPE]).result_for(Gate.IN_SCOPE)
    assert r.passed


def test_gate4_fails_when_not_bounty_eligible():
    f = good_finding(bounty_eligible=False)
    r = evaluate(f, [Gate.IN_SCOPE]).result_for(Gate.IN_SCOPE)
    assert not r.passed and "not marked bounty-eligible" in r.reason


def test_gate4_fails_without_program():
    f = good_finding(program="")
    r = evaluate(f, [Gate.IN_SCOPE]).result_for(Gate.IN_SCOPE)
    assert not r.passed


def test_gate4_fails_without_scope_asset():
    f = good_finding(scope_asset="")
    r = evaluate(f, [Gate.IN_SCOPE]).result_for(Gate.IN_SCOPE)
    assert not r.passed


# --- verdict ----------------------------------------------------------------
def test_verdict_reportable_when_all_pass():
    assert verdict(good_finding()) is Verdict.REPORTABLE


def test_verdict_info_when_one_gate_fails():
    assert verdict(good_finding(bounty_eligible=False)) is Verdict.INFO


def test_verdict_info_for_header_only_finding():
    f = good_finding(response_body="", response_headers="Server: Apache/2.4.1",
                     leaks="version disclosed")
    assert verdict(f) is Verdict.INFO


# --- severity ---------------------------------------------------------------
def test_severity_critical_for_private_key():
    f = good_finding(response_body="-----BEGIN RSA PRIVATE KEY-----\nMIIE")
    assert suggest_severity(f) is Severity.CRITICAL


def test_severity_high_for_takeover_impact():
    f = good_finding(impact="Attacker can take over any account via the reset link")
    assert suggest_severity(f) is Severity.HIGH


def test_severity_medium_for_data_read():
    f = good_finding(impact="Attacker can read another user's email address")
    assert suggest_severity(f) is Severity.MEDIUM


def test_severity_info_when_gates_fail():
    f = good_finding(bounty_eligible=False)
    assert suggest_severity(f) is Severity.INFO


# --- report enforcement -----------------------------------------------------
def test_report_builds_when_all_gates_pass():
    text = build_report(good_finding())
    assert "IDOR exposes other users" in text
    assert "api.target.tld" in text
    assert "Steps to reproduce" in text


def test_report_refuses_when_gate_fails():
    with pytest.raises(GateFailure) as exc:
        build_report(good_finding(bounty_eligible=False))
    assert "gate 4" in str(exc.value)


def test_report_refuses_header_only_finding():
    f = good_finding(response_body="", response_headers="Server: nginx",
                     leaks="version disclosed")
    with pytest.raises(GateFailure):
        build_report(f)


def test_gate_failure_lists_every_failed_gate():
    f = good_finding(status_code=None, bounty_eligible=False)
    with pytest.raises(GateFailure) as exc:
        build_report(f)
    msg = str(exc.value)
    assert "gate 1" in msg and "gate 4" in msg


# --- store ------------------------------------------------------------------
def test_store_add_and_get(tmp_path):
    db = tmp_path / "t.db"
    with Store(db) as store:
        fid = store.add(good_finding())
        f = store.get(fid)
    assert f is not None and f.title.startswith("IDOR")


def test_store_records_verdict(tmp_path):
    with Store(tmp_path / "t.db") as store:
        fid = store.add(good_finding(bounty_eligible=False))
        row = store.row(fid)
    assert row["verdict"] == "info"


def test_store_stats_signal_ratio(tmp_path):
    with Store(tmp_path / "t.db") as store:
        store.add(good_finding())
        store.add(good_finding(title="header", bounty_eligible=False))
        s = store.stats()
    assert s["total"] == 2
    assert s["reportable"] == 1
    assert s["signal_ratio"] == 0.5


def test_store_list_filter_by_verdict(tmp_path):
    with Store(tmp_path / "t.db") as store:
        store.add(good_finding())
        store.add(good_finding(title="bad", bounty_eligible=False))
        reps = store.list(verdict_filter=Verdict.REPORTABLE)
        infos = store.list(verdict_filter=Verdict.INFO)
    assert len(reps) == 1 and len(infos) == 1


def test_store_export(tmp_path):
    import json

    with Store(tmp_path / "t.db") as store:
        store.add(good_finding())
        p = store.export(tmp_path / "out.json")
    data = json.loads(p.read_text())
    assert data["stats"]["total"] == 1
    assert len(data["findings"]) == 1


def test_store_roundtrips_evidence(tmp_path):
    """Regression: request/headers/body must survive a store round-trip.

    Without them, re-evaluating a stored finding silently reports gate 1 as
    "no request recorded" even though the original evaluation passed.
    """
    with Store(tmp_path / "t.db") as store:
        fid = store.add(good_finding())
        f = store.get(fid)
    assert f.request.startswith("GET /api/v1/users/1002")
    assert "Content-Type" in f.response_headers
    assert "victim@example.com" in f.response_body


def test_recheck_after_roundtrip_keeps_verdict(tmp_path):
    """A reportable finding must stay reportable after a reload."""
    with Store(tmp_path / "t.db") as store:
        fid = store.add(good_finding())
        assert store.recheck(fid) is Verdict.REPORTABLE


def test_migration_adds_missing_columns(tmp_path):
    """An older database without the evidence columns still opens and upgrades."""
    import sqlite3

    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "title TEXT NOT NULL, asset TEXT NOT NULL, vuln_class TEXT DEFAULT '', "
        "status_code INTEGER, requires_auth INTEGER DEFAULT 0, "
        "auth_role TEXT DEFAULT '', leaks TEXT DEFAULT '', impact TEXT DEFAULT '', "
        "impact_proof TEXT DEFAULT '', program TEXT DEFAULT '', "
        "scope_asset TEXT DEFAULT '', bounty_eligible INTEGER DEFAULT 0, "
        "severity TEXT DEFAULT 'info', verdict TEXT DEFAULT 'incomplete', "
        "gates_json TEXT DEFAULT '{}', notes TEXT DEFAULT '', "
        "created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()

    with Store(db) as store:
        cols = {r["name"] for r in
                store._conn.execute("PRAGMA table_info(findings)").fetchall()}
        assert {"request", "response_headers", "response_body"} <= cols
        fid = store.add(good_finding())
        assert store.get(fid).request


# --- compatibility ----------------------------------------------------------
# CI runs 3.10 as well; the local box is 3.11, so 3.11-only stdlib symbols slip
# through local runs. This guard catches them without needing a 3.10 interpreter.
THREE_ELEVEN_ONLY = {
    # symbol -> (module, first version)
    "UTC": ("datetime", "3.11"),
    "Self": ("typing", "3.11"),
    "ExceptionGroup": ("builtins", "3.11"),
    "StrEnum": ("enum", "3.11"),
    "TaskGroup": ("asyncio", "3.11"),
    "tomllib": ("stdlib", "3.11"),
}


def test_no_python311_only_symbols():
    import ast

    root = Path(__file__).resolve().parents[1] / "bbkit"
    offenders = []
    for py in root.rglob("*.py"):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name in THREE_ELEVEN_ONLY:
                        offenders.append(f"{py.name}: from {node.module} import {alias.name}")
            elif isinstance(node, ast.Attribute):
                if node.attr == "UTC":
                    offenders.append(f"{py.name}: datetime.UTC")
    assert not offenders, (
        "Python 3.11-only symbols break the 3.10 CI job:\n" + "\n".join(offenders)
    )


def test_store_persists_across_connections(tmp_path):
    db = tmp_path / "t.db"
    with Store(db) as store:
        fid = store.add(good_finding())
    with Store(db) as store2:
        assert store2.get(fid) is not None

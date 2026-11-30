"""SQLite-backed finding store: stateful across runs, queryable, exportable."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .finding import Finding, Severity, evaluate, suggest_severity, verdict
from .gates import Verdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    title        TEXT NOT NULL,
    asset        TEXT NOT NULL,
    vuln_class   TEXT DEFAULT '',
    request      TEXT DEFAULT '',
    status_code  INTEGER,
    response_headers TEXT DEFAULT '',
    response_body    TEXT DEFAULT '',
    requires_auth INTEGER DEFAULT 0,
    auth_role    TEXT DEFAULT '',
    leaks        TEXT DEFAULT '',
    impact       TEXT DEFAULT '',
    impact_proof TEXT DEFAULT '',
    program      TEXT DEFAULT '',
    scope_asset  TEXT DEFAULT '',
    bounty_eligible INTEGER DEFAULT 0,
    severity     TEXT DEFAULT 'info',
    verdict      TEXT DEFAULT 'incomplete',
    gates_json   TEXT DEFAULT '{}',
    notes        TEXT DEFAULT '',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset);
CREATE INDEX IF NOT EXISTS idx_findings_verdict ON findings(verdict);
CREATE INDEX IF NOT EXISTS idx_findings_program ON findings(program);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    """A findings database. `path` of ':memory:' gives an ephemeral store."""

    def __init__(self, path: str | Path = "bbkit.db") -> None:
        self.path = str(path)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Add columns introduced after the first release (idempotent)."""
        existing = {r["name"] for r in
                    self._conn.execute("PRAGMA table_info(findings)").fetchall()}
        wanted = {
            "request": "TEXT DEFAULT ''",
            "response_headers": "TEXT DEFAULT ''",
            "response_body": "TEXT DEFAULT ''",
        }
        for col, decl in wanted.items():
            if col not in existing:
                self._conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {decl}")

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # --- writes ------------------------------------------------------------
    def add(self, f: Finding) -> int:
        """Insert a finding and record its gate evaluation and verdict."""
        ev = evaluate(f)
        v = verdict(f)
        sev = suggest_severity(f)
        now = _now()
        cur = self._conn.execute(
            """
            INSERT INTO findings (
                title, asset, vuln_class, request, status_code, response_headers,
                response_body, requires_auth, auth_role, leaks, impact,
                impact_proof, program, scope_asset, bounty_eligible, severity,
                verdict, gates_json, notes, created_at, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                f.title, f.asset, f.vuln_class, f.request, f.status_code,
                f.response_headers, f.response_body, int(f.requires_auth),
                f.auth_role, f.leaks, f.impact, f.impact_proof, f.program,
                f.scope_asset, int(f.bounty_eligible), sev.value, v.value,
                json.dumps(ev.as_dict()), f.notes, now, now,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def recheck(self, finding_id: int) -> Verdict:
        """Re-evaluate a stored finding (evidence may have changed upstream)."""
        f = self.get(finding_id)
        if f is None:
            raise KeyError(f"finding {finding_id} not found")
        ev = evaluate(f)
        v = verdict(f)
        sev = suggest_severity(f)
        self._conn.execute(
            "UPDATE findings SET verdict=?, severity=?, gates_json=?, updated_at=? WHERE id=?",
            (v.value, sev.value, json.dumps(ev.as_dict()), _now(), finding_id),
        )
        self._conn.commit()
        return v

    def delete(self, finding_id: int) -> bool:
        cur = self._conn.execute("DELETE FROM findings WHERE id=?", (finding_id,))
        self._conn.commit()
        return cur.rowcount > 0

    # --- reads -------------------------------------------------------------
    def _row_to_finding(self, row: sqlite3.Row) -> Finding:
        return Finding(
            title=row["title"],
            asset=row["asset"],
            vuln_class=row["vuln_class"] or "",
            request=row["request"] or "",
            status_code=row["status_code"],
            response_headers=row["response_headers"] or "",
            response_body=row["response_body"] or "",
            requires_auth=bool(row["requires_auth"]),
            auth_role=row["auth_role"] or "",
            leaks=row["leaks"] or "",
            impact=row["impact"] or "",
            impact_proof=row["impact_proof"] or "",
            program=row["program"] or "",
            scope_asset=row["scope_asset"] or "",
            bounty_eligible=bool(row["bounty_eligible"]),
            severity=Severity(row["severity"]),
            notes=row["notes"] or "",
        )

    def get(self, finding_id: int) -> Finding | None:
        row = self._conn.execute(
            "SELECT * FROM findings WHERE id=?", (finding_id,)
        ).fetchone()
        return self._row_to_finding(row) if row else None

    def row(self, finding_id: int) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM findings WHERE id=?", (finding_id,)
        ).fetchone()
        return dict(row) if row else None

    def list(
        self,
        *,
        asset: str | None = None,
        program: str | None = None,
        verdict_filter: Verdict | None = None,
        severity: Severity | None = None,
    ) -> list[dict]:
        clauses, params = [], []
        if asset:
            clauses.append("asset LIKE ?")
            params.append(f"%{asset}%")
        if program:
            clauses.append("program = ?")
            params.append(program)
        if verdict_filter:
            clauses.append("verdict = ?")
            params.append(verdict_filter.value)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM findings {where} ORDER BY id DESC", params
        ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict:
        rows = self._conn.execute(
            "SELECT verdict, severity, COUNT(*) n FROM findings GROUP BY verdict, severity"
        ).fetchall()
        by_verdict: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for r in rows:
            by_verdict[r["verdict"]] = by_verdict.get(r["verdict"], 0) + r["n"]
            by_severity[r["severity"]] = by_severity.get(r["severity"], 0) + r["n"]
        total = sum(by_verdict.values())
        reportable = by_verdict.get(Verdict.REPORTABLE.value, 0)
        return {
            "total": total,
            "reportable": reportable,
            "info": by_verdict.get(Verdict.INFO.value, 0),
            "incomplete": by_verdict.get(Verdict.INCOMPLETE.value, 0),
            "by_severity": by_severity,
            "signal_ratio": round(reportable / total, 3) if total else 0.0,
        }

    def export(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "exported_at": _now(),
            "stats": self.stats(),
            "findings": self.list(),
        }
        p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return p

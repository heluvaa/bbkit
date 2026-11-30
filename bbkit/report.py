"""Report generation - refuses to write a draft unless all four gates pass."""

from __future__ import annotations

from datetime import datetime, timezone

from .finding import Finding, evaluate, suggest_severity, verdict
from .gates import Evaluation

REPORT_TEMPLATE = """# {title}

| Field | Value |
|---|---|
| **Program** | {program} |
| **Asset** | `{scope_asset}` |
| **Endpoint** | `{asset}` |
| **Class** | {vuln_class} |
| **Severity** | {severity} |
| **Found** | {date} |

## Summary

{impact}

## Steps to reproduce

1. Send the following request with no authentication:

```http
{request}
```

2. Observe the response:

```http
HTTP/1.1 {status_code}
{headers}
```

3. The response contains data that must not be exposed to an unauthenticated
   user:

```
{body_excerpt}
```

{remediation}

## Evidence

- Status code: `{status_code}`
- Sensitive data confirmed: {leaks}
- Impact proof: {impact_proof}
"""

REMEDIATION_HINTS: dict[str, str] = {
    "idor": "## Remediation\n\nEnforce object-level authorisation: check that the "
            "requesting principal owns the requested object before returning it.",
    "bola": "## Remediation\n\nEnforce object-level authorisation on every object "
            "reference, server-side.",
    "cors": "## Remediation\n\nReflect only allowlisted origins; never combine a "
            "wildcard or reflected origin with `Access-Control-Allow-Credentials: true`.",
    "open_redirect": "## Remediation\n\nAllowlist redirect destinations or accept "
                     "relative paths only.",
    "exposed_file": "## Remediation\n\nBlock the path at the web server and rotate "
                    "any secrets it contained.",
    "default": "## Remediation\n\nApply the vendor fix for this class, plus a "
               "regression test that asserts an unauthenticated request is denied.",
}


class GateFailure(Exception):
    """Raised when a report draft is requested for a finding that fails a gate."""

    def __init__(self, evaluation: Evaluation) -> None:
        self.evaluation = evaluation
        fails = [r for r in self.evaluation.results if not r.passed]
        detail = "; ".join(f"gate {r.gate.number} ({r.gate.value}): {r.reason}"
                           for r in fails)
        super().__init__(f"finding fails {len(fails)} gate(s): {detail}")


def _excerpt(text: str, limit: int = 600) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + "\n... (truncated)"


def build_report(f: Finding) -> str:
    """Render a report, or raise GateFailure.

    This is the enforcement point: there is no flag to skip it. A finding that
    fails any gate cannot produce a report through this API.
    """
    ev = evaluate(f)
    if len(ev.passed) != 4:
        raise GateFailure(ev)

    severity = suggest_severity(f)
    hint = REMEDIATION_HINTS.get(f.vuln_class.lower(), REMEDIATION_HINTS["default"])
    return REPORT_TEMPLATE.format(
        title=f.title,
        program=f.program,
        scope_asset=f.scope_asset,
        asset=f.asset,
        vuln_class=f.vuln_class or "n/a",
        severity=severity.value.upper(),
        date=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        impact=f.impact.strip(),
        request=f.request.strip(),
        status_code=f.status_code,
        headers=_excerpt(f.response_headers, 400) or "(none captured)",
        body_excerpt=_excerpt(f.response_body),
        remediation=hint,
        leaks=f.leaks.strip() or "see evidence",
        impact_proof=f.impact_proof.strip(),
    )


def gate_table(f: Finding) -> list[dict]:
    """Per-gate pass/fail, for terminal rendering."""
    ev = evaluate(f)
    return [
        {
            "gate": r.gate.number,
            "name": r.gate.value,
            "question": r.gate.question,
            "passed": r.passed,
            "reason": r.reason,
        }
        for r in ev.results
    ]


def verdict_label(f: Finding) -> str:
    return verdict(f).value

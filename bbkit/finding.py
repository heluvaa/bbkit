"""Finding model and the four-gate evaluator."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

from .gates import Evaluation, Gate, GateResult, Verdict

# Data classes that genuinely leak when exposed. Matched case-insensitively
# against the finding's declared evidence text.
SENSITIVE_MARKERS: list[tuple[str, str]] = [
    (r"\b[\w.+-]+@[\w-]+\.[\w.]{2,}\b", "email address"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "US SSN"),
    (r"\b(?:\d[ -]*?){13,19}\b", "payment card number"),
    (r"password[\"'\s:=]+[^\s\"']{4,}", "password value"),
    (r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt hash"),
    (r"\$argon2[a-z]*\$", "argon2 hash"),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", "JWT token"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key"),
    (r"\bghp_[A-Za-z0-9]{36}\b", "GitHub token"),
    (r"\bsk_live_[A-Za-z0-9]{20,}\b", "Stripe live secret key"),
    (r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----", "private key"),
    (r"\bBearer\s+[A-Za-z0-9._-]{20,}", "bearer token"),
    (r"\b(?:session|sess|sid|auth)[_-]?id[\"'\s:=]+[A-Za-z0-9%._-]{16,}", "session identifier"),
    (r"\bAIza[0-9A-Za-z_-]{35}\b", "Google API key"),
    (r"\b\d{16}\b", "16-digit identifier"),

    # Business records. A listing or response that returns these is a real data
    # leak even when no credential appears - invoices, customer records and
    # tenant identifiers are exactly what pays in an IDOR/bucket report.
    (r"<ListBucketResult|<Contents>|<Key>[^<]+\.(?:pdf|zip|csv|xlsx?|docx?)</Key>",
     "object listing with downloadable files"),
    (r"invoice|receipt|statement|payroll|payslip",
     "financial document reference"),
    (r"[\"'](?:tax_?id|npwp|ktp|nik|ssn|customer_?id|account_?number|iban|swift)[\"']\s*:",
     "customer identity field"),
    (r"[\"'](?:phone|mobile|msisdn|address|dob|date_of_birth)[\"']\s*:\s*[\"'\d+]",
     "customer contact/identity field"),
    (r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", "IBAN-like account number"),
]

# Things that are NOT leaks no matter how dramatic they look. If the evidence is
# dominated by these, gate 2 fails.
NON_SENSITIVE_MARKERS: list[tuple[str, str]] = [
    (r"/robots\.txt", "robots.txt is public by design"),
    (r"/sitemap", "sitemaps are public by design"),
    (r"swagger|openapi", "API docs without data are not a leak"),
    (r"endpoint list|list of endpoints", "endpoints alone are not data"),
    (r"marketing|public json", "public marketing JSON is not data"),
    (r"Server:|X-Powered-By", "version headers alone are informational"),
]

# Impact must be stated as a capability, not an observation.
IMPACT_VERBS = [
    "read", "access", "retrieve", "download", "dump", "extract", "exfiltrate",
    "take over", "hijack", "impersonate", "modify", "delete", "create",
    "bypass", "escalate", "execute", "inject", "pivot", "disclose", "steal",
]

# Phrases that look like impact but describe existence instead.
FALSE_IMPACT_PATTERNS = [
    r"^the file exists",
    r"^the endpoint (exists|is present|responds)",
    r"^the (page|path|url) is (accessible|reachable)",
    r"^there is an? ",
    r"^i (found|discovered|observed)",
]


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


@dataclass
class Finding:
    """A candidate finding plus the evidence needed to evaluate the four gates."""

    title: str
    asset: str
    vuln_class: str = ""

    # Gate 1 - reachable
    request: str = ""
    status_code: int | None = None
    response_headers: str = ""
    response_body: str = ""
    requires_auth: bool = False
    auth_role: str = ""

    # Gate 2 - sensitive
    leaks: str = ""

    # Gate 3 - impact
    impact: str = ""
    impact_proof: str = ""

    # Gate 4 - scope
    program: str = ""
    scope_asset: str = ""
    bounty_eligible: bool = False

    severity: Severity = Severity.INFO
    notes: str = ""

    def evidence_blob(self) -> str:
        """Everything we know about the response, for marker scanning."""
        return "\n".join([
            self.response_headers or "",
            self.response_body or "",
            self.leaks or "",
        ])

    def as_dict(self) -> dict:
        return {
            "title": self.title,
            "asset": self.asset,
            "vuln_class": self.vuln_class,
            "status_code": self.status_code,
            "requires_auth": self.requires_auth,
            "auth_role": self.auth_role,
            "leaks": self.leaks,
            "impact": self.impact,
            "program": self.program,
            "scope_asset": self.scope_asset,
            "bounty_eligible": self.bounty_eligible,
            "severity": self.severity.value,
            "notes": self.notes,
        }


def _gate1_reachable(f: Finding) -> GateResult:
    gate = Gate.REACHABLE
    if not f.request.strip():
        return GateResult(gate, False, "no request recorded")
    if f.status_code is None:
        return GateResult(gate, False, "no literal status code recorded")
    if f.requires_auth and not f.auth_role.strip():
        return GateResult(
            gate, False,
            "auth needed but the account/role is not named; a logged-out "
            "response must be shown",
        )
    if f.status_code >= 500:
        return GateResult(
            gate, False, f"status {f.status_code} is a server error, not a reachable path"
        )
    if f.status_code in (401, 403) and not f.requires_auth:
        return GateResult(
            gate, False,
            f"status {f.status_code} means the path is denied; if you reached it "
            "with a session, set requires_auth and name the role",
        )
    return GateResult(gate, True, f"reachable, status {f.status_code}")


def _gate2_sensitive(f: Finding) -> GateResult:
    gate = Gate.SENSITIVE
    blob = f.evidence_blob()
    if not f.leaks.strip() and not blob.strip():
        return GateResult(gate, False, "no evidence recorded to judge sensitivity")

    hits = [label for pattern, label in SENSITIVE_MARKERS
            if re.search(pattern, blob, re.IGNORECASE)]
    non_hits = [label for pattern, label in NON_SENSITIVE_MARKERS
                if re.search(pattern, blob, re.IGNORECASE)]

    if hits:
        unique = sorted(set(hits))
        return GateResult(gate, True, "sensitive data present: " + ", ".join(unique))

    if non_hits:
        return GateResult(
            gate, False, "only non-sensitive content: " + ", ".join(sorted(set(non_hits)))
        )
    return GateResult(
        gate, False,
        "no recognisable sensitive marker (email, token, hash, key, tenant data). "
        "Name literally what leaks or file it as info",
    )


def _gate3_impact(f: Finding) -> GateResult:
    gate = Gate.IMPACT
    impact = f.impact.strip()
    if not impact:
        return GateResult(gate, False, "no impact sentence recorded")
    if not f.impact_proof.strip():
        return GateResult(gate, False, "impact claimed but no proof-of-impact request")

    low = impact.lower()
    for pattern in FALSE_IMPACT_PATTERNS:
        if re.search(pattern, low):
            return GateResult(
                gate, False,
                f"'{impact[:60]}' describes existence, not impact. State what an "
                "attacker gains",
            )
    if not any(verb in low for verb in IMPACT_VERBS):
        return GateResult(
            gate, False,
            "impact does not name an attacker capability (read/access/take over/...)",
        )
    return GateResult(gate, True, f"impact stated and proved: {impact[:80]}")


def _gate4_scope(f: Finding) -> GateResult:
    gate = Gate.IN_SCOPE
    if not f.program.strip():
        return GateResult(gate, False, "no program named")
    if not f.scope_asset.strip():
        return GateResult(
            gate, False, "no scope asset identifier; copy it from the program scope record"
        )
    if not f.bounty_eligible:
        return GateResult(
            gate, False,
            f"'{f.scope_asset}' is not marked bounty-eligible in the scope record",
        )
    return GateResult(gate, True, f"in scope: {f.program} / {f.scope_asset}")


_EVALUATORS = {
    Gate.REACHABLE: _gate1_reachable,
    Gate.SENSITIVE: _gate2_sensitive,
    Gate.IMPACT: _gate3_impact,
    Gate.IN_SCOPE: _gate4_scope,
}


def evaluate(f: Finding, gates: Iterable[Gate] | None = None) -> Evaluation:
    """Run all four gates (or a subset) against a finding."""
    selected = list(gates) if gates else list(Gate)
    return Evaluation(results=[_EVALUATORS[g](f) for g in selected])


def verdict(f: Finding) -> Verdict:
    """Reportable only when every gate passes. Any recorded evidence that fails
    a gate downgrades the finding to INFO - never to a report draft."""
    ev = evaluate(f)
    if len(ev.passed) == 4:
        return Verdict.REPORTABLE
    if all(r.reason.startswith(("no ", "impact does not"))
           and not f.evidence_blob().strip() for r in ev.results):
        return Verdict.INCOMPLETE
    return Verdict.INFO


def suggest_severity(f: Finding) -> Severity:
    """Conservative severity from what the finding actually proves.

    Severity follows evidence, not enthusiasm: a finding that only shows a
    header stays LOW at best regardless of how the author labelled it.
    """
    ev = evaluate(f)
    # Any failed gate means the finding is not reportable, so it cannot carry a
    # real severity. This must come first - a finding failing gate 4 is still
    # INFO even though gates 1-3 passed.
    if ev.failed:
        return Severity.INFO

    blob = f.evidence_blob().lower()
    impact = f.impact.lower()

    critical_markers = ("private key", "aws access key", "stripe live secret",
                        "password hash", "bcrypt hash")
    if any(m in blob for m in critical_markers):
        return Severity.CRITICAL
    if re.search(r"\$2[aby]\$|AKIA[0-9A-Z]{16}|sk_live_", blob):
        return Severity.CRITICAL

    takeover_verbs = ("take over", "hijack", "impersonate", "execute", "escalate")
    if any(v in impact for v in takeover_verbs):
        return Severity.HIGH

    data_verbs = ("read", "access", "retrieve", "download", "dump", "extract",
                  "exfiltrate", "disclose", "steal")
    if any(v in impact for v in data_verbs):
        # Account-takeover-grade identifiers escalate a data read to HIGH.
        if any(label in blob for label in ("jwt", "session identifier",
                                           "bearer token", "password")):
            return Severity.HIGH
        return Severity.MEDIUM

    return Severity.LOW

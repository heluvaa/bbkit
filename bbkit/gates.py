"""The Four Gates: the rule that stops a finding from becoming a bad report.

A finding is only reportable when it clears all four gates. Each gate asks one
question and demands one kind of proof. If any gate fails, the finding is filed
as INFO, never as a report draft.

Gate 1 - REACHABLE   Is it actually open? Raw request, no login, literal status
                     code plus headers. If a session is required, name the exact
                     account/role and show what a logged-out request returns.
Gate 2 - SENSITIVE   What exactly leaks? Name it: user email, session token,
                     password hash, another tenant's records, internal config.
                     Endpoint lists, docs, sitemaps and public marketing JSON are
                     not a leak.
Gate 3 - IMPACT      What can an attacker do? One sentence, plus a proof-of-impact
                     request. "The file exists" is not impact.
Gate 4 - IN SCOPE    Is the asset a listed, bounty-eligible scope entry?

The gates are deliberately conservative: a downgraded truthful finding costs
nothing, an inflated one costs credibility and signal ratio.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Gate(str, Enum):
    """The four mandatory gates, in evaluation order."""

    REACHABLE = "reachable"
    SENSITIVE = "sensitive"
    IMPACT = "impact"
    IN_SCOPE = "in_scope"

    @property
    def number(self) -> int:
        return list(Gate).index(self) + 1

    @property
    def question(self) -> str:
        return _QUESTIONS[self]

    @property
    def proof_required(self) -> str:
        return _PROOFS[self]


_QUESTIONS = {
    Gate.REACHABLE: "Is the vulnerability actually reachable?",
    Gate.SENSITIVE: "Is the exposed data actually sensitive?",
    Gate.IMPACT: "Can an attacker do something that matters?",
    Gate.IN_SCOPE: "Is the affected asset inside the program scope?",
}

_PROOFS = {
    Gate.REACHABLE: (
        "A raw request with no login, plus the literal status code, headers and "
        "relevant body. If a session is needed, name the exact account/role and "
        "show the logged-out response."
    ),
    Gate.SENSITIVE: (
        "Name the data literally: user email, session token, password hash, "
        "another tenant's records, internal config. Endpoint lists, docs, "
        "sitemaps and public marketing JSON do not count."
    ),
    Gate.IMPACT: (
        "One sentence of the form 'Attacker can X', plus a request that proves "
        "X. Proving a file exists is not impact."
    ),
    Gate.IN_SCOPE: (
        "The program name and the exact scope asset identifier marked "
        "bounty-eligible."
    ),
}


class Verdict(str, Enum):
    """Outcome of gate evaluation for a finding."""

    REPORTABLE = "reportable"
    INFO = "info"
    INCOMPLETE = "incomplete"


@dataclass
class GateResult:
    """Result of evaluating a single gate."""

    gate: Gate
    passed: bool
    reason: str

    def as_dict(self) -> dict:
        return {
            "gate": self.gate.value,
            "number": self.gate.number,
            "passed": self.passed,
            "reason": self.reason,
        }


@dataclass
class Evaluation:
    """Full four-gate evaluation of one finding."""

    results: list[GateResult] = field(default_factory=list)

    @property
    def passed(self) -> list[Gate] | None:
        """Gates that passed."""
        return [r.gate for r in self.results if r.passed]

    @property
    def failed(self) -> list[Gate] | None:
        """Gates that failed."""
        return [r.gate for r in self.results if not r.passed]

    def result_for(self, gate: Gate) -> GateResult | None:
        for r in self.results:
            if r.gate is gate:
                return r
        return None

    def as_dict(self) -> dict:
        return {
            "results": [r.as_dict() for r in self.results],
            "passed": [g.value for g in self.passed],
            "failed": [g.value for g in self.failed],
        }

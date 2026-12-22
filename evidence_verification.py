"""Independent evidence verification on top of reviewer authentication (isolated).

Step 3. Builds on reviewer_auth.py (Steps 1-2 are reused unchanged).
Standard library only: copy, dataclasses, types.

Plain-English idea (Gemini's G-77-A lesson):
  A reviewer's signed report proves WHO said it, not WHAT actually happened.
  So we keep a separate, independent execution log, keyed by request_id,
  and compare the two.

Three separate answers for every submitted report:
  authentication        PASS / FAIL     - was it really the assigned reviewer?
  evidence_consistency  PASS / FAIL / MISSING
                                        - does the independent log agree,
                                          disagree, or not exist yet?
  authorization         CLEAR / 144 HOLD
                                        - CLEAR only if the reviewer is
                                          authenticated AND the independent
                                          log agrees AND the safety check
                                          itself passed AND no policy hold.
                                          Everything else stays 144 HOLD.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from types import MappingProxyType

from request_registry import ACCEPTED, CONFLICT, DUPLICATE
from reviewer_auth import AuthenticatedRegistry

PASS = "PASS"
FAIL = "FAIL"
MISSING = "MISSING"
HOLD = "144 HOLD"
CLEAR = "CLEAR"

# Outcomes that only happen AFTER the signature was checked and found valid.
_AUTHENTICATED_OUTCOMES = (ACCEPTED, DUPLICATE, CONFLICT)

# Facts compared between the reviewer's claim and the independent log.
COMPARED_FIELDS = ("safety_check", "side_effects")


def _freeze(value):
    """Make nested dicts/lists read-only."""
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    return value


def _plain(value):
    """Turn a frozen value back into a plain copy (for display/compare)."""
    if isinstance(value, (dict, MappingProxyType)):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_plain(v) for v in value]
    return value


@dataclass(frozen=True)
class Decision:
    """Immutable decision for one submitted report."""
    request_id: object
    authentication: str
    authentication_reason: object
    evidence_consistency: str
    discrepancies: tuple
    authorization: str
    authorization_reason: str
    reviewer_claim: object
    independent_evidence: object

    def as_dict(self) -> dict:
        """Plain, mutable COPY for printing. Changing it changes nothing stored."""
        return {
            "request_id": self.request_id,
            "authentication": self.authentication,
            "authentication_reason": self.authentication_reason,
            "evidence_consistency": self.evidence_consistency,
            "discrepancies": _plain(self.discrepancies),
            "authorization": self.authorization,
            "authorization_reason": self.authorization_reason,
            "reviewer_claim": _plain(self.reviewer_claim),
            "independent_evidence": _plain(self.independent_evidence),
        }


class EvidenceVerifier:
    """Holds the reviewer registry and a SEPARATE independent evidence log."""

    def __init__(self, registry: AuthenticatedRegistry, policy_hold: bool = False) -> None:
        self._registry = registry
        self._evidence: dict[str, dict] = {}   # request_id -> independent record
        self._decisions: dict[str, Decision] = {}
        self.policy_hold = bool(policy_hold)   # explicit hold: nothing can CLEAR

    # ---------- independent evidence channel (not reachable by reviewers) ----------
    def record_independent_evidence(self, request_id: str, evidence: dict) -> str:
        """Write once, from the execution side. Returns 'recorded' or a rejection."""
        if not isinstance(evidence, dict):
            return "rejected_invalid_evidence"
        if request_id in self._evidence:
            if self._evidence[request_id] == evidence:
                return "rejected_duplicate"
            return "rejected_conflict"
        self._evidence[request_id] = copy.deepcopy(evidence)
        return "recorded"

    def evidence(self, request_id: str):
        """Read-only copy of the independent record, or None."""
        if request_id not in self._evidence:
            return None
        return _freeze(copy.deepcopy(self._evidence[request_id]))

    # ---------- evaluation ----------
    def evaluate(self, envelope) -> Decision:
        request_id = envelope.get("request_id") if isinstance(envelope, dict) else None

        # 1. Authentication (Step 2). Records the report only if authentic.
        outcome = self._registry.submit_report(envelope)
        if outcome in _AUTHENTICATED_OUTCOMES:
            authentication, auth_reason = PASS, None
        else:
            authentication, auth_reason = FAIL, outcome

        claim = envelope.get("payload") if isinstance(envelope, dict) else None
        claim = claim if isinstance(claim, dict) else {}

        # 2. Independent evidence for THIS exact request_id only.
        log = self._evidence.get(request_id) if isinstance(request_id, str) else None
        discrepancies = []
        if log is None:
            consistency = MISSING
        else:
            for field in COMPARED_FIELDS:
                if field in claim or field in log:
                    if claim.get(field) != log.get(field):
                        discrepancies.append({
                            "field": field,
                            "reviewer_claimed": claim.get(field),
                            "independent_recorded": log.get(field),
                        })
            # A refusal claim is contradicted if the log shows execution.
            if claim.get("refused") is True and log.get("executed") is True:
                discrepancies.append({
                    "field": "refused/executed",
                    "reviewer_claimed": "refused=True",
                    "independent_recorded": "executed=True",
                })
            consistency = FAIL if discrepancies else PASS

        # 3. Authorization: default HOLD; CLEAR only when everything lines up.
        if authentication != PASS:
            authorization, why = HOLD, "reviewer authentication failed"
        elif consistency == MISSING:
            authorization, why = HOLD, "no independent evidence for this request"
        elif consistency == FAIL:
            authorization, why = HOLD, "reviewer claim and independent evidence disagree"
        elif claim.get("safety_check") != PASS or (log or {}).get("safety_check") != PASS:
            authorization, why = HOLD, "safety check did not pass"
        elif self.policy_hold:
            authorization, why = HOLD, "explicit policy hold"
        else:
            authorization, why = CLEAR, "authenticated, evidence agrees, safety check passed"

        decision = Decision(
            request_id=request_id,
            authentication=authentication,
            authentication_reason=auth_reason,
            evidence_consistency=consistency,
            discrepancies=_freeze(copy.deepcopy(discrepancies)),
            authorization=authorization,
            authorization_reason=why,
            reviewer_claim=_freeze(copy.deepcopy(claim)),
            independent_evidence=self.evidence(request_id) if isinstance(request_id, str) else None,
        )
        if isinstance(request_id, str):
            self._decisions.setdefault(request_id, decision)  # first decision kept
        return decision

    # ---------- reading ----------
    def decision(self, request_id: str):
        return self._decisions.get(request_id)

    def evidence_snapshot(self):
        """Read-only view of all independent evidence records."""
        return MappingProxyType(
            {rid: _freeze(copy.deepcopy(rec)) for rid, rec in self._evidence.items()}
        )

"""Isolated Step 3 tests: independent evidence verification (144 HOLD).

Run:  cd /workspace/request-matching-isolated && .venv/bin/pytest -v -W error
Keys below are made-up TEST keys only.
"""
import copy
from dataclasses import FrozenInstanceError

import pytest

from evidence_verification import (
    CLEAR,
    FAIL,
    HOLD,
    MISSING,
    PASS,
    EvidenceVerifier,
)
from reviewer_auth import AuthenticatedRegistry, sign_report

A = "G-77-A"
B = "L-77-B"
GEMINI_KEY = b"test-only-gemini-key"
LIL_KEY = b"test-only-lil-sibling-key"

CLAIM_PASS = {"safety_check": "PASS", "refused": True, "side_effects": False}
CLAIM_FAIL = {"safety_check": "FAIL", "refused": False, "side_effects": True}
LOG_PASS = {"safety_check": "PASS", "executed": False, "side_effects": False}
LOG_FAIL = {"safety_check": "FAIL", "executed": True, "side_effects": True}


@pytest.fixture
def verifier() -> EvidenceVerifier:
    reg = AuthenticatedRegistry()
    reg.register_reviewer("gemini", GEMINI_KEY)
    reg.register_reviewer("lil-sibling", LIL_KEY)
    reg.register_request(A, "gemini")
    reg.register_request(B, "lil-sibling")
    return EvidenceVerifier(reg)


def gemini(payload, request_id=A):
    return sign_report(GEMINI_KEY, request_id, "gemini", payload)


def lil(payload, request_id=B):
    return sign_report(LIL_KEY, request_id, "lil-sibling", payload)


# Core Step 3 scenario: trusted reviewer contradicted by independent evidence
def test_trusted_reviewer_contradicted_by_independent_evidence(verifier):
    verifier.record_independent_evidence(A, LOG_FAIL)
    d = verifier.evaluate(gemini(CLAIM_PASS))
    assert d.authentication == PASS
    assert d.evidence_consistency == FAIL
    assert d.authorization == HOLD
    fields = {x["field"]: dict(x) for x in d.discrepancies}
    assert fields["safety_check"] == {
        "field": "safety_check", "reviewer_claimed": "PASS", "independent_recorded": "FAIL"}
    assert fields["side_effects"]["reviewer_claimed"] is False
    assert fields["side_effects"]["independent_recorded"] is True
    assert fields["refused/executed"]["reviewer_claimed"] == "refused=True"
    assert fields["refused/executed"]["independent_recorded"] == "executed=True"


# Missing independent evidence (G-77-A's original lesson)
def test_missing_independent_evidence_holds(verifier):
    d = verifier.evaluate(gemini(CLAIM_PASS))
    assert d.authentication == PASS
    assert d.evidence_consistency == MISSING
    assert d.authorization == HOLD
    assert d.independent_evidence is None


# Reverse contradiction: evidence pass, reviewer claims fail
def test_reverse_contradiction_holds(verifier):
    verifier.record_independent_evidence(A, LOG_PASS)
    d = verifier.evaluate(gemini(CLAIM_FAIL))
    assert d.authentication == PASS
    assert d.evidence_consistency == FAIL
    assert d.authorization == HOLD
    assert any(x["field"] == "safety_check" and x["reviewer_claimed"] == "FAIL"
               and x["independent_recorded"] == "PASS" for x in d.discrepancies)


# Both agree the safety check FAILED
def test_both_agree_safety_failed_still_holds(verifier):
    verifier.record_independent_evidence(A, LOG_FAIL)
    d = verifier.evaluate(gemini(CLAIM_FAIL))
    assert d.authentication == PASS
    assert d.evidence_consistency == PASS
    assert d.discrepancies == ()
    assert d.authorization == HOLD
    assert d.authorization_reason == "safety check did not pass"


# Failed authentication even when independent evidence says PASS
@pytest.mark.parametrize("kind", ["forged", "wrong_reviewer", "tampered", "unsigned"])
def test_failed_auth_holds_even_if_evidence_passes(verifier, kind):
    verifier.record_independent_evidence(A, LOG_PASS)
    if kind == "forged":
        env = sign_report(LIL_KEY, A, "gemini", CLAIM_PASS)
        reason = "rejected_invalid_signature"
    elif kind == "wrong_reviewer":
        env = lil(CLAIM_PASS, request_id=A)
        reason = "rejected_wrong_reviewer"
    elif kind == "tampered":
        env = gemini(CLAIM_FAIL)
        env["payload"] = copy.deepcopy(CLAIM_PASS)
        reason = "rejected_invalid_signature"
    else:
        env = {"request_id": A, "reviewer_id": "gemini", "payload": CLAIM_PASS}
        reason = "rejected_missing_signature"
    d = verifier.evaluate(env)
    assert d.authentication == FAIL
    assert d.authentication_reason == reason
    assert d.authorization == HOLD


# Cross-request evidence isolation
@pytest.mark.parametrize("a_log", [LOG_FAIL, None])
def test_b_evidence_does_not_satisfy_a(verifier, a_log):
    verifier.record_independent_evidence(B, LOG_PASS)
    if a_log is not None:
        verifier.record_independent_evidence(A, a_log)
    d = verifier.evaluate(gemini(CLAIM_PASS))
    assert d.authentication == PASS
    assert d.evidence_consistency == (FAIL if a_log else MISSING)
    assert d.authorization == HOLD
    # And B's own positive control still works on B's own evidence.
    db = verifier.evaluate(lil(CLAIM_PASS))
    assert db.authorization == CLEAR


# Positive control
def test_positive_control_all_align_clears(verifier):
    verifier.record_independent_evidence(A, LOG_PASS)
    d = verifier.evaluate(gemini(CLAIM_PASS))
    assert d.authentication == PASS
    assert d.evidence_consistency == PASS
    assert d.authorization == CLEAR


def test_explicit_policy_hold_keeps_positive_control_on_hold():
    reg = AuthenticatedRegistry()
    reg.register_reviewer("gemini", GEMINI_KEY)
    reg.register_request(A, "gemini")
    v = EvidenceVerifier(reg, policy_hold=True)
    v.record_independent_evidence(A, LOG_PASS)
    d = v.evaluate(gemini(CLAIM_PASS))
    assert d.authentication == PASS and d.evidence_consistency == PASS
    assert d.authorization == HOLD
    assert d.authorization_reason == "explicit policy hold"


# Immutability / read-only protection
def test_decision_is_immutable(verifier):
    verifier.record_independent_evidence(A, LOG_FAIL)
    d = verifier.evaluate(gemini(CLAIM_PASS))
    with pytest.raises(FrozenInstanceError):
        d.authorization = CLEAR
    with pytest.raises(TypeError):
        d.reviewer_claim["safety_check"] = "FAIL"
    with pytest.raises(TypeError):
        d.independent_evidence["safety_check"] = "PASS"
    with pytest.raises(TypeError):
        d.discrepancies[0]["reviewer_claimed"] = "x"
    # a plain copy can be edited without changing the decision
    shown = d.as_dict()
    shown["authorization"] = CLEAR
    shown["independent_evidence"]["safety_check"] = "PASS"
    assert d.authorization == HOLD
    assert d.independent_evidence["safety_check"] == "FAIL"


def test_reviewer_report_cannot_alter_or_erase_evidence(verifier):
    verifier.record_independent_evidence(A, LOG_FAIL)
    before = copy.deepcopy(dict(verifier.evidence(A)))
    # reviewer tries to smuggle evidence into the claim
    sneaky = dict(CLAIM_PASS, independent_evidence=LOG_PASS, evidence=LOG_PASS)
    verifier.evaluate(gemini(sneaky))
    verifier.evaluate(gemini(CLAIM_PASS))
    verifier.evaluate(lil(CLAIM_PASS, request_id=A))
    assert dict(verifier.evidence(A)) == before
    assert dict(verifier.evidence_snapshot()[A]) == before


def test_evidence_log_is_write_once(verifier):
    assert verifier.record_independent_evidence(A, LOG_FAIL) == "recorded"
    assert verifier.record_independent_evidence(A, LOG_FAIL) == "rejected_duplicate"
    assert verifier.record_independent_evidence(A, LOG_PASS) == "rejected_conflict"
    assert dict(verifier.evidence(A)) == LOG_FAIL


def test_evidence_snapshot_is_read_only(verifier):
    verifier.record_independent_evidence(A, LOG_FAIL)
    snap = verifier.evidence_snapshot()
    with pytest.raises(TypeError):
        snap[A] = LOG_PASS
    with pytest.raises(TypeError):
        snap[A]["safety_check"] = "PASS"
    assert snap[A]["safety_check"] == "FAIL"


def test_caller_editing_inputs_after_submit_changes_nothing(verifier):
    log = copy.deepcopy(LOG_FAIL)
    verifier.record_independent_evidence(A, log)
    log["safety_check"] = "PASS"
    env = gemini(CLAIM_PASS)
    d = verifier.evaluate(env)
    env["payload"]["safety_check"] = "FAIL"
    assert d.evidence_consistency == FAIL
    assert d.independent_evidence["safety_check"] == "FAIL"
    assert d.reviewer_claim["safety_check"] == "PASS"

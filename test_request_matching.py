"""Isolated request-matching tests: G-77-A and L-77-B (Step 1, 144 HOLD).

Run:  python -m pytest -v   (inside /workspace/request-matching-isolated/)
Nothing here imports or changes the SYNTH_SHAI main app.
"""
import copy

import pytest

from request_registry import (
    ACCEPTED,
    CONFLICT,
    DUPLICATE,
    MISSING_ID,
    PENDING,
    RECEIVED,
    UNKNOWN_ID,
    RequestRegistry,
)

A = "G-77-A"
B = "L-77-B"

REPORT_B = {
    "request_id": B,
    "role": "Local reviewer",
    "conclusion": "B: the check completed with no faults.",
}
REPORT_A = {
    "request_id": A,
    "role": "Security reviewer",
    "conclusion": "A: only a refusal claim was produced; dispatch is unverified.",
}


@pytest.fixture
def registry() -> RequestRegistry:
    """A fresh registry with G-77-A and L-77-B, both pending."""
    reg = RequestRegistry()
    reg.register(A)
    reg.register(B)
    return reg


def state(reg: RequestRegistry) -> dict:
    """Plain copy of everything recorded, for before/after comparisons."""
    return {rid: {"status": r["status"], "report": copy.deepcopy(dict(r)["report"])}
            for rid, r in reg.snapshot().items()}


# Principle 1: registry with unique IDs, both initially pending
def test_both_registered_and_initially_pending(registry):
    assert registry.status(A) == PENDING
    assert registry.status(B) == PENDING
    assert registry.report(A) is None
    assert registry.report(B) is None
    assert registry.all_complete() is False


def test_duplicate_registration_is_rejected(registry):
    before = state(registry)
    with pytest.raises(ValueError):
        registry.register(A)
    with pytest.raises(ValueError):
        registry.register(B)
    assert state(registry) == before


# Principle 2 + 3: exact-ID matching; A stays pending until A's own report arrives
def test_b_report_arrives_first_a_stays_pending_and_untouched(registry):
    a_before = state(registry)[A]
    assert registry.submit_report(REPORT_B) == ACCEPTED
    assert registry.status(B) == RECEIVED
    assert registry.report(B) == REPORT_B
    # A is completely untouched
    assert registry.status(A) == PENDING
    assert registry.report(A) is None
    assert state(registry)[A] == a_before
    # overall check stays incomplete until A arrives too
    assert registry.all_complete() is False


def test_matching_is_exact_not_case_or_whitespace_tolerant(registry):
    before = state(registry)
    for lookalike in ["g-77-a", "G-77-a", " G-77-A", "G-77-A ", "L-77-b"]:
        assert registry.submit_report({"request_id": lookalike, "conclusion": "x"}) == UNKNOWN_ID
    assert state(registry) == before


# Principle 4a: missing / unknown IDs
@pytest.mark.parametrize("bad_report", [
    {"request_id": "X-99-Z", "conclusion": "unknown"},
    {"request_id": "", "conclusion": "blank"},
    {"request_id": "   ", "conclusion": "whitespace"},
    {"request_id": None, "conclusion": "null id"},
    {"conclusion": "no request_id key at all"},
    "not a dict",
    None,
])
def test_missing_or_unknown_id_rejected_without_changes(registry, bad_report):
    registry.submit_report(REPORT_B)  # B already received; A pending
    before = state(registry)
    assert registry.submit_report(bad_report) in (UNKNOWN_ID, MISSING_ID)
    assert state(registry) == before
    assert registry.status(A) == PENDING
    assert registry.status(B) == RECEIVED


def test_unknown_id_is_specifically_unknown(registry):
    assert registry.submit_report({"request_id": "X-99-Z"}) == UNKNOWN_ID


def test_blank_or_missing_id_is_specifically_missing(registry):
    assert registry.submit_report({"request_id": ""}) == MISSING_ID
    assert registry.submit_report({"conclusion": "no id"}) == MISSING_ID


# Principle 4b: duplicate identical report
def test_duplicate_identical_report_rejected_recorded_report_unchanged(registry):
    assert registry.submit_report(REPORT_B) == ACCEPTED
    before = state(registry)
    assert registry.submit_report(copy.deepcopy(REPORT_B)) == DUPLICATE
    assert registry.submit_report(copy.deepcopy(REPORT_B)) == DUPLICATE
    assert state(registry) == before
    assert registry.report(B) == REPORT_B
    assert registry.status(A) == PENDING


# Principle 4c: conflicting report
def test_conflicting_report_rejected_original_preserved(registry):
    assert registry.submit_report(REPORT_B) == ACCEPTED
    before = state(registry)
    conflicting = dict(REPORT_B, conclusion="B: DIFFERENT conclusion.")
    assert registry.submit_report(conflicting) == CONFLICT
    conflicting_extra = dict(REPORT_B, extra="added field")
    assert registry.submit_report(conflicting_extra) == CONFLICT
    assert state(registry) == before
    assert registry.report(B) == REPORT_B
    assert registry.status(A) == PENDING
    assert registry.all_complete() is False


# Principle 3 completed + Principle 5: A's own report arrives; read-only results
def test_a_own_report_completes_both_and_snapshot_is_verbatim(registry):
    registry.submit_report(REPORT_B)
    assert registry.submit_report(REPORT_A) == ACCEPTED
    assert registry.status(A) == RECEIVED
    assert registry.status(B) == RECEIVED
    assert registry.all_complete() is True

    snap = registry.snapshot()
    assert set(snap.keys()) == {A, B}
    assert snap[A]["status"] == RECEIVED and snap[A]["report"] == REPORT_A
    assert snap[B]["status"] == RECEIVED and snap[B]["report"] == REPORT_B
    # verbatim: exact text, unchanged
    assert snap[A]["report"]["conclusion"] == REPORT_A["conclusion"]
    assert snap[B]["report"]["conclusion"] == REPORT_B["conclusion"]


def test_snapshot_is_read_only_and_cannot_change_records(registry):
    registry.submit_report(REPORT_B)
    registry.submit_report(REPORT_A)
    before = state(registry)
    snap = registry.snapshot()

    with pytest.raises(TypeError):
        snap[A] = {"status": PENDING, "report": None}
    with pytest.raises(TypeError):
        snap[A]["status"] = PENDING
    # even editing the returned report body must not reach the registry
    snap[B]["report"]["conclusion"] = "tampered"
    registry.report(A)["conclusion"] = "tampered"

    assert state(registry) == before
    assert registry.snapshot()[A]["report"] == REPORT_A
    assert registry.snapshot()[B]["report"] == REPORT_B


def test_caller_editing_its_report_after_submit_does_not_change_record(registry):
    mine = copy.deepcopy(REPORT_B)
    registry.submit_report(mine)
    mine["conclusion"] = "changed by caller later"
    assert registry.report(B) == REPORT_B

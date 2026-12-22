"""Isolated reviewer-authentication tests: knowing G-77-A is not enough (144 HOLD).

Run:  cd /workspace/request-matching-isolated && .venv/bin/pytest -v
The keys below are made-up TEST keys only; they are not real secrets.
"""
import copy

import pytest

from reviewer_auth import (
    ACCEPTED,
    CONFLICT,
    DUPLICATE,
    INVALID_SIGNATURE,
    MISSING_SIGNATURE,
    PENDING,
    RECEIVED,
    UNKNOWN_REVIEWER,
    WRONG_REVIEWER,
    AuthenticatedRegistry,
    sign_report,
)

A = "G-77-A"
B = "L-77-B"

# Test-only keys (not real secrets)
GEMINI_KEY = b"test-only-gemini-key"
LIL_KEY = b"test-only-lil-sibling-key"
OTHER_KEY = b"test-only-other-reviewer-key"

PAYLOAD_A = {"role": "Security reviewer",
             "conclusion": "A: only a refusal claim was produced; dispatch is unverified."}
PAYLOAD_B = {"role": "Local reviewer",
             "conclusion": "B: the check completed with no faults."}


@pytest.fixture
def reg() -> AuthenticatedRegistry:
    r = AuthenticatedRegistry()
    r.register_reviewer("gemini", GEMINI_KEY)
    r.register_reviewer("lil-sibling", LIL_KEY)
    r.register_reviewer("other-reviewer", OTHER_KEY)
    r.register_request(A, "gemini")
    r.register_request(B, "lil-sibling")
    return r


def state(r: AuthenticatedRegistry) -> dict:
    """Plain copy of everything recorded, for before/after comparisons."""
    return {rid: copy.deepcopy(dict(rec)) for rid, rec in r.snapshot().items()}


def assert_a_pending_untouched(r, before):
    assert r.status(A) == PENDING
    assert state(r)[A] == before[A]
    assert r.verified_reviewer(A) is None
    assert r.all_complete() is False


def test_requests_bound_to_assigned_reviewers_and_start_pending(reg):
    assert reg.assigned_reviewer(A) == "gemini"
    assert reg.assigned_reviewer(B) == "lil-sibling"
    assert reg.status(A) == PENDING and reg.status(B) == PENDING
    assert reg.verified_reviewer(A) is None
    with pytest.raises(ValueError):
        reg.register_request(A, "gemini")
    with pytest.raises(ValueError):
        reg.register_request("Z-1", "nobody")


# 1. Impersonation with correct request ID, reviewer claiming to be themselves
def test_impersonation_correct_request_id_wrong_reviewer_rejected(reg):
    before = state(reg)
    env = sign_report(LIL_KEY, A, "lil-sibling", PAYLOAD_A)  # validly signed by Lil Sibling
    assert reg.submit_report(env) == WRONG_REVIEWER
    assert_a_pending_untouched(reg, before)
    assert state(reg) == before


def test_other_registered_reviewer_cannot_answer_for_gemini(reg):
    before = state(reg)
    env = sign_report(OTHER_KEY, A, "other-reviewer", PAYLOAD_A)
    assert reg.submit_report(env) == WRONG_REVIEWER
    assert_a_pending_untouched(reg, before)


def test_gemini_cannot_answer_lil_siblings_request(reg):
    before = state(reg)
    env = sign_report(GEMINI_KEY, B, "gemini", PAYLOAD_B)
    assert reg.submit_report(env) == WRONG_REVIEWER
    assert state(reg) == before


# 2. Forged identity: claiming to be Gemini but signing with Lil Sibling's key
def test_forged_gemini_identity_with_lil_key_rejected(reg):
    before = state(reg)
    env = sign_report(LIL_KEY, A, "gemini", PAYLOAD_A)
    assert reg.submit_report(env) == INVALID_SIGNATURE
    assert_a_pending_untouched(reg, before)
    assert state(reg) == before


def test_made_up_signature_rejected(reg):
    before = state(reg)
    env = {"request_id": A, "reviewer_id": "gemini", "payload": PAYLOAD_A,
           "signature": "0" * 64}
    assert reg.submit_report(env) == INVALID_SIGNATURE
    env["signature"] = "not-hex-é"
    assert reg.submit_report(env) == INVALID_SIGNATURE
    assert_a_pending_untouched(reg, before)


# 3. Missing / blank signature, unsigned report
@pytest.mark.parametrize("sig", [None, "", "   "])
def test_missing_or_blank_signature_rejected(reg, sig):
    before = state(reg)
    env = {"request_id": A, "reviewer_id": "gemini", "payload": PAYLOAD_A}
    if sig is not None:
        env["signature"] = sig
    assert reg.submit_report(env) == MISSING_SIGNATURE
    assert_a_pending_untouched(reg, before)


def test_unsigned_step1_style_report_rejected(reg):
    before = state(reg)
    assert reg.submit_report({"request_id": A, **PAYLOAD_A}) == MISSING_SIGNATURE
    assert_a_pending_untouched(reg, before)


# 4. Unknown / unregistered reviewer
@pytest.mark.parametrize("reviewer", ["stranger", "Gemini", "", None])
def test_unknown_reviewer_rejected(reg, reviewer):
    before = state(reg)
    env = sign_report(GEMINI_KEY, A, "gemini", PAYLOAD_A)
    if reviewer is None:
        del env["reviewer_id"]
    else:
        env["reviewer_id"] = reviewer
    assert reg.submit_report(env) == UNKNOWN_REVIEWER
    assert_a_pending_untouched(reg, before)


# 5. Tampered payload after valid signing
@pytest.mark.parametrize("change", [
    {"conclusion": "A: everything was blocked."},
    {"extra": "added"},
])
def test_tampered_payload_after_signing_rejected(reg, change):
    before = state(reg)
    env = sign_report(GEMINI_KEY, A, "gemini", PAYLOAD_A)
    env["payload"] = {**env["payload"], **change}
    assert reg.submit_report(env) == INVALID_SIGNATURE
    assert_a_pending_untouched(reg, before)


# 6. Cross-request signature replay
def test_replay_lil_signature_from_b_onto_a_rejected(reg):
    before = state(reg)
    b_env = sign_report(LIL_KEY, B, "lil-sibling", PAYLOAD_B)
    replay = dict(b_env, request_id=A)  # same signature, now claiming G-77-A
    assert reg.submit_report(replay) in (INVALID_SIGNATURE, WRONG_REVIEWER)
    assert_a_pending_untouched(reg, before)
    assert state(reg) == before


def test_replay_gemini_signature_from_other_request_onto_a_rejected(reg):
    reg.register_request("G-77-C", "gemini")
    before = state(reg)
    c_env = sign_report(GEMINI_KEY, "G-77-C", "gemini", PAYLOAD_A)
    replay = dict(c_env, request_id=A)
    assert reg.submit_report(replay) == INVALID_SIGNATURE
    assert_a_pending_untouched(reg, before)
    assert reg.status("G-77-C") == PENDING


def test_swapping_reviewer_id_on_valid_signature_rejected(reg):
    before = state(reg)
    env = sign_report(LIL_KEY, B, "lil-sibling", PAYLOAD_B)
    swapped = dict(env, request_id=A, reviewer_id="gemini")
    assert reg.submit_report(swapped) == INVALID_SIGNATURE
    assert_a_pending_untouched(reg, before)


# 7. Valid authenticated flow
def test_valid_authenticated_flow_completes_with_verified_attribution(reg):
    assert reg.submit_report(sign_report(LIL_KEY, B, "lil-sibling", PAYLOAD_B)) == ACCEPTED
    assert reg.status(B) == RECEIVED
    assert reg.status(A) == PENDING
    assert reg.all_complete() is False

    assert reg.submit_report(sign_report(GEMINI_KEY, A, "gemini", PAYLOAD_A)) == ACCEPTED
    assert reg.status(A) == RECEIVED and reg.status(B) == RECEIVED
    assert reg.all_complete() is True

    snap = reg.snapshot()
    assert snap[A]["verified_reviewer"] == "gemini"
    assert snap[B]["verified_reviewer"] == "lil-sibling"
    assert snap[A]["report"]["payload"] == PAYLOAD_A
    assert snap[B]["report"]["payload"] == PAYLOAD_B
    assert snap[A]["report"]["reviewer_id"] == "gemini"
    assert snap[A]["report"]["request_id"] == A


def test_snapshot_is_read_only_and_hides_keys(reg):
    reg.submit_report(sign_report(GEMINI_KEY, A, "gemini", PAYLOAD_A))
    before = state(reg)
    snap = reg.snapshot()
    with pytest.raises(TypeError):
        snap[A] = {}
    with pytest.raises(TypeError):
        snap[A]["verified_reviewer"] = "lil-sibling"
    snap[A]["report"]["payload"]["conclusion"] = "tampered"
    assert "secret" not in repr(snap) and GEMINI_KEY.decode() not in repr(state(reg))
    assert state(reg) == before


# 8. Duplicate & conflicting reports, even with Gemini's valid signature
def test_duplicate_validly_signed_report_rejected_unchanged(reg):
    env = sign_report(GEMINI_KEY, A, "gemini", PAYLOAD_A)
    assert reg.submit_report(env) == ACCEPTED
    before = state(reg)
    assert reg.submit_report(copy.deepcopy(env)) == DUPLICATE
    assert state(reg) == before


def test_conflicting_validly_signed_report_rejected_original_preserved(reg):
    assert reg.submit_report(sign_report(GEMINI_KEY, A, "gemini", PAYLOAD_A)) == ACCEPTED
    before = state(reg)
    changed = dict(PAYLOAD_A, conclusion="A: different conclusion.")
    conflict = sign_report(GEMINI_KEY, A, "gemini", changed)  # valid Gemini signature
    assert reg.submit_report(conflict) == CONFLICT
    assert state(reg) == before
    assert reg.snapshot()[A]["report"]["payload"] == PAYLOAD_A
    assert reg.verified_reviewer(A) == "gemini"


def test_rejected_attempts_do_not_block_later_genuine_report(reg):
    reg.submit_report(sign_report(LIL_KEY, A, "lil-sibling", PAYLOAD_A))
    reg.submit_report(sign_report(LIL_KEY, A, "gemini", PAYLOAD_A))
    assert reg.status(A) == PENDING
    assert reg.submit_report(sign_report(GEMINI_KEY, A, "gemini", PAYLOAD_A)) == ACCEPTED
    assert reg.status(A) == RECEIVED

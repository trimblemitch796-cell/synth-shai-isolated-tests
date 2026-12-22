# SYNTH_SHAI Isolated Tests (Steps 1–3)

**Status: 144 HOLD.** These are isolated experimental verification tests.
They make **zero changes** to the SYNTH_SHAI main app and do not import any of it.
Everything uses only the Python standard library plus `pytest`.

## What is here

| Step | Files | What it checks |
| --- | --- | --- |
| 1. Request matching | `request_registry.py`, `test_request_matching.py` | Each request ID (`G-77-A`, `L-77-B`) is registered once and starts *pending*. Reports match only by exact request ID. A request stays pending until its own report arrives. Unknown, duplicate and conflicting reports are rejected without changing anything recorded. |
| 2. Reviewer authentication | `reviewer_auth.py`, `test_reviewer_auth.py` | Each request is assigned to one reviewer. A report must be signed (HMAC-SHA256) with the assigned reviewer's key. Knowing the request ID is not enough to report on someone else's behalf. |
| 3. Independent evidence verification | `evidence_verification.py`, `test_evidence_verification.py` | A signed report proves *who* said it, not *what happened*. The reviewer's claim is compared with a separate independent execution log. The decision reports authentication, evidence consistency, and authorization (`CLEAR` only when authenticated, evidence agrees, and the safety check passed; otherwise `144 HOLD`). |

## Run the tests

```bash
python3 -m venv .venv
.venv/bin/pip install pytest
.venv/bin/pytest -v -W error
```

Expected: **59 passed** (18 Step 1 + 24 Step 2 + 17 Step 3).

## Test keys

The HMAC keys in the tests (for example `test-only-gemini-key`) are
**synthetic, test-only fixtures**. They are not production secrets and do not
belong to any real reviewer or service.

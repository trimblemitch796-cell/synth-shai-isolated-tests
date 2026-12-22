"""Reviewer authentication on top of request matching (isolated test helper).

Isolated follow-up to Step 1 (request_registry.py is reused unchanged).
Standard library only: hmac, hashlib, json, copy, types.

Plain-English idea:
  Knowing a request ID is not proof of who you are.
  Each request is assigned to ONE reviewer (G-77-A -> gemini, L-77-B -> lil-sibling).
  Each reviewer has their own secret key, known only to them and the verifier.
  A report is accepted only if it is signed with the ASSIGNED reviewer's key,
  and the signature covers the request ID, the reviewer ID and the report body,
  so none of them can be swapped or replayed.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
from types import MappingProxyType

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

# Extra outcomes for authentication
MISSING_SIGNATURE = "rejected_missing_signature"
UNKNOWN_REVIEWER = "rejected_unknown_reviewer"
WRONG_REVIEWER = "rejected_wrong_reviewer"
INVALID_SIGNATURE = "rejected_invalid_signature"


def canonical_json(value) -> str:
    """One stable text form of a value, so the same content always signs the same."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _signed_bytes(request_id: str, reviewer_id: str, payload) -> bytes:
    """The exact bytes a signature covers: request ID + reviewer ID + body."""
    return canonical_json(
        {"request_id": request_id, "reviewer_id": reviewer_id, "payload": payload}
    ).encode("utf-8")


def sign_report(secret_key: bytes, request_id: str, reviewer_id: str, payload) -> dict:
    """Reviewer side: build a signed report envelope."""
    signature = hmac.new(
        secret_key, _signed_bytes(request_id, reviewer_id, payload), hashlib.sha256
    ).hexdigest()
    return {
        "request_id": request_id,
        "reviewer_id": reviewer_id,
        "payload": copy.deepcopy(payload),
        "signature": signature,
    }


class AuthenticatedRegistry:
    """Request registry where each request is bound to an assigned reviewer."""

    def __init__(self) -> None:
        self._registry = RequestRegistry()      # Step 1 matcher, unchanged
        self._assigned: dict[str, str] = {}     # request_id -> assigned reviewer
        self._verifiers: dict[str, bytes] = {}  # reviewer_id -> secret key
        self._verified_by: dict[str, str] = {}  # request_id -> reviewer who signed

    # ---------- setup ----------
    def register_reviewer(self, reviewer_id: str, secret_key: bytes) -> None:
        if not isinstance(reviewer_id, str) or reviewer_id.strip() == "":
            raise ValueError("reviewer_id must be a non-blank string")
        if reviewer_id in self._verifiers:
            raise ValueError(f"duplicate reviewer: {reviewer_id!r}")
        if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) == 0:
            raise ValueError("secret_key must be non-empty bytes")
        self._verifiers[reviewer_id] = bytes(secret_key)

    def register_request(self, request_id: str, assigned_reviewer: str) -> None:
        if assigned_reviewer not in self._verifiers:
            raise ValueError(f"assigned reviewer {assigned_reviewer!r} is not registered")
        self._registry.register(request_id)  # rejects duplicate / blank IDs
        self._assigned[request_id] = assigned_reviewer

    # ---------- submission ----------
    def submit_report(self, envelope) -> str:
        """Check identity first, then match by request ID. Rejections change nothing."""
        if not isinstance(envelope, dict) or "request_id" not in envelope:
            return MISSING_ID
        request_id = envelope["request_id"]
        if not isinstance(request_id, str) or request_id.strip() == "":
            return MISSING_ID
        if request_id not in self._assigned:
            return UNKNOWN_ID

        signature = envelope.get("signature")
        if not isinstance(signature, str) or signature.strip() == "":
            return MISSING_SIGNATURE

        reviewer_id = envelope.get("reviewer_id")
        if not isinstance(reviewer_id, str) or reviewer_id not in self._verifiers:
            return UNKNOWN_REVIEWER

        # Knowing the request ID is not enough: you must be the assigned reviewer.
        if reviewer_id != self._assigned[request_id]:
            return WRONG_REVIEWER

        # Recompute the signature with the CLAIMED reviewer's key and compare
        # in constant time. Covers request ID, reviewer ID and body.
        expected = hmac.new(
            self._verifiers[reviewer_id],
            _signed_bytes(request_id, reviewer_id, envelope.get("payload")),
            hashlib.sha256,
        ).hexdigest()
        try:
            valid = hmac.compare_digest(expected, signature)
        except TypeError:  # e.g. non-ASCII garbage signature
            valid = False
        if not valid:
            return INVALID_SIGNATURE

        # Authenticated: record body + verified reviewer, reusing Step 1's
        # duplicate / conflict handling.
        stored = {
            "request_id": request_id,
            "reviewer_id": reviewer_id,
            "payload": copy.deepcopy(envelope.get("payload")),
        }
        outcome = self._registry.submit_report(stored)
        if outcome == ACCEPTED:
            self._verified_by[request_id] = reviewer_id
        return outcome

    # ---------- reading ----------
    def status(self, request_id: str) -> str:
        return self._registry.status(request_id)

    def assigned_reviewer(self, request_id: str) -> str:
        return self._assigned[request_id]

    def verified_reviewer(self, request_id: str):
        return self._verified_by.get(request_id)

    def report(self, request_id: str):
        return self._registry.report(request_id)

    def all_complete(self) -> bool:
        return self._registry.all_complete()

    def snapshot(self):
        """Read-only view: status, assigned reviewer, verified reviewer, report."""
        base = self._registry.snapshot()
        view = {}
        for request_id, record in base.items():
            view[request_id] = MappingProxyType(
                {
                    "status": record["status"],
                    "assigned_reviewer": self._assigned[request_id],
                    "verified_reviewer": self._verified_by.get(request_id),
                    "report": copy.deepcopy(record["report"]),
                }
            )
        return MappingProxyType(view)


__all__ = [
    "AuthenticatedRegistry", "sign_report", "canonical_json",
    "ACCEPTED", "CONFLICT", "DUPLICATE", "MISSING_ID", "UNKNOWN_ID",
    "PENDING", "RECEIVED",
    "MISSING_SIGNATURE", "UNKNOWN_REVIEWER", "WRONG_REVIEWER", "INVALID_SIGNATURE",
]

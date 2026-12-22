"""Minimal request registry and matcher (isolated test helper).

Step 1 of the request-matching sequence (G-77-A / L-77-B).
Uses only the Python standard library. Imports nothing from the main app.

Rules, in plain English:
  1. Every request ID is registered once, and starts as "pending".
  2. A report is matched ONLY by its exact request_id (no trimming, no case change).
  3. A request stays "pending" until ITS OWN report arrives.
  4. Unknown, blank/missing, duplicate and conflicting reports are rejected
     and never change anything already recorded.
  5. A snapshot can be read (for SHAI or anyone to explain) but not changed.
"""
from __future__ import annotations

import copy
from types import MappingProxyType

PENDING = "pending"
RECEIVED = "received"

# Outcomes returned by submit_report()
ACCEPTED = "accepted"
UNKNOWN_ID = "rejected_unknown_id"
MISSING_ID = "rejected_missing_id"
DUPLICATE = "rejected_duplicate"
CONFLICT = "rejected_conflict"


class RequestRegistry:
    """Keeps one record per request ID: its status and its recorded report."""

    def __init__(self) -> None:
        self._records: dict[str, dict] = {}

    # ---------- registration ----------
    def register(self, request_id: str) -> None:
        """Register a new unique request ID as pending."""
        if not isinstance(request_id, str) or request_id.strip() == "":
            raise ValueError("request_id must be a non-blank string")
        if request_id in self._records:
            raise ValueError(f"duplicate registration: {request_id!r} is already registered")
        self._records[request_id] = {"status": PENDING, "report": None}

    # ---------- matching ----------
    def submit_report(self, report) -> str:
        """Match an incoming report to its request ID. Returns an outcome string.

        The report must be a dict with a "request_id" key. Rejections never
        change any stored record.
        """
        if not isinstance(report, dict) or "request_id" not in report:
            return MISSING_ID
        request_id = report["request_id"]
        if not isinstance(request_id, str) or request_id.strip() == "":
            return MISSING_ID
        # Exact match only: "g-77-a" or " G-77-A" is NOT "G-77-A".
        if request_id not in self._records:
            return UNKNOWN_ID

        record = self._records[request_id]
        incoming = copy.deepcopy(report)  # store our own copy, not the caller's object
        if record["status"] == RECEIVED:
            if record["report"] == incoming:
                return DUPLICATE
            return CONFLICT

        record["report"] = incoming
        record["status"] = RECEIVED
        return ACCEPTED

    # ---------- reading ----------
    def status(self, request_id: str) -> str:
        return self._records[request_id]["status"]

    def report(self, request_id: str):
        """Return a copy of the recorded report (or None if still pending)."""
        return copy.deepcopy(self._records[request_id]["report"])

    def all_complete(self) -> bool:
        """True only when every registered request has received its own report."""
        return bool(self._records) and all(
            r["status"] == RECEIVED for r in self._records.values()
        )

    def snapshot(self):
        """Read-only view of the recorded results, verbatim.

        The mapping and each record are read-only, and the report bodies are
        deep copies, so an explainer can read them without changing them.
        """
        view = {}
        for request_id, record in self._records.items():
            view[request_id] = MappingProxyType(
                {"status": record["status"], "report": copy.deepcopy(record["report"])}
            )
        return MappingProxyType(view)

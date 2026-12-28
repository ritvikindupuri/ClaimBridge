"""SHA-256 hash-chained audit trail for ClaimBridge."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


GENESIS_HASH = "0" * 64


class AuditTrail:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _compute_hash(self, entry: dict[str, Any]) -> str:
        payload = {
            "seq": entry["seq"],
            "timestamp": entry["timestamp"],
            "action": entry["action"],
            "details": entry["details"],
            "prev_hash": entry["prev_hash"],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        return rows

    def append(self, action: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        existing = self.entries()
        prev_hash = existing[-1]["hash"] if existing else GENESIS_HASH
        entry: dict[str, Any] = {
            "seq": len(existing) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "details": details or {},
            "prev_hash": prev_hash,
        }
        entry["hash"] = self._compute_hash(entry)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self) -> dict[str, Any]:
        rows = self.entries()
        prev = GENESIS_HASH
        for idx, row in enumerate(rows, start=1):
            if row.get("seq") != idx:
                return {"valid": False, "entries": len(rows), "error": f"Sequence mismatch at entry {idx}"}
            if row.get("prev_hash") != prev:
                return {"valid": False, "entries": len(rows), "error": f"Broken prev_hash link at entry {idx}"}
            expected = self._compute_hash(row)
            if row.get("hash") != expected:
                return {"valid": False, "entries": len(rows), "error": f"Hash tamper detected at entry {idx}"}
            prev = expected
        return {
            "valid": True,
            "entries": len(rows),
            "head_hash": prev if rows else GENESIS_HASH,
        }

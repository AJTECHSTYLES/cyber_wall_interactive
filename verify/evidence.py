"""Offline, provenance-bearing evidence lookup. Import only operator-approved snapshots."""
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class Evidence:
    kind: str
    value: str
    source: str
    observation: str
    expires: datetime


class Provider(Protocol):
    def lookup(self, kind: str, value: str) -> list[Evidence]: ...


class Snapshot:
    def __init__(self, path: Path):
        self.index: dict[tuple[str,str],list[Evidence]] = {}
        with path.open(encoding="utf-8-sig",newline="") as file:
            for row in csv.DictReader(file):
                if not row["licence"].strip() or not row["source"].strip():
                    raise ValueError("Every observation needs a source and licence.")
                expiry=datetime.fromisoformat(row["expires"])
                if expiry.tzinfo is None:
                    raise ValueError("Include timezone in expiry.")
                evidence=Evidence(row["kind"],row["value"],row["source"],row["observation"],expiry)
                self.index.setdefault((evidence.kind,evidence.value),[]).append(evidence)

    def lookup(self,kind,value):
        return [e for e in self.index.get((kind,value),[]) if e.expires>datetime.now(timezone.utc)]

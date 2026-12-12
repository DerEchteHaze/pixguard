from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Level(IntEnum):
    SAFE = 0
    SUSPICIOUS = 1
    DANGEROUS = 2


@dataclass(frozen=True)
class Finding:
    level: Level
    kind: str
    reason: str
    target: str = ""


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)

    @property
    def level(self) -> Level:
        return max((f.level for f in self.findings), default=Level.SAFE)

    def add(self, finding: Finding) -> None:
        if finding not in self.findings:
            self.findings.append(finding)

    def merge(self, other: "Report") -> "Report":
        for finding in other.findings:
            self.add(finding)
        self.unchecked += [u for u in other.unchecked if u not in self.unchecked]
        return self

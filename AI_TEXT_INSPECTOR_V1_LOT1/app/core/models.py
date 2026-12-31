from dataclasses import dataclass, field
from enum import Enum
from typing import List
class FindingLevel(str, Enum):
    INFO = "Information"
    WARNING = "Avertissement"
    DANGER = "Danger"
@dataclass(frozen=True)
class Finding:
    engine: str
    level: FindingLevel
    title: str
    detail: str
    position: int | None = None
@dataclass
class InspectionReport:
    source_name: str = "Texte saisi"
    findings: List[Finding] = field(default_factory=list)
    engines_run: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    @property
    def finding_count(self): return len(self.findings)

"""Core data models for the triage pipeline.

Everything the LLM sees and returns is typed here, so bad output fails
validation instead of flowing silently into a VEX document.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Finding(BaseModel):
    """One normalized scanner finding, after exact dedup."""

    id: str = Field(description="Short sha256 of the natural key")
    natural_key: str = Field(description="image_digest|cve|package@version")
    cve: str
    package: str
    installed_version: str
    fixed_version: Optional[str] = None
    purl: Optional[str] = None
    pkg_type: Optional[str] = None
    image: str
    image_digest: str
    targets: list[str] = Field(default_factory=list, description="Every scanner target that reported this finding")
    severity: Severity = Severity.UNKNOWN
    cvss_v3_score: Optional[float] = None
    cvss_v3_vector: Optional[str] = None
    cwe_ids: list[str] = Field(default_factory=list)
    scanner_status: Optional[str] = Field(default=None, description="Trivy status: fixed, affected, will_not_fix, ...")
    title: Optional[str] = None


class AssetContext(BaseModel):
    """What we know about where an image runs. Hand-maintained or pulled from a CMDB."""

    image: str
    service: str
    environment: str = "prod"
    internet_facing: bool = False
    data_sensitivity: str = "internal"
    runtime_loaded_packages: Optional[list[str]] = Field(
        default=None,
        description="Packages observed loaded at runtime. None means unknown, not empty.",
    )
    compensating_controls: list[str] = Field(default_factory=list)
    notes: Optional[str] = None


class Enrichment(BaseModel):
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    in_kev: bool = False
    kev_date_added: Optional[str] = None
    kev_known_ransomware: Optional[str] = None


class TriageInput(BaseModel):
    """The full evidence bundle handed to a triager for one finding."""

    finding: Finding
    enrichment: Enrichment
    asset: Optional[AssetContext] = None

    def evidence_fields(self) -> dict[str, object]:
        """Flat map of every field a verdict is allowed to cite, with its value."""
        flat: dict[str, object] = {}
        for k, v in self.finding.model_dump().items():
            flat[f"finding.{k}"] = v
        for k, v in self.enrichment.model_dump().items():
            flat[f"enrichment.{k}"] = v
        if self.asset is not None:
            for k, v in self.asset.model_dump().items():
                flat[f"asset.{k}"] = v
        return flat


class TriageStatus(str, Enum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    NEEDS_HUMAN = "needs_human"


class Justification(str, Enum):
    """OpenVEX not_affected justifications."""

    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = "vulnerable_code_cannot_be_controlled_by_adversary"
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


class LLMVerdict(BaseModel):
    """The schema the model must return. Kept flat so Gemini structured output accepts it."""

    status: TriageStatus
    justification: Optional[Justification] = Field(
        default=None, description="Required when status is not_affected, otherwise null"
    )
    evidence: list[str] = Field(
        description="Names of input fields the verdict relies on, e.g. 'asset.internet_facing'"
    )
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(description="Two or three sentences, citing only the given evidence")
    recommended_action: Optional[str] = Field(
        default=None, description="For affected findings: the concrete fix, e.g. upgrade target"
    )


class TriageResult(BaseModel):
    """A verdict after guardrails. raw_status keeps what the triager said before gating."""

    finding_id: str
    natural_key: str
    triager: str
    raw_status: TriageStatus
    status: TriageStatus
    justification: Optional[Justification] = None
    evidence: list[str] = Field(default_factory=list)
    confidence: float = 0.0
    rationale: str = ""
    recommended_action: Optional[str] = None
    gate_reasons: list[str] = Field(default_factory=list)

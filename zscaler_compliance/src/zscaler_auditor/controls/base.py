"""Control base class and registry.

A control is a small async callable with metadata. Registration is by
decorator, so adding a check is one file edit and no wiring.
"""

from __future__ import annotations

import abc
import logging
from collections.abc import Iterable

from ..client import ZscalerAPIError, ZscalerClient
from ..cvss import base_score
from ..models import (
    ControlResult,
    Evidence,
    Exploitability,
    FrameworkMapping,
    Product,
    Severity,
    Status,
)

log = logging.getLogger(__name__)

_REGISTRY: dict[str, type[Control]] = {}


class Control(abc.ABC):
    """One configuration assertion against one Zscaler product.

    Subclasses set the class attributes and implement :meth:`check`.
    """

    control_id: str = ""
    title: str = ""
    product: Product = Product.TENANT
    severity: Severity = Severity.MEDIUM
    description: str = ""
    rationale: str = ""
    remediation: str = ""
    frameworks: list[FrameworkMapping] = []
    cvss_vector: str = ""
    exploitability: Exploitability = Exploitability.NOT_APPLICABLE
    attack_scenario: str = ""
    cve_references: list[str] = []
    mitre_attack: list[str] = []

    @abc.abstractmethod
    async def check(self, client: ZscalerClient) -> tuple[Status, list[Evidence], str]:
        """Run the assertion.

        Returns:
            ``(status, evidence, detail)`` - detail is an optional one-line
            override appended to the rationale in reports.
        """

    async def run(self, client: ZscalerClient) -> ControlResult:
        """Execute :meth:`check`, converting failures into an ERROR result."""
        result = self._result(Status.SKIP, [])
        try:
            status, evidence, detail = await self.check(client)
            result = self._result(status, evidence)
            if detail:
                result.rationale = f"{self.rationale} {detail}".strip()
        except ZscalerAPIError as exc:
            log.warning("%s: API error: %s", self.control_id, exc)
            result = self._result(Status.ERROR, [])
            result.error = str(exc)
        except Exception as exc:  # noqa: BLE001 - one bad control must not end a scan
            log.exception("%s: unexpected failure", self.control_id)
            result = self._result(Status.ERROR, [])
            result.error = f"{type(exc).__name__}: {exc}"
        return result

    def _result(self, status: Status, evidence: list[Evidence]) -> ControlResult:
        score = base_score(self.cvss_vector) if self.cvss_vector else 0.0
        return ControlResult(
            control_id=self.control_id,
            title=self.title,
            product=self.product,
            status=status,
            severity=self.severity,
            description=self.description,
            rationale=self.rationale,
            remediation=self.remediation,
            frameworks=list(self.frameworks),
            evidence=evidence,
            cvss_vector=self.cvss_vector,
            cvss_score=score,
            exploitability=self.exploitability,
            attack_scenario=self.attack_scenario,
            cve_references=list(self.cve_references),
            mitre_attack=list(self.mitre_attack),
        )


def register(cls: type[Control]) -> type[Control]:
    """Class decorator adding a control to the global registry."""
    if not cls.control_id:
        raise ValueError(f"{cls.__name__} must define control_id")
    if cls.control_id in _REGISTRY:
        raise ValueError(f"duplicate control_id: {cls.control_id}")
    if cls.cvss_vector:
        base_score(cls.cvss_vector)  # validate at import time, not mid-scan
    _REGISTRY[cls.control_id] = cls
    return cls


def all_controls() -> list[Control]:
    """Instantiate every registered control, ordered by ID."""
    _load_modules()
    return [_REGISTRY[cid]() for cid in sorted(_REGISTRY)]


def select(
    products: Iterable[str] | None = None,
    control_ids: Iterable[str] | None = None,
    min_severity: Severity | None = None,
) -> list[Control]:
    """Filter the registry by product, explicit IDs, and/or minimum severity."""
    controls = all_controls()
    if control_ids:
        wanted = {c.upper() for c in control_ids}
        controls = [c for c in controls if c.control_id.upper() in wanted]
    if products:
        keep = {p.upper() for p in products}
        controls = [c for c in controls if c.product.value in keep]
    if min_severity is not None:
        controls = [c for c in controls if c.severity.rank >= min_severity.rank]
    return controls


def _load_modules() -> None:
    """Import sibling modules so their @register decorators fire."""
    import importlib
    import pkgutil

    package = importlib.import_module(__package__)
    for module in pkgutil.iter_modules(package.__path__):
        if module.name not in ("base", "__init__"):
            importlib.import_module(f"{__package__}.{module.name}")

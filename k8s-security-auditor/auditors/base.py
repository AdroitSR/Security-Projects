"""
Base auditor class — all module auditors inherit from this.
"""

import asyncio
import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from engine import Finding

if TYPE_CHECKING:
    from engine import K8sAuditEngine

logger = logging.getLogger(__name__)


class BaseAuditor(ABC):
    """
    Abstract base for all K8s auditors.
    Provides helpers for:
    - Running sync k8s SDK calls in an executor (non-blocking)
    - Creating Finding objects consistently
    - Iterating over namespaces safely
    """

    FRAMEWORK = "cis_k8s"  # Override in subclass if needed

    def __init__(self, engine: "K8sAuditEngine", namespaces: List[str]):
        self.engine = engine
        self.namespaces = namespaces
        self.loop = asyncio.get_event_loop()

    # ──────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────

    async def k8s_call(self, fn, *args, **kwargs):
        """Run a synchronous kubernetes-client call in a thread executor."""
        return await self.loop.run_in_executor(None, lambda: fn(*args, **kwargs))

    def make_finding(
            self,
            control_id: str,
            title: str,
            severity: str,
            status: str,
            resource_type: str,
            resource_name: str,
            namespace: str,
            description: str,
            remediation: str,
            evidence: Optional[Dict[str, Any]] = None,
            framework: Optional[str] = None,
    ) -> Finding:
        return Finding(
            control_id=control_id,
            title=title,
            severity=severity,
            status=status,
            resource_type=resource_type,
            resource_name=resource_name,
            namespace=namespace,
            description=description,
            remediation=remediation,
            framework=framework or self.FRAMEWORK,
            evidence=evidence or {},
        )

    def pass_finding(self, control_id, title, severity, rtype, rname, ns, desc, remed) -> Finding:
        return self.make_finding(control_id, title, severity, "PASS", rtype, rname, ns, desc, remed)

    def fail_finding(self, control_id, title, severity, rtype, rname, ns, desc, remed, evidence=None) -> Finding:
        return self.make_finding(control_id, title, severity, "FAIL", rtype, rname, ns, desc, remed, evidence)

    def warn_finding(self, control_id, title, severity, rtype, rname, ns, desc, remed, evidence=None) -> Finding:
        return self.make_finding(control_id, title, severity, "WARN", rtype, rname, ns, desc, remed, evidence)

    # ──────────────────────────────────────────────
    # Abstract
    # ──────────────────────────────────────────────

    @abstractmethod
    async def run(self) -> List[Finding]:
        """Execute all checks and return a flat list of Findings."""
        ...
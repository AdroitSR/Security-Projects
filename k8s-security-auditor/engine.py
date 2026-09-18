"""
K8s Security Audit Engine
Async parallel execution engine mirroring GCP/Azure auditor pattern.
"""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from kubernetes import client, config
from kubernetes.client.rest import ApiException

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    control_id: str
    title: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW | INFO
    status: str            # PASS | FAIL | WARN | ERROR | NOT_APPLICABLE
    resource_type: str
    resource_name: str
    namespace: str
    description: str
    remediation: str
    framework: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> Dict:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "resource_type": self.resource_type,
            "resource_name": self.resource_name,
            "namespace": self.namespace,
            "description": self.description,
            "remediation": self.remediation,
            "framework": self.framework,
            "evidence": self.evidence,
            "timestamp": self.timestamp,
        }


@dataclass
class AuditSummary:
    framework: str
    start_time: str
    end_time: str
    duration_seconds: float
    total_checks: int
    passed: int
    failed: int
    warnings: int
    errors: int
    not_applicable: int
    critical_findings: int
    high_findings: int
    compliance_score: float
    findings: List[Finding]

    def to_dict(self) -> Dict:
        return {
            "framework": self.framework,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": round(self.duration_seconds, 2),
            "total_checks": self.total_checks,
            "passed": self.passed,
            "failed": self.failed,
            "warnings": self.warnings,
            "errors": self.errors,
            "not_applicable": self.not_applicable,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
            "compliance_score": round(self.compliance_score, 2),
            "findings": [f.to_dict() for f in self.findings],
        }


class K8sAuditEngine:
    """
    Central async engine that:
    1. Initialises Kubernetes API clients
    2. Dispatches auditor modules in parallel (semaphore-bounded)
    3. Collects and aggregates findings into a structured AuditSummary
    """

    MAX_CONCURRENT = 10

    def __init__(
            self,
            kubeconfig: Optional[str] = None,
            context: Optional[str] = None,
            in_cluster: bool = False,
            namespaces: Optional[List[str]] = None,
            frameworks: Optional[List[str]] = None,
    ):
        self.kubeconfig = kubeconfig
        self.context = context
        self.in_cluster = in_cluster
        self.namespaces = namespaces  # None = all namespaces
        self.frameworks = frameworks or ["cis_k8s"]
        self._semaphore = asyncio.Semaphore(self.MAX_CONCURRENT)
        self._api_clients: Dict[str, Any] = {}

    # ──────────────────────────────────────────────
    # Client initialisation
    # ──────────────────────────────────────────────

    def _init_clients(self) -> None:
        """Load kubeconfig / in-cluster config and create typed API clients."""
        try:
            if self.in_cluster:
                config.load_incluster_config()
                logger.info("Loaded in-cluster kubeconfig")
            elif self.kubeconfig:
                config.load_kube_config(config_file=self.kubeconfig, context=self.context)
                logger.info("Loaded kubeconfig from %s (context: %s)", self.kubeconfig, self.context)
            else:
                config.load_kube_config(context=self.context)
                logger.info("Loaded default kubeconfig (context: %s)", self.context or "current")
        except Exception as exc:
            logger.error("Failed to load kubeconfig: %s", exc)
            raise

        self._api_clients = {
            "core": client.CoreV1Api(),
            "apps": client.AppsV1Api(),
            "rbac": client.RbacAuthorizationV1Api(),
            "networking": client.NetworkingV1Api(),
            "policy": client.PolicyV1Api(),
            "batch": client.BatchV1Api(),
            "auth": client.AuthorizationV1Api(),
            "admissionreg": client.AdmissionregistrationV1Api(),
            "storage": client.StorageV1Api(),
            "version": client.VersionApi(),
        }

    def get_client(self, name: str):
        return self._api_clients[name]

    # ──────────────────────────────────────────────
    # Namespace resolution
    # ──────────────────────────────────────────────

    async def _resolve_namespaces(self) -> List[str]:
        if self.namespaces:
            return self.namespaces
        loop = asyncio.get_event_loop()
        ns_list = await loop.run_in_executor(
            None, self._api_clients["core"].list_namespace
        )
        return [ns.metadata.name for ns in ns_list.items]

    # ──────────────────────────────────────────────
    # Auditor dispatch
    # ──────────────────────────────────────────────

    async def _run_auditor(self, auditor_cls, namespaces: List[str]) -> List[Finding]:
        async with self._semaphore:
            auditor = auditor_cls(engine=self, namespaces=namespaces)
            try:
                return await auditor.run()
            except Exception as exc:
                logger.error("Auditor %s failed: %s", auditor_cls.__name__, exc)
                return []

    async def run(self) -> AuditSummary:
        """Main entry point — resolves namespaces, runs all auditors, returns summary."""
        from auditors.rbac_auditor import RBACauditor
        from auditors.pod_security_auditor import PodSecurityAuditor
        from auditors.network_policy_auditor import NetworkPolicyAuditor
        from auditors.secrets_auditor import SecretsAuditor
        from auditors.admission_control_auditor import AdmissionControlAuditor
        from auditors.node_auditor import NodeAuditor
        from auditors.workload_auditor import WorkloadAuditor

        AUDITOR_CLASSES = [
            RBACauditor,
            PodSecurityAuditor,
            NetworkPolicyAuditor,
            SecretsAuditor,
            AdmissionControlAuditor,
            NodeAuditor,
            WorkloadAuditor,
        ]

        start = time.time()
        start_time = datetime.utcnow().isoformat()
        logger.info("K8s Security Audit started | frameworks: %s", self.frameworks)

        self._init_clients()
        namespaces = await self._resolve_namespaces()
        logger.info("Auditing %d namespace(s): %s", len(namespaces), namespaces)

        # Run all auditors concurrently (bounded by semaphore)
        tasks = [self._run_auditor(cls, namespaces) for cls in AUDITOR_CLASSES]
        results = await asyncio.gather(*tasks, return_exceptions=False)

        all_findings: List[Finding] = [f for batch in results for f in batch]

        end_time = datetime.utcnow().isoformat()
        duration = time.time() - start

        # ── Aggregate stats ──
        passed = sum(1 for f in all_findings if f.status == "PASS")
        failed = sum(1 for f in all_findings if f.status == "FAIL")
        warnings = sum(1 for f in all_findings if f.status == "WARN")
        errors = sum(1 for f in all_findings if f.status == "ERROR")
        na = sum(1 for f in all_findings if f.status == "NOT_APPLICABLE")
        critical = sum(1 for f in all_findings if f.severity == "CRITICAL" and f.status == "FAIL")
        high = sum(1 for f in all_findings if f.severity == "HIGH" and f.status == "FAIL")
        total = len(all_findings)
        score = (passed / total * 100) if total > 0 else 0.0

        summary = AuditSummary(
            framework=", ".join(self.frameworks),
            start_time=start_time,
            end_time=end_time,
            duration_seconds=duration,
            total_checks=total,
            passed=passed,
            failed=failed,
            warnings=warnings,
            errors=errors,
            not_applicable=na,
            critical_findings=critical,
            high_findings=high,
            compliance_score=score,
            findings=all_findings,
        )

        logger.info(
            "Audit complete | %.1fs | %d checks | %.1f%% compliant | %d CRITICAL | %d HIGH",
            duration, total, score, critical, high,
        )
        return summary
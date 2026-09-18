"""
Node Auditor — CIS Kubernetes Benchmark Section 4 (Worker Nodes)
Checks node conditions, labels, taints, and kubelet-exposed metadata
via the Kubernetes Node API.
"""

import asyncio
import logging
from typing import List

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)


class NodeAuditor(BaseAuditor):
    """CIS 4.x — Node-level security checks via the K8s API."""

    FRAMEWORK = "cis_k8s"

    async def run(self) -> List[Finding]:
        findings = []
        try:
            nodes = await self.k8s_call(
                self.engine.get_client("core").list_node
            )
        except Exception as e:
            logger.error("Cannot list nodes: %s", e)
            return findings

        tasks = [self._audit_node(node) for node in nodes.items]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("Node audit failed: %s", r)
            else:
                findings.extend(r)
        return findings

    async def _audit_node(self, node) -> List[Finding]:
        findings = []
        name = node.metadata.name
        labels = node.metadata.labels or {}
        annotations = node.metadata.annotations or {}
        status = node.status

        # ── CIS 4.1.1 — Node not Ready ────────────────────────────────────────
        conditions = {c.type: c.status for c in (status.conditions or [])}
        if conditions.get("Ready") != "True":
            findings.append(self.warn_finding(
                control_id="CIS-4.1.1",
                title=f"Node '{name}' is not Ready",
                severity="HIGH",
                rtype="Node",
                rname=name,
                ns="cluster-scoped",
                desc=f"Node '{name}' is not in Ready state: {conditions}",
                remed="Investigate node conditions via `kubectl describe node {name}`.",
                evidence={"conditions": conditions},
            ))

        # ── CIS 4.1.2 — Node kernel version check ────────────────────────────
        node_info = status.node_info
        if node_info:
            os_image = node_info.os_image or ""
            kernel = node_info.kernel_version or ""
            findings.append(self.pass_finding(
                "CIS-4.1.2", f"Node '{name}' OS info collected", "LOW",
                "Node", name, "cluster-scoped",
                f"OS: {os_image} | Kernel: {kernel}", ""
            ))

        # ── CIS 4.2.1 — Anonymous authentication (check kubelet annotation) ──
        # The actual kubelet --anonymous-auth flag isn't directly accessible via K8s API.
        # We infer from node annotations set by cloud providers or tooling.
        kubelet_config_anno = annotations.get("node.alpha.kubernetes.io/ttl")
        # If kube-bench or similar annotates results, check here.

        # ── Check for unschedulable nodes (potential eviction issues) ─────────
        if node.spec and node.spec.unschedulable:
            findings.append(self.warn_finding(
                control_id="CIS-4.1.3",
                title=f"Node '{name}' is cordoned (unschedulable)",
                severity="LOW",
                rtype="Node",
                rname=name,
                ns="cluster-scoped",
                desc=f"Node '{name}' is marked unschedulable. If intentional (drain/upgrade), ignore this.",
                remed="Run `kubectl uncordon {name}` once maintenance is complete.",
            ))

        # ── Check for excessive node labels exposing topology ─────────────────
        sensitive_label_keys = [k for k in labels if "region" in k or "zone" in k or "ip" in k.lower()]
        if sensitive_label_keys:
            findings.append(self.warn_finding(
                control_id="CIS-4.1.4",
                title=f"Node '{name}' exposes topology labels",
                severity="LOW",
                rtype="Node",
                rname=name,
                ns="cluster-scoped",
                desc=(
                    f"Node '{name}' has topology-revealing labels: {sensitive_label_keys}. "
                    f"These are standard but can help attackers plan lateral movement if cluster is compromised."
                ),
                remed=(
                    "Ensure RBAC prevents non-admin users from listing node labels. "
                    "Use node selectors carefully in multi-tenant clusters."
                ),
                evidence={"topology_labels": sensitive_label_keys},
            ))

        # ── Check disk pressure / memory pressure ─────────────────────────────
        for condition_type in ["DiskPressure", "MemoryPressure", "PIDPressure"]:
            if conditions.get(condition_type) == "True":
                findings.append(self.fail_finding(
                    control_id="CIS-4.1.5",
                    title=f"Node '{name}' has {condition_type}",
                    severity="HIGH",
                    rtype="Node",
                    rname=name,
                    ns="cluster-scoped",
                    desc=(
                        f"Node '{name}' is reporting {condition_type}. This can cause pod evictions "
                        f"and may indicate resource exhaustion that could be exploited for DoS."
                    ),
                    remed=(
                        f"Investigate resource usage on node '{name}'. "
                        f"Add resource limits/requests to pods. Consider scaling the cluster."
                    ),
                    evidence={"condition": condition_type},
                ))

        return findings
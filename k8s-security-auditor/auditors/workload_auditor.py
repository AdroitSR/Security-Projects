"""
Workload Auditor — General workload hardening checks.
Covers resource limits, liveness/readiness probes, image pull policy,
latest tag usage, and replica count for HA.
"""

import asyncio
import logging
from typing import List

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)


class WorkloadAuditor(BaseAuditor):
    """Workload hardening — Deployments, StatefulSets, DaemonSets, Jobs."""

    FRAMEWORK = "cis_k8s"

    async def run(self) -> List[Finding]:
        findings = []
        for ns in self.namespaces:
            tasks = [
                self._audit_deployments(ns),
                self._audit_statefulsets(ns),
                self._audit_daemonsets(ns),
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, Exception):
                    logger.error("Workload audit failed in %s: %s", ns, r)
                else:
                    findings.extend(r)
        return findings

    # ── Helpers shared by all workload types ──────────────────────────────────

    def _check_pod_template(self, ns: str, wkind: str, wname: str, template) -> List[Finding]:
        findings = []
        containers = template.spec.containers or []

        for c in containers:
            cname = c.name

            # ── Resource limits ──────────────────────────────────────────────
            if not c.resources or not c.resources.limits:
                findings.append(self.fail_finding(
                    control_id="K8S-WL-1",
                    title=f"{wkind} '{wname}' container '{cname}' missing resource limits",
                    severity="MEDIUM",
                    rtype=wkind,
                    rname=wname,
                    ns=ns,
                    desc=(
                        f"Container '{cname}' in {wkind} '{wname}' has no resource limits. "
                        f"Unlimited containers can consume all node resources, causing "
                        f"noisy-neighbour effects or node exhaustion (DoS vector)."
                    ),
                    remed=(
                        "Set resources.limits.cpu and resources.limits.memory. "
                        "Also set resources.requests so the scheduler can make informed decisions."
                    ),
                ))
            else:
                if not c.resources.requests:
                    findings.append(self.warn_finding(
                        control_id="K8S-WL-1",
                        title=f"{wkind} '{wname}' container '{cname}' missing resource requests",
                        severity="LOW",
                        rtype=wkind,
                        rname=wname,
                        ns=ns,
                        desc=f"Container '{cname}' has limits but no requests. The scheduler may over-commit.",
                        remed="Set resources.requests alongside resources.limits.",
                    ))

            # ── Liveness probe ───────────────────────────────────────────────
            if not c.liveness_probe:
                findings.append(self.warn_finding(
                    control_id="K8S-WL-2",
                    title=f"{wkind} '{wname}' container '{cname}' missing livenessProbe",
                    severity="LOW",
                    rtype=wkind,
                    rname=wname,
                    ns=ns,
                    desc=(
                        f"Container '{cname}' has no livenessProbe. "
                        f"Kubernetes cannot automatically restart a deadlocked container."
                    ),
                    remed=(
                        "Add a livenessProbe (httpGet /healthz or tcpSocket). "
                        "Tune initialDelaySeconds to avoid premature restarts."
                    ),
                ))

            # ── Readiness probe ──────────────────────────────────────────────
            if not c.readiness_probe:
                findings.append(self.warn_finding(
                    control_id="K8S-WL-3",
                    title=f"{wkind} '{wname}' container '{cname}' missing readinessProbe",
                    severity="LOW",
                    rtype=wkind,
                    rname=wname,
                    ns=ns,
                    desc=(
                        f"Container '{cname}' has no readinessProbe. "
                        f"Traffic may be sent to pods that are not yet ready to serve requests."
                    ),
                    remed="Add a readinessProbe to prevent traffic being routed to unready pods.",
                ))

            # ── Image tag ────────────────────────────────────────────────────
            image = c.image or ""
            if image.endswith(":latest") or ":" not in image:
                findings.append(self.fail_finding(
                    control_id="K8S-WL-4",
                    title=f"{wkind} '{wname}' container '{cname}' uses 'latest' or untagged image",
                    severity="HIGH",
                    rtype=wkind,
                    rname=wname,
                    ns=ns,
                    desc=(
                        f"Container '{cname}' uses image '{image}'. "
                        f"The 'latest' tag or missing tag means deployments are non-deterministic "
                        f"and may pull a compromised image update."
                    ),
                    remed=(
                        "Pin image to a specific immutable tag (SHA digest preferred): "
                        f"image: {image.split(':')[0]}@sha256:<digest>"
                    ),
                    evidence={"image": image},
                ))

            # ── imagePullPolicy ──────────────────────────────────────────────
            if c.image_pull_policy == "Always" and not (image.endswith(":latest") or ":" not in image):
                findings.append(self.warn_finding(
                    control_id="K8S-WL-5",
                    title=f"{wkind} '{wname}' container '{cname}' has imagePullPolicy: Always with pinned tag",
                    severity="LOW",
                    rtype=wkind,
                    rname=wname,
                    ns=ns,
                    desc=(
                        f"imagePullPolicy: Always causes registry pulls on every pod start, "
                        f"increasing latency and registry load. Acceptable for 'latest' but "
                        f"unnecessary with pinned tags."
                    ),
                    remed="Use imagePullPolicy: IfNotPresent with a pinned/digest image tag.",
                ))

        return findings

    async def _audit_deployments(self, ns: str) -> List[Finding]:
        findings = []
        try:
            deps = await self.k8s_call(
                self.engine.get_client("apps").list_namespaced_deployment, ns
            )
        except Exception as e:
            logger.warning("Cannot list Deployments in %s: %s", ns, e)
            return findings

        for dep in deps.items:
            name = dep.metadata.name
            replicas = dep.spec.replicas or 1
            findings.extend(self._check_pod_template(ns, "Deployment", name, dep.spec.template))

            if replicas < 2:
                findings.append(self.warn_finding(
                    control_id="K8S-WL-6",
                    title=f"Deployment '{name}' in '{ns}' has only {replicas} replica(s)",
                    severity="LOW",
                    rtype="Deployment",
                    rname=name,
                    ns=ns,
                    desc=(
                        f"Deployment '{name}' runs with {replicas} replica(s). "
                        f"Single-replica deployments have no HA and can be disrupted by node failures."
                    ),
                    remed="Set replicas >= 2 for production workloads. Use PodDisruptionBudget to protect HA.",
                    evidence={"replicas": replicas},
                ))

        return findings

    async def _audit_statefulsets(self, ns: str) -> List[Finding]:
        findings = []
        try:
            ss_list = await self.k8s_call(
                self.engine.get_client("apps").list_namespaced_stateful_set, ns
            )
        except Exception as e:
            logger.warning("Cannot list StatefulSets in %s: %s", ns, e)
            return findings

        for ss in ss_list.items:
            findings.extend(self._check_pod_template(ns, "StatefulSet", ss.metadata.name, ss.spec.template))

        return findings

    async def _audit_daemonsets(self, ns: str) -> List[Finding]:
        findings = []
        try:
            ds_list = await self.k8s_call(
                self.engine.get_client("apps").list_namespaced_daemon_set, ns
            )
        except Exception as e:
            logger.warning("Cannot list DaemonSets in %s: %s", ns, e)
            return findings

        for ds in ds_list.items:
            findings.extend(self._check_pod_template(ns, "DaemonSet", ds.metadata.name, ds.spec.template))

        return findings
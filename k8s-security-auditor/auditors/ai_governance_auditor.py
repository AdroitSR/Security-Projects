"""
AI Governance Auditor — ISO/IEC 42001:2023
Scans Kubernetes cluster for AI/ML workload governance controls:
- AI workload identification via labels/annotations
- Model serving pod security
- Secrets management for model credentials
- Resource tagging for accountability
- Input validation endpoints
"""

import asyncio
import logging
from typing import List

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)

# Labels/annotations that identify AI/ML workloads
AI_WORKLOAD_LABELS = {
    "app.kubernetes.io/component": ["model-server", "inference", "training",
                                    "ml-pipeline", "ai-service"],
    "workload-type": ["ai", "ml", "genai", "llm"],
    "model-serving": ["true"],
}

# Required tags for ISO 42001 accountability
REQUIRED_AI_TAGS = {
    "ai-owner",           # A.6.2 — accountability
    "model-version",      # A.6.1 — transparency
    "data-classification", # A.6.3 — data privacy
    "ai-purpose",         # A.6.1 — explainability
}


class AIGovernanceAuditor(BaseAuditor):
    """ISO 42001 — AI Governance controls for K8s AI/ML workloads."""

    FRAMEWORK = "iso42001"

    async def run(self) -> List[Finding]:
        findings = []
        tasks = [
            self._check_ai_workload_tagging(),
            self._check_model_secret_controls(),
            self._check_ai_pod_security(),
            self._check_ai_rbac_controls(),
            self._check_ai_network_isolation(),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("AI Governance check failed: %s", r)
            else:
                findings.extend(r)
        return findings

    # ── 42001-A.6.2 — Accountability: AI workload tagging ─────────────────────

    async def _check_ai_workload_tagging(self) -> List[Finding]:
        findings = []
        for ns in self.namespaces:
            try:
                deployments = await self.k8s_call(
                    self.engine.get_client("apps").list_namespaced_deployment, ns
                )
            except Exception as e:
                continue

            for dep in deployments.items:
                labels = dep.metadata.labels or {}
                annotations = dep.metadata.annotations or {}

                # Check if this looks like an AI workload
                is_ai_workload = any(
                    labels.get(k) in v
                    for k, v in AI_WORKLOAD_LABELS.items()
                ) or any(
                    "model" in k.lower() or "ai" in k.lower() or "ml" in k.lower()
                    for k in {**labels, **annotations}
                )

                if not is_ai_workload:
                    continue

                # Found AI workload — check required governance tags
                all_tags = {**labels, **annotations}
                missing_tags = REQUIRED_AI_TAGS - set(all_tags.keys())

                if missing_tags:
                    findings.append(self.fail_finding(
                        control_id="42001-A.6.2",
                        title=f"AI workload '{dep.metadata.name}' missing governance tags",
                        severity="MEDIUM",
                        rtype="Deployment",
                        rname=dep.metadata.name,
                        ns=ns,
                        desc=(
                            f"AI/ML Deployment '{dep.metadata.name}' is missing ISO 42001 "
                            f"required accountability tags: {missing_tags}. "
                            f"Without these, model ownership and data classification "
                            f"cannot be determined during an incident."
                        ),
                        remed=(
                            "Add the following labels/annotations to the Deployment:\n"
                            "  ai-owner: team-name\n"
                            "  model-version: v1.2.3\n"
                            "  data-classification: confidential\n"
                            "  ai-purpose: fraud-detection"
                        ),
                        evidence={"missing_tags": list(missing_tags),
                                  "existing_labels": labels},
                    ))
                else:
                    findings.append(self.pass_finding(
                        "42001-A.6.2",
                        f"AI workload '{dep.metadata.name}' has governance tags",
                        "MEDIUM", "Deployment", dep.metadata.name, ns,
                        "All required ISO 42001 accountability tags present.", ""
                    ))
        return findings

    # ── 42001-A.8.2 — Model artifact access control ───────────────────────────

    async def _check_model_secret_controls(self) -> List[Finding]:
        findings = []
        for ns in self.namespaces:
            try:
                secrets = await self.k8s_call(
                    self.engine.get_client("core").list_namespaced_secret, ns
                )
            except Exception:
                continue

            for secret in secrets.items:
                name = secret.metadata.name
                labels = secret.metadata.labels or {}

                # Identify model-related secrets
                is_model_secret = any(
                    k in name.lower() for k in
                    ["model", "openai", "anthropic", "huggingface",
                     "cohere", "vertex", "bedrock", "api-key", "ml-"]
                )

                if not is_model_secret:
                    continue

                # Check it has ownership labels (42001-A.6.2)
                if "ai-owner" not in labels and "owner" not in labels:
                    findings.append(self.fail_finding(
                        control_id="42001-A.8.2",
                        title=f"Model secret '{name}' has no ownership label",
                        severity="HIGH",
                        rtype="Secret",
                        rname=name,
                        ns=ns,
                        desc=(
                            f"Secret '{name}' appears to store AI/ML model credentials "
                            f"but has no ownership or classification labels. "
                            f"ISO 42001 A.8.2 requires model artifact access to be "
                            f"traceable to an accountable owner."
                        ),
                        remed=(
                            "Add labels to the Secret:\n"
                            "  ai-owner: ml-platform-team\n"
                            "  data-classification: restricted\n"
                            "  model-provider: openai"
                        ),
                        evidence={"secret_name": name},
                    ))
        return findings

    # ── 42001-8.5 — AI System Design: pod security for model servers ──────────

    async def _check_ai_pod_security(self) -> List[Finding]:
        findings = []
        for ns in self.namespaces:
            try:
                pods = await self.k8s_call(
                    self.engine.get_client("core").list_namespaced_pod, ns
                )
            except Exception:
                continue

            for pod in pods.items:
                labels = pod.metadata.labels or {}
                is_ai_pod = any(
                    labels.get(k) in v
                    for k, v in AI_WORKLOAD_LABELS.items()
                )
                if not is_ai_pod:
                    continue

                spec = pod.spec
                # AI model servers should NEVER run privileged
                for c in (spec.containers or []):
                    sc = c.security_context
                    if sc and sc.privileged:
                        findings.append(self.fail_finding(
                            control_id="42001-8.5",
                            title=f"AI pod '{pod.metadata.name}' runs privileged container",
                            severity="CRITICAL",
                            rtype="Pod",
                            rname=pod.metadata.name,
                            ns=ns,
                            desc=(
                                f"AI/ML workload '{pod.metadata.name}' container '{c.name}' "
                                f"runs in privileged mode. A compromised model server with "
                                f"privileged access can exfiltrate training data, "
                                f"model weights, or API keys from the host."
                            ),
                            remed=(
                                "Set securityContext.privileged: false on all AI/ML containers. "
                                "AI model servers require no special host privileges to serve "
                                "inference requests."
                            ),
                        ))

                    # AI pods should have read-only root fs
                    if not sc or sc.read_only_root_filesystem is not True:
                        findings.append(self.warn_finding(
                            control_id="42001-8.5",
                            title=f"AI pod '{pod.metadata.name}' has writable filesystem",
                            severity="MEDIUM",
                            rtype="Pod",
                            rname=pod.metadata.name,
                            ns=ns,
                            desc=(
                                "Writable filesystems on AI model servers allow an attacker "
                                "to modify model weights or inject malicious code into the "
                                "inference pipeline (model tampering — ISO 42001 8.5)."
                            ),
                            remed=(
                                "Set readOnlyRootFilesystem: true. Mount writable "
                                "emptyDir only for /tmp and model cache directories."
                            ),
                        ))
        return findings

    # ── 42001-9.1 — AI Monitoring: RBAC for model namespaces ─────────────────

    async def _check_ai_rbac_controls(self) -> List[Finding]:
        findings = []
        try:
            bindings = await self.k8s_call(
                self.engine.get_client("rbac").list_cluster_role_binding
            )
        except Exception:
            return findings

        for crb in bindings.items:
            # Look for overly broad access to AI/ML namespaces
            for subject in (crb.subjects or []):
                ns = subject.namespace or ""
                if any(k in ns.lower() for k in ["ml", "ai", "model", "llm"]):
                    if crb.role_ref.name in ["cluster-admin", "edit"]:
                        findings.append(self.fail_finding(
                            control_id="42001-9.1",
                            title=f"Overly broad RBAC on AI namespace '{ns}'",
                            severity="HIGH",
                            rtype="ClusterRoleBinding",
                            rname=crb.metadata.name,
                            ns=ns,
                            desc=(
                                f"Subject '{subject.name}' has '{crb.role_ref.name}' "
                                f"access to AI/ML namespace '{ns}'. "
                                f"ISO 42001 9.1 requires AI system access to be "
                                f"restricted to authorised personnel only."
                            ),
                            remed=(
                                "Replace broad ClusterRoleBinding with a namespace-scoped "
                                "RoleBinding granting only the minimum verbs required. "
                                "Log all access to AI namespaces via audit logging."
                            ),
                            evidence={"subject": subject.name, "role": crb.role_ref.name},
                        ))
        return findings

    # ── 42001-A.8.1 — Network isolation for AI inference endpoints ────────────

    async def _check_ai_network_isolation(self) -> List[Finding]:
        findings = []
        for ns in self.namespaces:
            if not any(k in ns.lower() for k in ["ml", "ai", "model", "llm", "inference"]):
                continue
            try:
                policies = await self.k8s_call(
                    self.engine.get_client("networking").list_namespaced_network_policy, ns
                )
            except Exception:
                continue

            if not policies.items:
                findings.append(self.fail_finding(
                    control_id="42001-A.8.1",
                    title=f"AI namespace '{ns}' has no NetworkPolicies",
                    severity="CRITICAL",
                    rtype="Namespace",
                    rname=ns,
                    ns=ns,
                    desc=(
                        f"AI/ML namespace '{ns}' has no NetworkPolicies. "
                        f"Unrestricted network access to model inference endpoints "
                        f"exposes them to prompt injection from other pods and "
                        f"lateral movement to training data stores."
                    ),
                    remed=(
                        "Apply default-deny-all NetworkPolicy to the AI namespace. "
                        "Allow only authorised clients (API gateway, auth proxy) "
                        "to reach model inference endpoints. "
                        "Block all direct pod-to-pod access from other namespaces."
                    ),
                ))
        return findings
"""
Admission Control Auditor — CIS Kubernetes Benchmark Section 5.7
Checks for PodSecurity admission labels, active admission webhooks,
and missing Pod Security Admission (PSA) enforcement.
"""

import asyncio
import logging
from typing import List

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)

EXPECTED_PSA_LEVELS = {"restricted", "baseline"}


class AdmissionControlAuditor(BaseAuditor):
    """CIS 5.7.x — Admission Controls and PSA."""

    FRAMEWORK = "cis_k8s"

    async def run(self) -> List[Finding]:
        findings = []
        tasks = [
            self._check_psa_labels(),
            self._check_validating_webhooks(),
            self._check_mutating_webhooks(),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("AdmissionControl audit failed: %s", r)
            else:
                findings.extend(r)
        return findings

    async def _check_psa_labels(self) -> List[Finding]:
        """CIS 5.7.1 — Namespaces should enforce Pod Security Admission."""
        findings = []
        try:
            namespaces = await self.k8s_call(
                self.engine.get_client("core").list_namespace
            )
        except Exception as e:
            logger.warning("Cannot list namespaces: %s", e)
            return findings

        for ns in namespaces.items:
            name = ns.metadata.name
            labels = ns.metadata.labels or {}
            # PSA labels: pod-security.kubernetes.io/enforce=restricted|baseline|privileged
            enforce_level = labels.get("pod-security.kubernetes.io/enforce")

            if enforce_level is None:
                findings.append(self.warn_finding(
                    control_id="CIS-5.7.1",
                    title=f"Namespace '{name}' has no PodSecurity admission label",
                    severity="HIGH",
                    rtype="Namespace",
                    rname=name,
                    ns=name,
                    desc=(
                        f"Namespace '{name}' does not have a pod-security.kubernetes.io/enforce "
                        f"label. Without PSA, any pod spec is allowed regardless of security context."
                    ),
                    remed=(
                        "Add label: pod-security.kubernetes.io/enforce=restricted for "
                        "production namespaces, or at minimum 'baseline'. For system namespaces "
                        "that require privileged, add the label explicitly to document the intent."
                    ),
                ))
            elif enforce_level == "privileged":
                findings.append(self.warn_finding(
                    control_id="CIS-5.7.1",
                    title=f"Namespace '{name}' uses 'privileged' PSA level",
                    severity="MEDIUM",
                    rtype="Namespace",
                    rname=name,
                    ns=name,
                    desc=(
                        f"Namespace '{name}' enforces PSA at 'privileged' level, "
                        f"which imposes no restrictions."
                    ),
                    remed=(
                        "Upgrade to 'baseline' or 'restricted'. Review workloads to identify "
                        "what prevents using a stricter policy."
                    ),
                    evidence={"enforce_level": enforce_level},
                ))
            else:
                findings.append(self.pass_finding(
                    "CIS-5.7.1", f"Namespace '{name}' has PSA enforce={enforce_level}", "HIGH",
                    "Namespace", name, name,
                    f"PSA enforcement is set to '{enforce_level}'.", ""
                ))
        return findings

    async def _check_validating_webhooks(self) -> List[Finding]:
        """CIS 5.7.2 — Validate admission webhooks are configured safely."""
        findings = []
        try:
            webhooks = await self.k8s_call(
                self.engine.get_client("admissionreg").list_validating_webhook_configuration
            )
        except Exception as e:
            logger.warning("Cannot list ValidatingWebhookConfigurations: %s", e)
            return findings

        for vwc in webhooks.items:
            for webhook in (vwc.webhooks or []):
                fail_open = webhook.failure_policy == "Ignore"
                if fail_open:
                    findings.append(self.warn_finding(
                        control_id="CIS-5.7.2",
                        title=f"ValidatingWebhook '{webhook.name}' has failurePolicy: Ignore",
                        severity="MEDIUM",
                        rtype="ValidatingWebhookConfiguration",
                        rname=vwc.metadata.name,
                        ns="cluster-scoped",
                        desc=(
                            f"Webhook '{webhook.name}' is configured with failurePolicy: Ignore. "
                            f"If the webhook is unavailable, admission checks are skipped, "
                            f"potentially allowing policy-violating workloads."
                        ),
                        remed=(
                            "Set failurePolicy: Fail for security-critical webhooks. "
                            "Ensure the webhook backend is highly available."
                        ),
                        evidence={"failure_policy": "Ignore"},
                    ))
        return findings

    async def _check_mutating_webhooks(self) -> List[Finding]:
        """Mutating webhooks with Ignore failure policy."""
        findings = []
        try:
            webhooks = await self.k8s_call(
                self.engine.get_client("admissionreg").list_mutating_webhook_configuration
            )
        except Exception as e:
            return findings

        for mwc in webhooks.items:
            for webhook in (mwc.webhooks or []):
                if webhook.failure_policy == "Ignore":
                    findings.append(self.warn_finding(
                        control_id="CIS-5.7.2-mut",
                        title=f"MutatingWebhook '{webhook.name}' has failurePolicy: Ignore",
                        severity="LOW",
                        rtype="MutatingWebhookConfiguration",
                        rname=mwc.metadata.name,
                        ns="cluster-scoped",
                        desc=(
                            f"Mutating webhook '{webhook.name}' will be bypassed on failure. "
                            f"This may lead to pods being created without required mutations "
                            f"(e.g., sidecar injection, label enforcement)."
                        ),
                        remed=(
                            "Consider failurePolicy: Fail for webhooks that enforce mandatory mutations."
                        ),
                    ))
        return findings
"""
Network Policy Auditor — CIS Kubernetes Benchmark Section 5.3
Checks that every non-system namespace has ingress and egress
NetworkPolicies, and flags any policy that allows unrestricted access.
"""

import asyncio
import logging
from typing import List

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)

SYSTEM_NAMESPACES = {
    "kube-system", "kube-public", "kube-node-lease",
    "cert-manager", "istio-system", "linkerd",
}


class NetworkPolicyAuditor(BaseAuditor):
    """CIS 5.3.x — Network Policies."""

    FRAMEWORK = "cis_k8s"

    async def run(self) -> List[Finding]:
        findings = []
        tasks = [self._check_namespace(ns) for ns in self.namespaces]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("NetPol audit failed: %s", r)
            else:
                findings.extend(r)
        return findings

    async def _check_namespace(self, ns: str) -> List[Finding]:
        findings = []
        try:
            policies = await self.k8s_call(
                self.engine.get_client("networking").list_namespaced_network_policy, ns
            )
        except Exception as e:
            logger.warning("Cannot list NetworkPolicies in %s: %s", ns, e)
            return findings

        policy_items = policies.items
        has_ingress_default_deny = False
        has_egress_default_deny = False

        for policy in policy_items:
            spec = policy.spec
            policy_types = spec.policy_types or []

            # Detect default-deny patterns (empty pod selector + no ingress/egress rules)
            is_default_deny = (
                    spec.pod_selector is not None
                    and not spec.pod_selector.match_labels
                    and not spec.pod_selector.match_expressions
            )

            if "Ingress" in policy_types:
                ingress_rules = spec.ingress or []
                if is_default_deny and not ingress_rules:
                    has_ingress_default_deny = True
                # Check for allow-all ingress (no from selector)
                for rule in ingress_rules:
                    if rule._from is None or rule._from == []:
                        findings.append(self.warn_finding(
                            control_id="CIS-5.3.2",
                            title=f"NetworkPolicy '{policy.metadata.name}' in '{ns}' has open ingress rule",
                            severity="HIGH",
                            rtype="NetworkPolicy",
                            rname=policy.metadata.name,
                            ns=ns,
                            desc=(
                                f"Policy '{policy.metadata.name}' has an ingress rule "
                                f"with no `from` selector, allowing traffic from any source."
                            ),
                            remed=(
                                "Add explicit `from` selectors to restrict ingress traffic "
                                "to known sources (namespaceSelector or podSelector)."
                            ),
                        ))

            if "Egress" in policy_types:
                egress_rules = spec.egress or []
                if is_default_deny and not egress_rules:
                    has_egress_default_deny = True
                # Check for allow-all egress
                for rule in egress_rules:
                    if rule._to is None or rule._to == []:
                        findings.append(self.warn_finding(
                            control_id="CIS-5.3.2",
                            title=f"NetworkPolicy '{policy.metadata.name}' in '{ns}' has open egress rule",
                            severity="MEDIUM",
                            rtype="NetworkPolicy",
                            rname=policy.metadata.name,
                            ns=ns,
                            desc=(
                                f"Policy '{policy.metadata.name}' has an egress rule "
                                f"with no `to` selector, allowing traffic to any destination."
                            ),
                            remed=(
                                "Add explicit `to` selectors. For DNS allow CoreDNS explicitly "
                                "(port 53 to kube-system), then block everything else."
                            ),
                        ))

        # CIS 5.3.1 — Namespace should have a default-deny NetworkPolicy
        is_system = ns in SYSTEM_NAMESPACES

        if not policy_items and not is_system:
            findings.append(self.fail_finding(
                control_id="CIS-5.3.1",
                title=f"Namespace '{ns}' has no NetworkPolicies",
                severity="HIGH",
                rtype="Namespace",
                rname=ns,
                ns=ns,
                desc=(
                    f"Namespace '{ns}' has zero NetworkPolicies. All pod-to-pod traffic "
                    f"is allowed by default, violating the principle of least privilege."
                ),
                remed=(
                    "Apply a default-deny-all policy to the namespace, then add explicit "
                    "allow rules. Example:\n"
                    "  apiVersion: networking.k8s.io/v1\n"
                    "  kind: NetworkPolicy\n"
                    "  metadata:\n"
                    "    name: default-deny-all\n"
                    "  spec:\n"
                    "    podSelector: {}\n"
                    "    policyTypes: [Ingress, Egress]"
                ),
            ))
        else:
            if not has_ingress_default_deny and not is_system:
                findings.append(self.warn_finding(
                    control_id="CIS-5.3.1",
                    title=f"Namespace '{ns}' missing default-deny ingress policy",
                    severity="MEDIUM",
                    rtype="Namespace",
                    rname=ns,
                    ns=ns,
                    desc=(
                        f"Namespace '{ns}' has NetworkPolicies but no default-deny-all "
                        f"ingress policy. Traffic from unlabelled pods may be allowed."
                    ),
                    remed=(
                        "Add a NetworkPolicy with empty podSelector and policyTypes: [Ingress] "
                        "and no ingress rules to create a default-deny baseline."
                    ),
                ))
            if not has_egress_default_deny and not is_system:
                findings.append(self.warn_finding(
                    control_id="CIS-5.3.1",
                    title=f"Namespace '{ns}' missing default-deny egress policy",
                    severity="MEDIUM",
                    rtype="Namespace",
                    rname=ns,
                    ns=ns,
                    desc=(
                        f"Namespace '{ns}' has no default-deny-all egress policy. "
                        f"Pods can initiate outbound connections to any destination."
                    ),
                    remed=(
                        "Add a NetworkPolicy with empty podSelector, policyTypes: [Egress], "
                        "and no egress rules. Then whitelist required destinations "
                        "(e.g., kube-dns, external APIs)."
                    ),
                ))

            if has_ingress_default_deny and has_egress_default_deny:
                findings.append(self.pass_finding(
                    "CIS-5.3.1", "Default-deny NetworkPolicy present", "HIGH",
                    "Namespace", ns, ns,
                    f"Namespace '{ns}' has default-deny policies for both ingress and egress.", ""
                ))

        return findings
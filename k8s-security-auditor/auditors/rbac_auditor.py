"""
RBAC Auditor — CIS Kubernetes Benchmark Section 5.1
Checks for overly permissive roles, cluster-admin abuse,
wildcard permissions, and dangerous default service accounts.
"""

import logging
from typing import List

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)

# Dangerous verbs that allow privilege escalation
DANGEROUS_VERBS = {"*", "bind", "escalate", "impersonate"}
SENSITIVE_RESOURCES = {"secrets", "*", "pods/exec", "nodes/proxy"}
SENSITIVE_NON_RESOURCE = {"/api*", "*"}


class RBACauditor(BaseAuditor):
    """CIS 5.1.x — RBAC and Service Account controls."""

    FRAMEWORK = "cis_k8s"

    async def run(self) -> List[Finding]:
        findings = []
        tasks = [
            self._check_cluster_admin_usage(),
            self._check_wildcard_cluster_roles(),
            self._check_secret_access_roles(),
            self._check_pod_creation_roles(),
            self._check_default_sa_automount(),
            self._check_sa_token_automount_by_namespace(),
            self._check_dangerous_role_bindings(),
        ]
        import asyncio
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("RBAC check failed: %s", r)
            else:
                findings.extend(r)
        return findings

    # ── CIS 5.1.1 — Ensure cluster-admin is not overused ──────────────────────

    async def _check_cluster_admin_usage(self) -> List[Finding]:
        findings = []
        bindings = await self.k8s_call(
            self.engine.get_client("rbac").list_cluster_role_binding
        )
        cluster_admin_subjects = []

        for crb in bindings.items:
            if crb.role_ref.name == "cluster-admin":
                for subject in (crb.subjects or []):
                    cluster_admin_subjects.append({
                        "binding": crb.metadata.name,
                        "subject_kind": subject.kind,
                        "subject_name": subject.name,
                        "namespace": subject.namespace or "cluster-scoped",
                    })

        if cluster_admin_subjects:
            # system:masters and system:admin are expected; flag others
            unexpected = [
                s for s in cluster_admin_subjects
                if s["subject_name"] not in {"system:masters", "system:kube-scheduler",
                                             "system:kube-controller-manager"}
            ]
            if unexpected:
                findings.append(self.fail_finding(
                    control_id="CIS-5.1.1",
                    title="cluster-admin role granted to non-system subjects",
                    severity="CRITICAL",
                    rtype="ClusterRoleBinding",
                    rname="cluster-admin bindings",
                    ns="cluster-scoped",
                    desc=(
                        f"The cluster-admin ClusterRole is bound to {len(unexpected)} "
                        f"non-system subject(s). This grants unrestricted access to "
                        f"every API in the cluster."
                    ),
                    remed=(
                        "Review each binding. Replace cluster-admin with a least-privilege "
                        "ClusterRole or namespace-scoped Role. Use `kubectl get clusterrolebindings` "
                        "to enumerate all bindings."
                    ),
                    evidence={"subjects": unexpected},
                ))
            else:
                findings.append(self.pass_finding(
                    "CIS-5.1.1", "cluster-admin bindings", "CRITICAL",
                    "ClusterRoleBinding", "cluster-admin", "cluster-scoped",
                    "cluster-admin is bound only to expected system subjects.", ""
                ))
        return findings

    # ── CIS 5.1.3 — Wildcard verbs in ClusterRoles ────────────────────────────

    async def _check_wildcard_cluster_roles(self) -> List[Finding]:
        findings = []
        roles = await self.k8s_call(
            self.engine.get_client("rbac").list_cluster_role
        )
        for role in roles.items:
            # Skip system built-in roles
            if role.metadata.name.startswith("system:"):
                continue
            offending_rules = []
            for rule in (role.rules or []):
                has_wildcard_verb = "*" in (rule.verbs or [])
                has_wildcard_resource = "*" in (rule.resources or [])
                if has_wildcard_verb or has_wildcard_resource:
                    offending_rules.append({
                        "verbs": rule.verbs,
                        "resources": rule.resources,
                        "api_groups": rule.api_groups,
                    })
            if offending_rules:
                findings.append(self.fail_finding(
                    control_id="CIS-5.1.3",
                    title=f"ClusterRole '{role.metadata.name}' uses wildcard permissions",
                    severity="HIGH",
                    rtype="ClusterRole",
                    rname=role.metadata.name,
                    ns="cluster-scoped",
                    desc=(
                        f"ClusterRole '{role.metadata.name}' contains rules with "
                        f"wildcard verbs or resources, granting overly broad permissions."
                    ),
                    remed=(
                        "Replace wildcards with explicit, minimal permissions. Follow the "
                        "principle of least privilege: grant only the specific verbs and "
                        "resources required."
                    ),
                    evidence={"offending_rules": offending_rules},
                ))
        return findings

    # ── CIS 5.1.2 — Roles that grant access to Secrets ────────────────────────

    async def _check_secret_access_roles(self) -> List[Finding]:
        findings = []
        roles = await self.k8s_call(
            self.engine.get_client("rbac").list_cluster_role
        )
        for role in roles.items:
            if role.metadata.name.startswith("system:"):
                continue
            for rule in (role.rules or []):
                if "secrets" in (rule.resources or []) and any(
                        v in (rule.verbs or []) for v in ["get", "list", "watch", "*"]
                ):
                    findings.append(self.warn_finding(
                        control_id="CIS-5.1.2",
                        title=f"ClusterRole '{role.metadata.name}' can read Secrets",
                        severity="HIGH",
                        rtype="ClusterRole",
                        rname=role.metadata.name,
                        ns="cluster-scoped",
                        desc=(
                            f"'{role.metadata.name}' grants get/list/watch on Secrets. "
                            f"Any subject bound to this role can read all cluster secrets."
                        ),
                        remed=(
                            "Restrict secret access to the minimum required. Use "
                            "namespace-scoped Roles instead of ClusterRoles where possible. "
                            "Consider using external secret stores (Vault, AWS Secrets Manager)."
                        ),
                        evidence={"verbs": rule.verbs, "resources": rule.resources},
                    ))
        return findings

    # ── CIS 5.1.4 — Roles that allow pod/exec or pod creation ─────────────────

    async def _check_pod_creation_roles(self) -> List[Finding]:
        findings = []
        roles = await self.k8s_call(
            self.engine.get_client("rbac").list_cluster_role
        )
        for role in roles.items:
            if role.metadata.name.startswith("system:"):
                continue
            for rule in (role.rules or []):
                resources = rule.resources or []
                verbs = rule.verbs or []
                if "pods/exec" in resources or ("pods" in resources and "create" in verbs):
                    findings.append(self.warn_finding(
                        control_id="CIS-5.1.4",
                        title=f"ClusterRole '{role.metadata.name}' allows pod exec/create",
                        severity="HIGH",
                        rtype="ClusterRole",
                        rname=role.metadata.name,
                        ns="cluster-scoped",
                        desc=(
                            "Ability to create pods or exec into them is equivalent to "
                            "root access on the underlying node in many configurations."
                        ),
                        remed=(
                            "Remove pods/exec from this role unless strictly necessary. "
                            "If pod creation is required, restrict the allowed images and "
                            "namespaces using admission webhooks."
                        ),
                        evidence={"verbs": verbs, "resources": resources},
                    ))
        return findings

    # ── CIS 5.1.5 — default service account should not be active ──────────────

    async def _check_default_sa_automount(self) -> List[Finding]:
        findings = []
        for ns in self.namespaces:
            try:
                sa = await self.k8s_call(
                    self.engine.get_client("core").read_namespaced_service_account,
                    "default", ns
                )
                automount = sa.automount_service_account_token
                # None means "not set" which defaults to True in k8s
                if automount is True or automount is None:
                    findings.append(self.fail_finding(
                        control_id="CIS-5.1.5",
                        title=f"default SA in '{ns}' automounts token",
                        severity="MEDIUM",
                        rtype="ServiceAccount",
                        rname="default",
                        ns=ns,
                        desc=(
                            f"The default ServiceAccount in namespace '{ns}' has "
                            f"automountServiceAccountToken enabled (or unset, which defaults "
                            f"to true). Any pod using this SA gets an API token mounted."
                        ),
                        remed=(
                            "Set automountServiceAccountToken: false on the default SA "
                            "unless pods in this namespace explicitly need API access. "
                            "Use dedicated SAs with minimal permissions per workload."
                        ),
                        evidence={"automount_value": automount},
                    ))
                else:
                    findings.append(self.pass_finding(
                        "CIS-5.1.5", "default SA automount disabled", "MEDIUM",
                        "ServiceAccount", "default", ns,
                        f"default SA in '{ns}' has automountServiceAccountToken: false.", ""
                    ))
            except Exception as e:
                logger.warning("Could not read default SA in %s: %s", ns, e)
        return findings

    # ── CIS 5.1.6 — Service account token automount per namespace ─────────────

    async def _check_sa_token_automount_by_namespace(self) -> List[Finding]:
        findings = []
        for ns in self.namespaces:
            try:
                sas = await self.k8s_call(
                    self.engine.get_client("core").list_namespaced_service_account, ns
                )
                for sa in sas.items:
                    if sa.metadata.name == "default":
                        continue  # covered above
                    if sa.automount_service_account_token is True:
                        findings.append(self.warn_finding(
                            control_id="CIS-5.1.6",
                            title=f"SA '{sa.metadata.name}' in '{ns}' automounts token",
                            severity="LOW",
                            rtype="ServiceAccount",
                            rname=sa.metadata.name,
                            ns=ns,
                            desc=(
                                f"ServiceAccount '{sa.metadata.name}' has "
                                f"automountServiceAccountToken: true."
                            ),
                            remed=(
                                "Set automountServiceAccountToken: false and override "
                                "per-pod only where the token is actually needed."
                            ),
                        ))
            except Exception as e:
                logger.warning("SA list failed for %s: %s", ns, e)
        return findings

    # ── CIS 5.1.1 (ext) — Detect bind/escalate/impersonate verbs ─────────────

    async def _check_dangerous_role_bindings(self) -> List[Finding]:
        findings = []
        cluster_roles = await self.k8s_call(
            self.engine.get_client("rbac").list_cluster_role
        )
        for role in cluster_roles.items:
            if role.metadata.name.startswith("system:"):
                continue
            for rule in (role.rules or []):
                dangerous = DANGEROUS_VERBS.intersection(set(rule.verbs or []))
                if dangerous:
                    findings.append(self.fail_finding(
                        control_id="CIS-5.1.1-ext",
                        title=f"ClusterRole '{role.metadata.name}' has dangerous verbs: {dangerous}",
                        severity="CRITICAL",
                        rtype="ClusterRole",
                        rname=role.metadata.name,
                        ns="cluster-scoped",
                        desc=(
                            f"Verbs {dangerous} in role '{role.metadata.name}' allow "
                            f"privilege escalation: bind (attach roles), escalate (elevate own role), "
                            f"impersonate (act as other users/SAs)."
                        ),
                        remed=(
                            "Remove bind, escalate, and impersonate verbs unless absolutely "
                            "required. These should only appear in tightly controlled operator "
                            "roles with additional audit logging."
                        ),
                        evidence={"dangerous_verbs": list(dangerous), "all_verbs": rule.verbs},
                    ))
        return findings
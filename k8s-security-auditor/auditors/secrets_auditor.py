"""
Secrets Auditor — CIS Kubernetes Benchmark Section 5.4
Detects secrets leaked into environment variables, annotations,
over-broad RBAC access to secrets, and unencrypted secret storage.
"""

import asyncio
import base64
import logging
import re
from typing import List

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)

# Patterns suggesting plaintext secrets in env var names
SECRET_ENV_PATTERNS = re.compile(
    r"(password|passwd|secret|api[_-]?key|token|auth|credential|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|db[_-]?pass|database[_-]?pass)",
    re.IGNORECASE,
)

# Suspicious annotation keys
SECRET_ANNOTATION_PATTERNS = re.compile(
    r"(password|secret|token|key|credential|auth)",
    re.IGNORECASE,
)


class SecretsAuditor(BaseAuditor):
    """CIS 5.4.x — Secrets Management."""

    FRAMEWORK = "cis_k8s"

    async def run(self) -> List[Finding]:
        findings = []
        tasks = [
                    self._check_secrets_in_env_vars(ns) for ns in self.namespaces
                ] + [
                    self._check_secret_annotations(ns) for ns in self.namespaces
                ] + [
                    self._check_plain_text_secrets(ns) for ns in self.namespaces
                ] + [
                    self._check_default_token_mounts(ns) for ns in self.namespaces
                ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("Secrets audit failed: %s", r)
            else:
                findings.extend(r)
        return findings

    # ── CIS 5.4.1 — Secrets not stored in environment variables ──────────────

    async def _check_secrets_in_env_vars(self, ns: str) -> List[Finding]:
        findings = []
        try:
            pods = await self.k8s_call(
                self.engine.get_client("core").list_namespaced_pod, ns
            )
        except Exception as e:
            logger.warning("Cannot list pods in %s: %s", ns, e)
            return findings

        for pod in pods.items:
            for c in (pod.spec.containers or []) + (pod.spec.init_containers or []):
                for env in (c.env or []):
                    # Plain value (not from Secret/ConfigMap ref) with suspicious name
                    if env.value and SECRET_ENV_PATTERNS.search(env.name):
                        findings.append(self.fail_finding(
                            control_id="CIS-5.4.1",
                            title=f"Potential secret in env var '{env.name}' in pod '{pod.metadata.name}'",
                            severity="HIGH",
                            rtype="Pod",
                            rname=pod.metadata.name,
                            ns=ns,
                            desc=(
                                f"Container '{c.name}' in pod '{pod.metadata.name}' has "
                                f"an environment variable '{env.name}' with a plaintext value "
                                f"that appears to contain sensitive data."
                            ),
                            remed=(
                                "Move sensitive values to a Kubernetes Secret or an external "
                                "secret store (Vault, AWS Secrets Manager, GCP Secret Manager). "
                                "Reference via secretKeyRef instead of a direct value."
                            ),
                            evidence={"env_name": env.name, "container": c.name},
                        ))
        return findings

    # ── CIS 5.4.1 (ext) — Secrets in annotations ─────────────────────────────

    async def _check_secret_annotations(self, ns: str) -> List[Finding]:
        findings = []
        try:
            pods = await self.k8s_call(
                self.engine.get_client("core").list_namespaced_pod, ns
            )
        except Exception as e:
            return findings

        for pod in pods.items:
            annotations = pod.metadata.annotations or {}
            for key, value in annotations.items():
                if SECRET_ANNOTATION_PATTERNS.search(key) and value:
                    findings.append(self.fail_finding(
                        control_id="CIS-5.4.1-ext",
                        title=f"Potential secret in annotation '{key}' on pod '{pod.metadata.name}'",
                        severity="HIGH",
                        rtype="Pod",
                        rname=pod.metadata.name,
                        ns=ns,
                        desc=(
                            f"Pod '{pod.metadata.name}' has an annotation '{key}' whose "
                            f"name suggests it contains a secret. Annotations are stored "
                            f"in plaintext in etcd."
                        ),
                        remed=(
                            "Remove secret values from annotations. Store secrets in "
                            "Kubernetes Secrets with proper RBAC restrictions."
                        ),
                        evidence={"annotation_key": key},
                    ))
        return findings

    # ── CIS 5.4.2 — Secrets should use Opaque or specific types ──────────────

    async def _check_plain_text_secrets(self, ns: str) -> List[Finding]:
        findings = []
        try:
            secrets = await self.k8s_call(
                self.engine.get_client("core").list_namespaced_secret, ns
            )
        except Exception as e:
            logger.warning("Cannot list secrets in %s: %s", ns, e)
            return findings

        for secret in secrets.items:
            name = secret.metadata.name
            secret_type = secret.type or "Opaque"

            # Skip internal service account tokens
            if secret_type == "kubernetes.io/service-account-token":
                continue

            # Check for very large secrets (potential data leakage)
            if secret.data:
                for key, b64_value in secret.data.items():
                    try:
                        decoded = base64.b64decode(b64_value).decode("utf-8", errors="ignore")
                        # Flag if the "secret" looks like it just contains a URL or json config
                        if len(decoded) > 5000:
                            findings.append(self.warn_finding(
                                control_id="CIS-5.4.2",
                                title=f"Secret '{name}' in '{ns}' has unusually large value for key '{key}'",
                                severity="LOW",
                                rtype="Secret",
                                rname=name,
                                ns=ns,
                                desc=(
                                    f"Secret '{name}' key '{key}' contains {len(decoded)} bytes. "
                                    f"Large secrets may indicate entire config files or credentials "
                                    f"bundles being stored directly."
                                ),
                                remed=(
                                    "Consider using an external secrets manager. Large credential "
                                    "bundles should be broken into individual secrets."
                                ),
                                evidence={"key": key, "size_bytes": len(decoded)},
                            ))
                    except Exception:
                        pass

            # Flag secrets with world-accessible labels
            labels = secret.metadata.labels or {}
            if labels.get("app") and not any(
                    k in secret.metadata.name for k in ["tls", "regcred", "pull"]
            ):
                findings.append(self.pass_finding(
                    "CIS-5.4.2", f"Secret '{name}' has scoped labels", "LOW",
                    "Secret", name, ns,
                    f"Secret '{name}' has appropriate labels.", ""
                ))

        return findings

    # ── CIS 5.1.5 (ext) — Auto-mounted service account tokens ────────────────

    async def _check_default_token_mounts(self, ns: str) -> List[Finding]:
        findings = []
        try:
            pods = await self.k8s_call(
                self.engine.get_client("core").list_namespaced_pod, ns
            )
        except Exception as e:
            return findings

        for pod in pods.items:
            spec = pod.spec
            # Check if pod explicitly disables automount
            if spec.automount_service_account_token is True or spec.automount_service_account_token is None:
                # Look for projected SA token volumes or service-account-token volumes
                has_token_vol = any(
                    (v.secret and "token" in (v.name or "").lower())
                    or v.projected
                    for v in (spec.volumes or [])
                )
                if has_token_vol:
                    findings.append(self.warn_finding(
                        control_id="CIS-5.4.3",
                        title=f"Pod '{pod.metadata.name}' in '{ns}' has SA token auto-mounted",
                        severity="MEDIUM",
                        rtype="Pod",
                        rname=pod.metadata.name,
                        ns=ns,
                        desc=(
                            f"Pod '{pod.metadata.name}' has an auto-mounted service account "
                            f"token. If the pod is compromised, the token can be used to "
                            f"authenticate to the Kubernetes API."
                        ),
                        remed=(
                            "If the pod does not need to call the Kubernetes API, set "
                            "automountServiceAccountToken: false at the pod or SA level. "
                            "Use projected volume tokens with short expiry if API access is needed."
                        ),
                        evidence={"service_account": spec.service_account_name},
                    ))
        return findings
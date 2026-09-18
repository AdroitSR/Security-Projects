"""
Pod Security Auditor — CIS Kubernetes Benchmark Section 5.2
Checks every running pod spec for dangerous security context settings:
privileged mode, hostPID/hostIPC/hostNetwork, dangerous capabilities,
root user, writable root filesystem, allowPrivilegeEscalation.
"""

import asyncio
import logging
from typing import List, Optional

from auditors.base import BaseAuditor
from engine import Finding

logger = logging.getLogger(__name__)

DANGEROUS_CAPS = {
    "NET_ADMIN", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE",
    "DAC_OVERRIDE", "DAC_READ_SEARCH", "FSETID", "FOWNER",
    "MKNOD", "NET_RAW", "SETGID", "SETUID", "SETFCAP",
    "SETPCAP", "SYS_CHROOT", "SYS_RAWIO", "KILL",
}


class PodSecurityAuditor(BaseAuditor):
    """CIS 5.2.x — Pod Security Contexts."""

    FRAMEWORK = "cis_k8s"

    async def run(self) -> List[Finding]:
        findings = []
        tasks = [self._audit_namespace(ns) for ns in self.namespaces]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("PodSecurity audit failed: %s", r)
            else:
                findings.extend(r)
        return findings

    async def _audit_namespace(self, ns: str) -> List[Finding]:
        findings = []
        try:
            pod_list = await self.k8s_call(
                self.engine.get_client("core").list_namespaced_pod, ns
            )
        except Exception as e:
            logger.warning("Cannot list pods in %s: %s", ns, e)
            return findings

        for pod in pod_list.items:
            pod_name = pod.metadata.name
            spec = pod.spec
            pod_sc = spec.security_context or {}

            findings.extend(self._check_privileged_containers(pod_name, ns, spec))
            findings.extend(self._check_host_namespaces(pod_name, ns, spec))
            findings.extend(self._check_root_user(pod_name, ns, spec, pod_sc))
            findings.extend(self._check_privilege_escalation(pod_name, ns, spec))
            findings.extend(self._check_capabilities(pod_name, ns, spec))
            findings.extend(self._check_writable_root_fs(pod_name, ns, spec))
            findings.extend(self._check_host_path_mounts(pod_name, ns, spec))

        return findings

    # ── CIS 5.2.1 — No privileged containers ──────────────────────────────────

    def _check_privileged_containers(self, pod, ns, spec) -> List[Finding]:
        findings = []
        for c in (spec.containers or []) + (spec.init_containers or []):
            sc = c.security_context
            if sc and sc.privileged:
                findings.append(self.fail_finding(
                    control_id="CIS-5.2.1",
                    title=f"Privileged container '{c.name}' in pod '{pod}'",
                    severity="CRITICAL",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Container '{c.name}' is running in privileged mode. "
                        f"Privileged containers have full host-level access and can "
                        f"escape the container boundary."
                    ),
                    remed=(
                        "Set securityContext.privileged: false. If the workload requires "
                        "elevated permissions, use specific Linux capabilities instead "
                        "(drop ALL, add only what's needed)."
                    ),
                    evidence={"container": c.name, "privileged": True},
                ))
        return findings

    # ── CIS 5.2.2/3/4 — hostPID, hostIPC, hostNetwork ────────────────────────

    def _check_host_namespaces(self, pod, ns, spec) -> List[Finding]:
        findings = []
        checks = [
            ("hostPID", spec.host_pid, "CIS-5.2.2",
             "host PID namespace shared with pod",
             "CRITICAL",
             "Allows the container to see and signal all processes on the host."),
            ("hostIPC", spec.host_ipc, "CIS-5.2.3",
             "host IPC namespace shared with pod",
             "HIGH",
             "Allows the container to access shared memory segments on the host."),
            ("hostNetwork", spec.host_network, "CIS-5.2.4",
             "pod uses host network namespace",
             "HIGH",
             "Allows the pod to listen on host network interfaces and bypass NetworkPolicies."),
        ]
        for field_name, value, cid, title, severity, desc_extra in checks:
            if value:
                findings.append(self.fail_finding(
                    control_id=cid,
                    title=f"Pod '{pod}' has {field_name}: true",
                    severity=severity,
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=f"Pod '{pod}' sets {field_name}: true. {desc_extra}",
                    remed=f"Set {field_name}: false in the pod spec unless required by a system component.",
                    evidence={field_name: True},
                ))
        return findings

    # ── CIS 5.2.6 — Containers must not run as root ───────────────────────────

    def _check_root_user(self, pod, ns, spec, pod_sc) -> List[Finding]:
        findings = []
        pod_run_as_non_root = getattr(pod_sc, "run_as_non_root", None)
        pod_run_as_user = getattr(pod_sc, "run_as_user", None)

        for c in (spec.containers or []):
            sc = c.security_context
            run_as_non_root = (sc and sc.run_as_non_root) or pod_run_as_non_root
            run_as_user = (sc and sc.run_as_user) or pod_run_as_user

            if run_as_non_root is False or run_as_user == 0:
                findings.append(self.fail_finding(
                    control_id="CIS-5.2.6",
                    title=f"Container '{c.name}' in pod '{pod}' runs as root",
                    severity="HIGH",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Container '{c.name}' is configured to run as root (UID 0). "
                        f"If the container is compromised, the attacker has root privileges."
                    ),
                    remed=(
                        "Set securityContext.runAsNonRoot: true and securityContext.runAsUser "
                        "to a non-zero UID (e.g., 1000). Rebuild the container image to run "
                        "as a non-root user."
                    ),
                    evidence={"run_as_non_root": run_as_non_root, "run_as_user": run_as_user},
                ))
            elif run_as_non_root is None and run_as_user is None:
                # Warn — no explicit setting
                findings.append(self.warn_finding(
                    control_id="CIS-5.2.6",
                    title=f"Container '{c.name}' in pod '{pod}' has no runAsUser/runAsNonRoot",
                    severity="MEDIUM",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Container '{c.name}' does not set runAsNonRoot or runAsUser. "
                        f"The effective UID depends on the image ENTRYPOINT."
                    ),
                    remed=(
                        "Explicitly set securityContext.runAsNonRoot: true and runAsUser "
                        "to enforce a non-root execution context."
                    ),
                ))
        return findings

    # ── CIS 5.2.5 — allowPrivilegeEscalation ─────────────────────────────────

    def _check_privilege_escalation(self, pod, ns, spec) -> List[Finding]:
        findings = []
        for c in (spec.containers or []):
            sc = c.security_context
            if sc is None or sc.allow_privilege_escalation is None or sc.allow_privilege_escalation is True:
                findings.append(self.fail_finding(
                    control_id="CIS-5.2.5",
                    title=f"Container '{c.name}' in pod '{pod}' allows privilege escalation",
                    severity="HIGH",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Container '{c.name}' does not set "
                        f"allowPrivilegeEscalation: false, meaning processes inside "
                        f"can gain more privileges than the parent process (e.g. via setuid binaries)."
                    ),
                    remed=(
                        "Set securityContext.allowPrivilegeEscalation: false on every container. "
                        "This prevents privilege escalation via setuid/setgid bits."
                    ),
                    evidence={"allow_privilege_escalation": getattr(sc, "allow_privilege_escalation", "unset")},
                ))
        return findings

    # ── CIS 5.2.7/8/9 — Linux capabilities ───────────────────────────────────

    def _check_capabilities(self, pod, ns, spec) -> List[Finding]:
        findings = []
        for c in (spec.containers or []):
            sc = c.security_context
            if not sc or not sc.capabilities:
                # No capabilities block means defaults (NET_BIND_SERVICE etc.) apply
                findings.append(self.warn_finding(
                    control_id="CIS-5.2.7",
                    title=f"Container '{c.name}' in pod '{pod}' has no capability drop",
                    severity="MEDIUM",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Container '{c.name}' does not drop any Linux capabilities. "
                        f"Default capabilities include NET_BIND_SERVICE which may not be needed."
                    ),
                    remed=(
                        "Add securityContext.capabilities.drop: [ALL] and only add back "
                        "explicitly required capabilities."
                    ),
                ))
                continue

            caps = sc.capabilities
            dropped = set(caps.drop or [])
            added = set(caps.add or [])

            # Check if ALL is dropped (CIS 5.2.7)
            if "ALL" not in dropped:
                findings.append(self.warn_finding(
                    control_id="CIS-5.2.7",
                    title=f"Container '{c.name}' in pod '{pod}' does not drop ALL capabilities",
                    severity="MEDIUM",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=f"Best practice is to drop ALL capabilities then add back only what is needed.",
                    remed="Set capabilities.drop: [ALL] and add only necessary caps.",
                ))

            # Check for dangerous added caps (CIS 5.2.8)
            dangerous_added = DANGEROUS_CAPS.intersection(added)
            if dangerous_added:
                findings.append(self.fail_finding(
                    control_id="CIS-5.2.8",
                    title=f"Container '{c.name}' in pod '{pod}' adds dangerous caps: {dangerous_added}",
                    severity="HIGH",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Container '{c.name}' adds Linux capabilities {dangerous_added} "
                        f"which can be used to escape the container or compromise the node."
                    ),
                    remed=(
                        "Remove dangerous capabilities. Use CAP_NET_BIND_SERVICE only if the "
                        "container needs ports < 1024. Never add SYS_ADMIN or NET_ADMIN "
                        "unless you have an explicit validated requirement."
                    ),
                    evidence={"dangerous_caps_added": list(dangerous_added)},
                ))

            # Check for NET_RAW (CIS 5.2.9)
            if "NET_RAW" in added or "NET_RAW" not in dropped:
                findings.append(self.warn_finding(
                    control_id="CIS-5.2.9",
                    title=f"Container '{c.name}' in pod '{pod}' has NET_RAW capability",
                    severity="MEDIUM",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc="NET_RAW allows ARP poisoning and other network attacks from within the pod.",
                    remed="Add NET_RAW to capabilities.drop list.",
                ))
        return findings

    # ── CIS 5.2.4 (ext) — Read-only root filesystem ───────────────────────────

    def _check_writable_root_fs(self, pod, ns, spec) -> List[Finding]:
        findings = []
        for c in (spec.containers or []):
            sc = c.security_context
            if not sc or sc.read_only_root_filesystem is not True:
                findings.append(self.warn_finding(
                    control_id="CIS-5.2.4-ext",
                    title=f"Container '{c.name}' in pod '{pod}' has writable root filesystem",
                    severity="MEDIUM",
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Container '{c.name}' does not set readOnlyRootFilesystem: true. "
                        f"A writable root filesystem allows persistence of malicious files."
                    ),
                    remed=(
                        "Set securityContext.readOnlyRootFilesystem: true. Mount writable "
                        "emptyDir volumes for paths the app actually needs to write to "
                        "(e.g., /tmp, /var/cache)."
                    ),
                ))
        return findings

    # ── CIS 5.2.3 (ext) — Dangerous hostPath mounts ───────────────────────────

    def _check_host_path_mounts(self, pod, ns, spec) -> List[Finding]:
        findings = []
        SENSITIVE_PATHS = {"/", "/etc", "/var/run/docker.sock", "/proc", "/sys",
                           "/var/run/containerd", "/run/containerd"}
        for vol in (spec.volumes or []):
            if vol.host_path:
                path = vol.host_path.path
                is_sensitive = any(path == p or path.startswith(p + "/") for p in SENSITIVE_PATHS)
                severity = "CRITICAL" if is_sensitive else "HIGH"
                findings.append(self.fail_finding(
                    control_id="CIS-5.2.3-ext",
                    title=f"Pod '{pod}' mounts sensitive hostPath: {path}",
                    severity=severity,
                    rtype="Pod",
                    rname=pod,
                    ns=ns,
                    desc=(
                        f"Pod '{pod}' mounts the host path '{path}'. "
                        f"{'This is a sensitive path that allows full node access.' if is_sensitive else 'hostPath mounts reduce container isolation.'}"
                    ),
                    remed=(
                        "Remove hostPath volume mounts. Use PersistentVolumeClaims or "
                        "ConfigMaps/Secrets instead. If the mount is needed by a DaemonSet "
                        "(e.g. log agent), restrict using readOnly: true."
                    ),
                    evidence={"host_path": path, "volume_name": vol.name},
                ))
        return findings
"""
CIS Kubernetes Benchmark v1.8 — Control Metadata
Maps control IDs to severity, section titles, and descriptions.
"""
from dataclasses import dataclass
from typing import Dict

@dataclass
class CISControl:
    control_id: str
    section: str
    title: str
    description: str
    severity: str
    assessment_type: str

CIS_K8S_CONTROLS: Dict[str, CISControl] = {
    "CIS-5.1.1": CISControl("CIS-5.1.1","5.1","cluster-admin used only where required",
                            "cluster-admin provides wide-ranging powers and should be restricted.","CRITICAL","Automated"),
    "CIS-5.1.2": CISControl("CIS-5.1.2","5.1","Minimize access to Secrets",
                            "Secret access should be restricted to the minimum required set.","HIGH","Automated"),
    "CIS-5.1.3": CISControl("CIS-5.1.3","5.1","Minimize wildcard use in Roles",
                            "Wildcards grant overly broad permissions.","HIGH","Automated"),
    "CIS-5.1.4": CISControl("CIS-5.1.4","5.1","Minimize pod creation/exec access",
                            "Pod creation or exec is equivalent to node-level access.","HIGH","Automated"),
    "CIS-5.1.5": CISControl("CIS-5.1.5","5.1","Default SA token automount disabled",
                            "Default SAs should not auto-mount tokens.","MEDIUM","Automated"),
    "CIS-5.1.6": CISControl("CIS-5.1.6","5.1","SA token automount disabled per SA",
                            "Tokens should only be mounted where needed.","LOW","Automated"),
    "CIS-5.2.1": CISControl("CIS-5.2.1","5.2","Privileged containers restricted",
                            "Privileged containers have full host access.","CRITICAL","Automated"),
    "CIS-5.2.2": CISControl("CIS-5.2.2","5.2","hostPID sharing restricted",
                            "hostPID exposes all host processes to the container.","CRITICAL","Automated"),
    "CIS-5.2.3": CISControl("CIS-5.2.3","5.2","hostIPC sharing restricted",
                            "hostIPC enables shared memory attacks.","HIGH","Automated"),
    "CIS-5.2.4": CISControl("CIS-5.2.4","5.2","hostNetwork sharing restricted",
                            "hostNetwork bypasses pod network isolation.","HIGH","Automated"),
    "CIS-5.2.5": CISControl("CIS-5.2.5","5.2","allowPrivilegeEscalation restricted",
                            "Prevents processes from gaining elevated privileges.","HIGH","Automated"),
    "CIS-5.2.6": CISControl("CIS-5.2.6","5.2","Root containers restricted",
                            "Containers should not run as UID 0.","HIGH","Automated"),
    "CIS-5.2.7": CISControl("CIS-5.2.7","5.2","Capabilities drop ALL enforced",
                            "All capabilities should be dropped then needed ones re-added.","MEDIUM","Automated"),
    "CIS-5.2.8": CISControl("CIS-5.2.8","5.2","Dangerous capabilities restricted",
                            "SYS_ADMIN, NET_ADMIN etc. should never be added.","HIGH","Automated"),
    "CIS-5.2.9": CISControl("CIS-5.2.9","5.2","NET_RAW capability restricted",
                            "NET_RAW enables ARP poisoning and network attacks.","MEDIUM","Automated"),
    "CIS-5.3.1": CISControl("CIS-5.3.1","5.3","NetworkPolicies in all namespaces",
                            "Default-deny NetworkPolicies restrict east-west traffic.","HIGH","Automated"),
    "CIS-5.3.2": CISControl("CIS-5.3.2","5.3","No allow-all NetworkPolicy rules",
                            "Open ingress/egress rules negate isolation.","HIGH","Automated"),
    "CIS-5.4.1": CISControl("CIS-5.4.1","5.4","Secrets not in env vars",
                            "Secrets in plain env vars are visible via kubectl/logs.","HIGH","Automated"),
    "CIS-5.4.2": CISControl("CIS-5.4.2","5.4","Secrets stored as Kubernetes Secrets",
                            "Sensitive data should use the Secret resource type.","MEDIUM","Automated"),
    "CIS-5.7.1": CISControl("CIS-5.7.1","5.7","PSA enforced on namespaces",
                            "PodSecurityAdmission labels enforce baseline/restricted policies.","HIGH","Automated"),
    "CIS-5.7.2": CISControl("CIS-5.7.2","5.7","Admission webhooks fail-closed",
                            "failurePolicy: Fail ensures security checks are not bypassed on webhook errors.","MEDIUM","Automated"),
}

def get_control(control_id: str) -> CISControl:
    """Return control metadata, with a fallback for unknown IDs."""
    return CIS_K8S_CONTROLS.get(control_id, CISControl(
        control_id, "custom", control_id, "Custom check", "MEDIUM", "Automated"
    ))
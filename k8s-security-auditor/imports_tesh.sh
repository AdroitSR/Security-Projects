# Check kubernetes
python3.12 -c "from kubernetes import client, config; print('kubernetes OK')"

# Check all auditor imports work
python3.12 -c "
from engine import Finding, K8sAuditEngine
from auditors.rbac_auditor import RBACauditor
from auditors.pod_security_auditor import PodSecurityAuditor
from auditors.network_policy_auditor import NetworkPolicyAuditor
from auditors.secrets_auditor import SecretsAuditor
from auditors.admission_control_auditor import AdmissionControlAuditor
from auditors.node_auditor import NodeAuditor
from auditors.workload_auditor import WorkloadAuditor
print('All imports OK')
"
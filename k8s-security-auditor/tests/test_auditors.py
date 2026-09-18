"""
Pytest test suite for K8s Security Auditor
Uses unittest.mock to mock kubernetes-client API responses.
Run: pytest tests/ -v
"""

import asyncio
from typing import List
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from engine import Finding, K8sAuditEngine


# ── Helpers ────────────────────────────────────────────────────────────────────

def make_mock_engine():
    """Create a K8sAuditEngine with mocked API clients."""
    engine = MagicMock(spec=K8sAuditEngine)
    engine.get_client = MagicMock()
    return engine


def make_pod(
        name="test-pod",
        namespace="default",
        privileged=False,
        host_pid=False,
        host_network=False,
        host_ipc=False,
        run_as_root=False,
        allow_priv_esc=None,
        image="nginx:1.25",
        caps_drop=None,
        caps_add=None,
        read_only_root_fs=None,
        automount_sa_token=None,
        env_vars=None,
):
    """Build a mock kubernetes Pod object."""
    from unittest.mock import MagicMock

    pod = MagicMock()
    pod.metadata.name = name
    pod.metadata.namespace = namespace
    pod.metadata.annotations = {}
    pod.metadata.labels = {}

    spec = MagicMock()
    spec.host_pid = host_pid
    spec.host_ipc = host_ipc
    spec.host_network = host_network
    spec.automount_service_account_token = automount_sa_token
    spec.service_account_name = "default"
    spec.volumes = []

    pod_sc = MagicMock()
    pod_sc.run_as_non_root = None
    pod_sc.run_as_user = None
    spec.security_context = pod_sc

    container = MagicMock()
    container.name = "app"
    container.image = image

    container_sc = MagicMock()
    container_sc.privileged = privileged
    container_sc.allow_privilege_escalation = allow_priv_esc
    container_sc.read_only_root_filesystem = read_only_root_fs
    container_sc.run_as_non_root = run_as_root is False or None
    container_sc.run_as_user = 0 if run_as_root else 1000

    if caps_drop is not None or caps_add is not None:
        caps = MagicMock()
        caps.drop = caps_drop or []
        caps.add = caps_add or []
        container_sc.capabilities = caps
    else:
        container_sc.capabilities = None

    container.security_context = container_sc

    # Env vars
    env_list = []
    for k, v in (env_vars or {}).items():
        env = MagicMock()
        env.name = k
        env.value = v
        env.value_from = None
        env_list.append(env)
    container.env = env_list

    container.liveness_probe = MagicMock()
    container.readiness_probe = MagicMock()
    container.resources = MagicMock()
    container.resources.limits = {"cpu": "500m", "memory": "256Mi"}
    container.resources.requests = {"cpu": "100m", "memory": "64Mi"}
    container.image_pull_policy = "IfNotPresent"

    spec.containers = [container]
    spec.init_containers = []
    pod.spec = spec
    return pod


def make_crb(name, subjects):
    """Make a mock ClusterRoleBinding."""
    crb = MagicMock()
    crb.metadata.name = name
    crb.role_ref.name = "cluster-admin"
    mock_subjects = []
    for subj in subjects:
        s = MagicMock()
        s.kind = subj.get("kind", "User")
        s.name = subj.get("name", "unknown")
        s.namespace = subj.get("namespace")
        mock_subjects.append(s)
    crb.subjects = mock_subjects
    return crb


# ── RBAC Tests ─────────────────────────────────────────────────────────────────

class TestRBACAuditor:

    @pytest.fixture
    def engine(self):
        return make_mock_engine()

    @pytest.mark.asyncio
    async def test_cluster_admin_non_system_subject_fails(self, engine):
        from auditors.rbac_auditor import RBACauditor

        # Non-system user bound to cluster-admin
        crb = make_crb("developer-admin", [{"kind": "User", "name": "john@example.com"}])
        mock_rbac = MagicMock()
        mock_rbac.list_cluster_role_binding.return_value = MagicMock(items=[crb])
        mock_rbac.list_cluster_role.return_value = MagicMock(items=[])
        engine.get_client.return_value = mock_rbac
        engine.namespaces = ["default"]

        auditor = RBACauditor(engine=engine, namespaces=["default"])
        findings = await auditor._check_cluster_admin_usage()

        fails = [f for f in findings if f.status == "FAIL"]
        assert len(fails) >= 1
        assert fails[0].control_id == "CIS-5.1.1"
        assert fails[0].severity == "CRITICAL"

    @pytest.mark.asyncio
    async def test_cluster_admin_system_only_passes(self, engine):
        from auditors.rbac_auditor import RBACauditor

        crb = make_crb("system-admin", [{"name": "system:masters"}])
        mock_rbac = MagicMock()
        mock_rbac.list_cluster_role_binding.return_value = MagicMock(items=[crb])
        mock_rbac.list_cluster_role.return_value = MagicMock(items=[])
        engine.get_client.return_value = mock_rbac
        engine.namespaces = ["default"]

        auditor = RBACauditor(engine=engine, namespaces=["default"])
        findings = await auditor._check_cluster_admin_usage()

        fails = [f for f in findings if f.status == "FAIL"]
        assert len(fails) == 0

    @pytest.mark.asyncio
    async def test_wildcard_role_detected(self, engine):
        from auditors.rbac_auditor import RBACauditor

        role = MagicMock()
        role.metadata.name = "super-role"
        rule = MagicMock()
        rule.verbs = ["*"]
        rule.resources = ["pods"]
        rule.api_groups = [""]
        role.rules = [rule]

        mock_rbac = MagicMock()
        mock_rbac.list_cluster_role.return_value = MagicMock(items=[role])
        mock_rbac.list_cluster_role_binding.return_value = MagicMock(items=[])
        engine.get_client.return_value = mock_rbac
        engine.namespaces = ["default"]

        auditor = RBACauditor(engine=engine, namespaces=["default"])
        findings = await auditor._check_wildcard_cluster_roles()

        assert any(f.control_id == "CIS-5.1.3" and f.status == "FAIL" for f in findings)

    @pytest.mark.asyncio
    async def test_dangerous_verbs_detected(self, engine):
        from auditors.rbac_auditor import RBACauditor

        role = MagicMock()
        role.metadata.name = "escalate-role"
        rule = MagicMock()
        rule.verbs = ["escalate", "bind"]
        rule.resources = ["clusterroles"]
        rule.api_groups = ["rbac.authorization.k8s.io"]
        role.rules = [rule]

        mock_rbac = MagicMock()
        mock_rbac.list_cluster_role.return_value = MagicMock(items=[role])
        engine.get_client.return_value = mock_rbac
        engine.namespaces = ["default"]

        auditor = RBACauditor(engine=engine, namespaces=["default"])
        findings = await auditor._check_dangerous_role_bindings()

        criticals = [f for f in findings if f.severity == "CRITICAL"]
        assert len(criticals) >= 1


# ── Pod Security Tests ─────────────────────────────────────────────────────────

class TestPodSecurityAuditor:

    @pytest.fixture
    def engine(self):
        return make_mock_engine()

    @pytest.mark.asyncio
    async def test_privileged_container_fails(self, engine):
        from auditors.pod_security_auditor import PodSecurityAuditor

        pod = make_pod(privileged=True)
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value = MagicMock(items=[pod])
        engine.get_client.return_value = mock_core

        auditor = PodSecurityAuditor(engine=engine, namespaces=["default"])
        findings = await auditor._audit_namespace("default")

        assert any(f.control_id == "CIS-5.2.1" and f.status == "FAIL" for f in findings)

    @pytest.mark.asyncio
    async def test_host_pid_fails(self, engine):
        from auditors.pod_security_auditor import PodSecurityAuditor

        pod = make_pod(host_pid=True)
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value = MagicMock(items=[pod])
        engine.get_client.return_value = mock_core

        auditor = PodSecurityAuditor(engine=engine, namespaces=["default"])
        findings = await auditor._audit_namespace("default")

        assert any(f.control_id == "CIS-5.2.2" and f.status == "FAIL" for f in findings)

    @pytest.mark.asyncio
    async def test_privilege_escalation_not_set_fails(self, engine):
        from auditors.pod_security_auditor import PodSecurityAuditor

        pod = make_pod(allow_priv_esc=None)  # unset = defaults to allowed
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value = MagicMock(items=[pod])
        engine.get_client.return_value = mock_core

        auditor = PodSecurityAuditor(engine=engine, namespaces=["default"])
        findings = await auditor._audit_namespace("default")

        assert any(f.control_id == "CIS-5.2.5" and f.status == "FAIL" for f in findings)

    @pytest.mark.asyncio
    async def test_latest_image_tag_fails(self, engine):
        from auditors.workload_auditor import WorkloadAuditor

        dep = MagicMock()
        dep.metadata.name = "my-app"
        pod_template = MagicMock()
        container = MagicMock()
        container.name = "app"
        container.image = "nginx:latest"
        container.liveness_probe = MagicMock()
        container.readiness_probe = MagicMock()
        container.resources = MagicMock()
        container.resources.limits = {"cpu": "100m"}
        container.resources.requests = {"cpu": "50m"}
        container.image_pull_policy = "IfNotPresent"
        container.security_context = None
        pod_template.spec.containers = [container]
        dep.spec.template = pod_template
        dep.spec.replicas = 2

        mock_apps = MagicMock()
        mock_apps.list_namespaced_deployment.return_value = MagicMock(items=[dep])
        mock_apps.list_namespaced_stateful_set.return_value = MagicMock(items=[])
        mock_apps.list_namespaced_daemon_set.return_value = MagicMock(items=[])
        engine.get_client.return_value = mock_apps
        engine.namespaces = ["default"]

        auditor = WorkloadAuditor(engine=engine, namespaces=["default"])
        findings = await auditor._audit_deployments("default")

        assert any(f.control_id == "K8S-WL-4" and f.status == "FAIL" for f in findings)


# ── Network Policy Tests ───────────────────────────────────────────────────────

class TestNetworkPolicyAuditor:

    @pytest.fixture
    def engine(self):
        return make_mock_engine()

    @pytest.mark.asyncio
    async def test_no_network_policy_fails(self, engine):
        from auditors.network_policy_auditor import NetworkPolicyAuditor

        mock_net = MagicMock()
        mock_net.list_namespaced_network_policy.return_value = MagicMock(items=[])
        engine.get_client.return_value = mock_net

        auditor = NetworkPolicyAuditor(engine=engine, namespaces=["production"])
        findings = await auditor._check_namespace("production")

        assert any(f.control_id == "CIS-5.3.1" and f.status == "FAIL" for f in findings)

    @pytest.mark.asyncio
    async def test_system_namespace_no_netpol_is_ok(self, engine):
        from auditors.network_policy_auditor import NetworkPolicyAuditor

        mock_net = MagicMock()
        mock_net.list_namespaced_network_policy.return_value = MagicMock(items=[])
        engine.get_client.return_value = mock_net

        auditor = NetworkPolicyAuditor(engine=engine, namespaces=["kube-system"])
        findings = await auditor._check_namespace("kube-system")

        # kube-system is excluded from this check
        fails = [f for f in findings if f.status == "FAIL" and f.control_id == "CIS-5.3.1"]
        assert len(fails) == 0


# ── Secrets Tests ──────────────────────────────────────────────────────────────

class TestSecretsAuditor:

    @pytest.fixture
    def engine(self):
        return make_mock_engine()

    @pytest.mark.asyncio
    async def test_secret_in_env_var_detected(self, engine):
        from auditors.secrets_auditor import SecretsAuditor

        pod = make_pod(env_vars={"DATABASE_PASSWORD": "supersecret123", "PORT": "8080"})
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value = MagicMock(items=[pod])
        engine.get_client.return_value = mock_core

        auditor = SecretsAuditor(engine=engine, namespaces=["default"])
        findings = await auditor._check_secrets_in_env_vars("default")

        assert any(f.control_id == "CIS-5.4.1" and f.status == "FAIL" for f in findings)
        assert any("DATABASE_PASSWORD" in f.evidence.get("env_name", "") for f in findings if f.status == "FAIL")

    @pytest.mark.asyncio
    async def test_non_secret_env_var_passes(self, engine):
        from auditors.secrets_auditor import SecretsAuditor

        pod = make_pod(env_vars={"PORT": "8080", "LOG_LEVEL": "info"})
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value = MagicMock(items=[pod])
        engine.get_client.return_value = mock_core

        auditor = SecretsAuditor(engine=engine, namespaces=["default"])
        findings = await auditor._check_secrets_in_env_vars("default")

        fails = [f for f in findings if f.status == "FAIL"]
        assert len(fails) == 0


# ── Finding dataclass tests ────────────────────────────────────────────────────

class TestFindingDataclass:

    def test_finding_to_dict_has_all_keys(self):
        f = Finding(
            control_id="CIS-5.1.1",
            title="Test finding",
            severity="CRITICAL",
            status="FAIL",
            resource_type="ClusterRoleBinding",
            resource_name="test-crb",
            namespace="cluster-scoped",
            description="Test description",
            remediation="Test remediation",
            framework="cis_k8s",
            evidence={"key": "value"},
        )
        d = f.to_dict()
        assert d["control_id"] == "CIS-5.1.1"
        assert d["status"] == "FAIL"
        assert d["evidence"] == {"key": "value"}
        assert "timestamp" in d
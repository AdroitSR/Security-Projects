"""A deliberately imperfect fixture tenant.

The data below models the shape of the ZIA / ZPA / ZCC configuration APIs
and is seeded with a realistic mix of good and bad settings, so a scan
against it exercises every control branch and produces a report worth
looking at. Nothing here is a real tenant, a real key, or real traffic.

Tweak ``TENANT`` (or pass your own dict to :func:`mock_transport`) to
rehearse a specific finding before you have live credentials.
"""

from __future__ import annotations

from typing import Any

# --------------------------------------------------------------------------
# ZIA
# --------------------------------------------------------------------------

ZIA_SSL_SETTINGS: dict[str, Any] = {
    # FAIL: inspection is on, but a broad bypass list guts it.
    "enableSSLScan": True,
    "enableFullSSLScan": False,
    "blockUndecryptTraffic": True,
    "minTLSVersion": "TLS_1_2",
    "blockSslTrafficWithNoSniEnabled": True,
    "sslInspectionExemptions": [
        {"id": 1, "category": "FINANCE", "reason": "regulatory"},
        {"id": 2, "category": "HEALTH", "reason": "regulatory"},
        {"id": 3, "url": "*.example-cdn.net", "reason": "app breakage"},
        {"id": 4, "url": "*", "reason": "temporary - migration 2023"},
    ],
}

ZIA_ADVANCED_SETTINGS: dict[str, Any] = {
    "enableDnsResolutionOnTransparentProxy": True,
    "enableEvaluatePolicyOnGlobalSSLBypass": False,
    "enableOffice365": True,
    "blockNonHttpOnHttpPortEnabled": True,
    "logInternalIp": True,
    "enableNonHttpOnHttpsPort": False,
}

ZIA_URL_FILTERING_RULES: list[dict[str, Any]] = [
    {
        "id": 101,
        "name": "Block known-malicious categories",
        "state": "ENABLED",
        "order": 1,
        "action": "BLOCK",
        "protocols": ["ANY_RULE"],
        "urlCategories": [
            "OTHER_SECURITY",
            "SPYWARE_OR_ADWARE",
            "PHISHING",
            "MALICIOUS_CONTENT",
            "BOTNET",
            "MALICIOUS_SITES",
        ],
        "requestMethods": [],
        "userAgentTypes": [],
    },
    {
        "id": 102,
        "name": "Allow all - helpdesk temp exception",
        "state": "ENABLED",
        "order": 2,
        "action": "ALLOW",
        "protocols": ["ANY_RULE"],
        "urlCategories": ["ANY"],
        "users": [{"id": 9001, "name": "contractor-pool"}],
        "requestMethods": [],
    },
    {
        "id": 103,
        "name": "Block anonymizers and proxy avoidance",
        "state": "ENABLED",
        "order": 3,
        "action": "BLOCK",
        "protocols": ["ANY_RULE"],
        "urlCategories": ["ANONYMIZER", "PROXY_AVOIDANCE"],
    },
    {
        "id": 104,
        "name": "Block file sharing",
        "state": "ENABLED",
        "order": 4,
        "action": "BLOCK",
        "protocols": ["ANY_RULE"],
        "urlCategories": ["SHAREWARE_DOWNLOAD", "P2P_COMMUNICATION"],
    },
]

ZIA_FIREWALL_RULES: list[dict[str, Any]] = [
    {
        "id": 201,
        "name": "Default allow outbound",
        "state": "ENABLED",
        "order": 1,
        "action": "ALLOW",
        "srcIpGroups": [],
        "destIpGroups": [],
        "destAddresses": [],
        "nwServices": [{"id": 0, "name": "ANY"}],
        "enableFullLogging": True,
    },
    {
        "id": 202,
        "name": "Block outbound SMB",
        "state": "ENABLED",
        "order": 2,
        "action": "BLOCK",
        "nwServices": [{"id": 5, "name": "SMB"}],
        "enableFullLogging": True,
    },
    {
        "id": 203,
        "name": "Allow DNS to external resolvers",
        "state": "ENABLED",
        "order": 3,
        "action": "ALLOW",
        "nwServices": [{"id": 12, "name": "DNS"}],
        "destAddresses": ["0.0.0.0/0"],
        "enableFullLogging": True,
    },
]

ZIA_SANDBOX_SETTINGS: dict[str, Any] = {
    # FAIL: quarantine disabled means first-seen malware is delivered.
    "fileTypeCategories": ["EXECUTABLES", "ARCHIVES"],
    "firstTimeEnable": True,
    "firstTimeOperation": "ALLOW_SCAN",  # should be QUARANTINE
    "enableQuarantine": False,
    "aiInstantVerdict": False,
}

ZIA_ATP_SETTINGS: dict[str, Any] = {
    "riskTolerance": 35,
    "cmdCtlServerBlocked": True,
    "cmdCtlTrafficBlocked": True,
    "malwareSitesBlocked": True,
    "activeXBlocked": False,
    "browserExploitsBlocked": True,
    "fileFormatVunerabilitesBlocked": True,
    "knownPhishingSitesBlocked": True,
    "suspectedPhishingSitesBlocked": True,
    "cryptoMiningBlocked": True,
    "adwareBlocked": True,
    "dnsOverHttpsBlocked": True,
    "webspamBlocked": True,
}

ZIA_MALWARE_SETTINGS: dict[str, Any] = {
    "virusBlocked": True,
    "unwantedApplicationsBlocked": True,
    "trojanBlocked": True,
    "wormBlocked": True,
    "adwareBlocked": True,
    "ransomwareBlocked": True,
    "remoteAccessToolBlocked": True,
    "scanExecutables": True,
    "inspectInbound": True,
    "inspectOutbound": True,
}

ZIA_DLP_RULES: list[dict[str, Any]] = [
    {
        "id": 301,
        "name": "PCI - card numbers outbound",
        "state": "ENABLED",
        "action": "BLOCK",
        "severity": "RULE_SEVERITY_HIGH",
        "dlpEngines": [{"id": 1, "name": "PCI"}],
        "auditor": {"id": 77, "name": "dlp-auditor@example.com"},
        "zscalerIncidentReceiver": True,
        "withoutContentInspection": False,
    },
    {
        "id": 302,
        "name": "PHI monitor only",
        "state": "ENABLED",
        "action": "ALLOW",  # WARN: PHI egress observed but not blocked
        "severity": "RULE_SEVERITY_MEDIUM",
        "dlpEngines": [{"id": 2, "name": "HIPAA"}],
        "auditor": None,
        "zscalerIncidentReceiver": False,
        "withoutContentInspection": False,
    },
]

ZIA_ADMIN_USERS: list[dict[str, Any]] = [
    {
        "id": 401,
        "loginName": "superadmin@example.com",
        "userName": "Break Glass Admin",
        "role": {"id": 1, "name": "Super Admin"},
        "adminScopeType": "ORGANIZATION",
        "isPasswordLoginAllowed": True,
        "isSecurityReportCommEnabled": True,
        "disabled": False,
        "isAuditor": False,
        "lastLoginTime": 1755043200000,
    },
    {
        "id": 402,
        "loginName": "soc-lead@example.com",
        "userName": "SOC Lead",
        "role": {"id": 2, "name": "Security Analyst"},
        "adminScopeType": "ORGANIZATION",
        "isPasswordLoginAllowed": False,
        "disabled": False,
        "isAuditor": False,
        "lastLoginTime": 1757548800000,
    },
    {
        "id": 403,
        "loginName": "contractor-admin@example.com",
        "userName": "Contractor (offboarded 2024)",
        "role": {"id": 1, "name": "Super Admin"},
        "adminScopeType": "ORGANIZATION",
        "isPasswordLoginAllowed": True,
        "disabled": False,
        "isAuditor": False,
        "lastLoginTime": 1700000000000,
    },
    {
        "id": 404,
        "loginName": "readonly-audit@example.com",
        "userName": "External Auditor",
        "role": {"id": 5, "name": "Auditor"},
        "adminScopeType": "ORGANIZATION",
        "isPasswordLoginAllowed": True,
        "disabled": False,
        "isAuditor": True,
        "lastLoginTime": 1754000000000,
    },
]

ZIA_AUTH_SETTINGS: dict[str, Any] = {
    "authFrequency": "DAILY_COOKIE",
    "authCustomFrequency": 1,
    "passwordStrength": "MEDIUM",
    "passwordExpiry": "NEVER",
    "kerberosEnabled": False,
    "directoryEnabled": True,
    "autoProvision": True,
    "samlEnabled": True,
    "scimEnabled": True,
    "oneTimeAuth": "OTP_DISABLED",
}

ZIA_AUDIT_SETTINGS: dict[str, Any] = {
    "nssServerEnabled": True,
    "auditLogRetentionDays": 30,
    "sessionTimeoutMinutes": 60,
    "loginSessionsLimit": 10,
}

# --------------------------------------------------------------------------
# ZPA
# --------------------------------------------------------------------------

ZPA_APP_SEGMENTS: list[dict[str, Any]] = [
    {
        "id": "501",
        "name": "HR Self-Service",
        "enabled": True,
        "domainNames": ["hr.internal.example.com"],
        "tcpPortRanges": ["443", "443"],
        "doubleEncrypt": False,
        "bypassType": "NEVER",
        "healthReporting": "ON_ACCESS",
        "isCnameEnabled": True,
        "segmentGroupName": "Corp Apps",
    },
    {
        "id": "502",
        "name": "Datacenter Wildcard",
        "enabled": True,
        # FAIL: wildcard segment + full port range = flat network over ZPA
        "domainNames": ["*.dc.internal.example.com"],
        "tcpPortRanges": ["1", "65535"],
        "doubleEncrypt": False,
        "bypassType": "NEVER",
        "healthReporting": "NONE",
        "segmentGroupName": "Infrastructure",
    },
    {
        "id": "503",
        "name": "Finance ERP",
        "enabled": True,
        "domainNames": ["erp.internal.example.com"],
        "tcpPortRanges": ["8443", "8443"],
        "doubleEncrypt": True,
        "bypassType": "NEVER",
        "healthReporting": "ON_ACCESS",
        "segmentGroupName": "Finance",
    },
    {
        "id": "504",
        "name": "Legacy RDP Jump Hosts",
        "enabled": True,
        "domainNames": ["jump01.internal.example.com", "jump02.internal.example.com"],
        "tcpPortRanges": ["3389", "3389"],
        "doubleEncrypt": False,
        "bypassType": "ALWAYS",  # FAIL: bypasses the ZPA data path entirely
        "healthReporting": "NONE",
        "segmentGroupName": "Infrastructure",
    },
]

ZPA_ACCESS_POLICY: dict[str, Any] = {
    "id": "600",
    "name": "Global_Policy_Set",
    "policyType": "1",
    "rules": [
        {
            "id": "601",
            "name": "Allow corp users to Corp Apps",
            "action": "ALLOW",
            "operator": "AND",
            "ruleOrder": "1",
            "conditions": [
                {
                    "operator": "OR",
                    "operands": [
                        {"objectType": "APP_GROUP", "lhs": "id", "rhs": "Corp Apps"}
                    ],
                },
                {
                    "operator": "OR",
                    "operands": [
                        {"objectType": "SCIM_GROUP", "lhs": "idp", "rhs": "Employees"}
                    ],
                },
                {
                    "operator": "OR",
                    "operands": [
                        {"objectType": "POSTURE", "lhs": "posture-uid-1", "rhs": "true"}
                    ],
                },
            ],
        },
        {
            "id": "602",
            "name": "Allow all to Infrastructure",
            "action": "ALLOW",
            "operator": "AND",
            "ruleOrder": "2",
            # FAIL: no SCIM group, no posture check on an infra segment group
            "conditions": [
                {
                    "operator": "OR",
                    "operands": [
                        {
                            "objectType": "APP_GROUP",
                            "lhs": "id",
                            "rhs": "Infrastructure",
                        }
                    ],
                }
            ],
        },
        {
            "id": "603",
            "name": "Contractors to Finance ERP",
            "action": "ALLOW",
            "operator": "AND",
            "ruleOrder": "3",
            "conditions": [
                {
                    "operator": "OR",
                    "operands": [
                        {"objectType": "APP_GROUP", "lhs": "id", "rhs": "Finance"}
                    ],
                },
                {
                    "operator": "OR",
                    "operands": [
                        {"objectType": "SCIM_GROUP", "lhs": "idp", "rhs": "Contractors"}
                    ],
                },
            ],
        },
    ],
}

ZPA_TIMEOUT_POLICY: dict[str, Any] = {
    "id": "610",
    "name": "Timeout_Policy_Set",
    "policyType": "2",
    "rules": [
        {
            "id": "611",
            "name": "Default timeout",
            "action": "RE_AUTH",
            "reauthIdleTimeout": "-1",  # FAIL: never re-authenticate on idle
            "reauthTimeout": "2592000",  # 30 days
            "ruleOrder": "1",
        }
    ],
}

ZPA_IDP_CONTROLLERS: list[dict[str, Any]] = [
    {
        "id": "701",
        "name": "Okta-Corp",
        "enabled": True,
        "ssoType": ["USER", "ADMIN"],
        "scimEnabled": True,
        "adminSpSigningCertId": "cert-1",
        "userSpSigningCertId": "cert-2",
        "autoProvision": "1",
        "forceAuth": False,  # WARN: no forced re-auth at IdP
        "signSamlRequest": "1",
    },
    {
        "id": "702",
        "name": "Legacy-ADFS",
        "enabled": True,
        "ssoType": ["USER"],
        "scimEnabled": False,  # FAIL: no SCIM = no automated deprovisioning
        "autoProvision": "0",
        "forceAuth": False,
        "signSamlRequest": "0",
    },
]

ZPA_POSTURE_PROFILES: list[dict[str, Any]] = [
    {
        "id": "posture-uid-1",
        "name": "Corp Managed - Disk Encryption",
        "postureType": "DISK_ENCRYPTION",
        "posture_udid": "posture-uid-1",
    },
    {
        "id": "posture-uid-2",
        "name": "Corp Managed - Client Certificate",
        "postureType": "CLIENT_CERTIFICATE",
        "posture_udid": "posture-uid-2",
    },
]

ZPA_CONNECTOR_GROUPS: list[dict[str, Any]] = [
    {
        "id": "801",
        "name": "US-East Connectors",
        "enabled": True,
        "connectors": [
            {"id": "8011", "name": "ac-use1-a", "enabled": True, "upgradeStatus": "COMPLETE"},
            {"id": "8012", "name": "ac-use1-b", "enabled": True, "upgradeStatus": "COMPLETE"},
        ],
        "overrideVersionProfile": False,
        "versionProfileName": "Default",
        "dnsQueryType": "IPV4_IPV6",
    },
    {
        "id": "802",
        "name": "EU-West Connectors",
        "enabled": True,
        "connectors": [
            {"id": "8021", "name": "ac-euw1-a", "enabled": True, "upgradeStatus": "COMPLETE"},
            {"id": "8022", "name": "ac-euw1-b", "enabled": True, "upgradeStatus": "COMPLETE"},
        ],
        "overrideVersionProfile": False,
        "versionProfileName": "Default",
        "dnsQueryType": "IPV4",
    },
]

# --------------------------------------------------------------------------
# ZCC (Client Connector)
# --------------------------------------------------------------------------

ZCC_APP_PROFILES: list[dict[str, Any]] = [
    {
        "id": "901",
        "name": "Windows Corp Profile",
        "active": "1",
        "deviceType": "3",
        "enableZia": True,
        "enableZpa": True,
        "logoutPassword": "SET",
        "disablePassword": "",  # FAIL: users can disable the connector
        "uninstallPassword": "SET",
        "strictEnforcement": False,
        "enableAntiTampering": False,
        "tunnelVersion": "Z_TUNNEL_2_0",
        "forwardingProfileId": "950",
    },
    {
        "id": "902",
        "name": "macOS Corp Profile",
        "active": "1",
        "deviceType": "2",
        "enableZia": True,
        "enableZpa": True,
        "logoutPassword": "SET",
        "disablePassword": "SET",
        "uninstallPassword": "SET",
        "strictEnforcement": True,
        "enableAntiTampering": True,
        "tunnelVersion": "Z_TUNNEL_2_0",
        "forwardingProfileId": "951",
    },
]

ZCC_FORWARDING_PROFILES: list[dict[str, Any]] = [
    {
        "id": "950",
        "name": "Default Forwarding",
        "conditionType": 0,
        "tunnelDriverType": "Z_TUNNEL_2_0",
        "onTrustedNetwork": "NONE",  # FAIL: traffic bypasses Zscaler on "trusted" nets
        "offTrustedNetwork": "TUNNEL",
        "enableLwfDriver": "1",
    },
    {
        "id": "951",
        "name": "Strict Forwarding",
        "conditionType": 0,
        "tunnelDriverType": "Z_TUNNEL_2_0",
        "onTrustedNetwork": "TUNNEL",
        "offTrustedNetwork": "TUNNEL",
        "enableLwfDriver": "1",
    },
]

ZCC_DEVICES: list[dict[str, Any]] = [
    {
        "udid": "dev-001",
        "user": "alice@example.com",
        "osVersion": "Windows 11 23H2",
        "agentVersion": "4.4.0.220",
        "registrationState": "REGISTERED",
        "policyName": "Windows Corp Profile",
    },
    {
        "udid": "dev-002",
        "user": "bob@example.com",
        "osVersion": "macOS 14.5",
        "agentVersion": "4.4.0.220",
        "registrationState": "REGISTERED",
        "policyName": "macOS Corp Profile",
    },
    {
        "udid": "dev-003",
        "user": "contractor@example.com",
        "osVersion": "Windows 10 21H2",
        "agentVersion": "3.9.0.101",  # very stale agent
        "registrationState": "REMOVAL_PENDING",
        "policyName": "Windows Corp Profile",
    },
]

# --------------------------------------------------------------------------
# Routing table consumed by the mock transport.
# --------------------------------------------------------------------------

TENANT: dict[str, Any] = {
    # ZIA
    "/zia/sslSettings": ZIA_SSL_SETTINGS,
    "/zia/advancedSettings": ZIA_ADVANCED_SETTINGS,
    "/zia/urlFilteringRules": ZIA_URL_FILTERING_RULES,
    "/zia/firewallFilteringRules": ZIA_FIREWALL_RULES,
    "/zia/sandbox/settings": ZIA_SANDBOX_SETTINGS,
    "/zia/cyberThreatProtection/advancedThreatSettings": ZIA_ATP_SETTINGS,
    "/zia/malwareProtectionPolicy": ZIA_MALWARE_SETTINGS,
    "/zia/webDlpRules": ZIA_DLP_RULES,
    "/zia/adminUsers": ZIA_ADMIN_USERS,
    "/zia/authSettings": ZIA_AUTH_SETTINGS,
    "/zia/auditSettings": ZIA_AUDIT_SETTINGS,
    # ZPA
    "/zpa/application": ZPA_APP_SEGMENTS,
    "/zpa/policySet/rules/policyType/ACCESS_POLICY": ZPA_ACCESS_POLICY,
    "/zpa/policySet/rules/policyType/TIMEOUT_POLICY": ZPA_TIMEOUT_POLICY,
    "/zpa/idp": ZPA_IDP_CONTROLLERS,
    "/zpa/posture": ZPA_POSTURE_PROFILES,
    "/zpa/appConnectorGroup": ZPA_CONNECTOR_GROUPS,
    # ZCC
    "/zcc/getAppProfiles": ZCC_APP_PROFILES,
    "/zcc/getForwardingProfiles": ZCC_FORWARDING_PROFILES,
    "/zcc/getDevices": ZCC_DEVICES,
}

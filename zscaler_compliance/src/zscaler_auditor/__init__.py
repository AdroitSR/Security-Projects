"""Zscaler Vulnerability & Compliance Auditor.

Read-only configuration assessment for Zscaler Internet Access (ZIA),
Private Access (ZPA) and Client Connector (ZCC) tenants, mapped to six
compliance frameworks and scored with CVSS v3.1.
"""

__version__ = "0.1.0"

from .config import AuthMode, Settings
from .models import (
    AttackChain,
    ControlResult,
    Exploitability,
    Product,
    ScanResult,
    Severity,
    Status,
)

__all__ = [
    "__version__",
    "AuthMode",
    "Settings",
    "AttackChain",
    "ControlResult",
    "Exploitability",
    "Product",
    "ScanResult",
    "Severity",
    "Status",
]

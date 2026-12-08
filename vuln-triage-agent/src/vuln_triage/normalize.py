"""Step 1: parse Trivy JSON and do exact dedup. No LLM here.

Dedup key is (image digest, CVE, package, installed version). The same CVE in
two different images is two findings, because each image is a separate product
in VEX terms and may have a different verdict.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from .models import Finding, Severity

CVSS_SOURCE_PREFERENCE = ("nvd", "ghsa", "redhat")


def natural_key(image_digest: str, cve: str, package: str, version: str) -> str:
    return f"{image_digest}|{cve}|{package}@{version}"


def finding_id(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _image_digest(report: dict[str, Any]) -> str:
    meta = report.get("Metadata") or {}
    digests = meta.get("RepoDigests") or []
    if digests:
        return digests[0].split("@", 1)[-1]
    return meta.get("ImageID") or report.get("ArtifactName", "unknown")


def _cvss(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    cvss = vuln.get("CVSS") or {}
    for source in CVSS_SOURCE_PREFERENCE:
        entry = cvss.get(source)
        if entry and entry.get("V3Score") is not None:
            return float(entry["V3Score"]), entry.get("V3Vector")
    return None, None


def _severity(raw: str | None) -> Severity:
    try:
        return Severity((raw or "UNKNOWN").upper())
    except ValueError:
        return Severity.UNKNOWN


def parse_trivy_report(report: dict[str, Any]) -> list[Finding]:
    """Turn one Trivy image report into deduplicated findings."""
    image = report.get("ArtifactName", "unknown")
    digest = _image_digest(report)
    merged: dict[str, Finding] = {}

    for result in report.get("Results") or []:
        target = result.get("Target", "")
        pkg_type = result.get("Type")
        for vuln in result.get("Vulnerabilities") or []:
            cve = vuln["VulnerabilityID"]
            pkg = vuln["PkgName"]
            version = vuln.get("InstalledVersion", "")
            key = natural_key(digest, cve, pkg, version)

            if key in merged:
                if target and target not in merged[key].targets:
                    merged[key].targets.append(target)
                continue

            score, vector = _cvss(vuln)
            merged[key] = Finding(
                id=finding_id(key),
                natural_key=key,
                cve=cve,
                package=pkg,
                installed_version=version,
                fixed_version=vuln.get("FixedVersion") or None,
                purl=(vuln.get("PkgIdentifier") or {}).get("PURL"),
                pkg_type=pkg_type,
                image=image,
                image_digest=digest,
                targets=[target] if target else [],
                severity=_severity(vuln.get("Severity")),
                cvss_v3_score=score,
                cvss_v3_vector=vector,
                cwe_ids=vuln.get("CweIDs") or [],
                scanner_status=vuln.get("Status"),
                title=vuln.get("Title"),
            )
    return list(merged.values())


def load_findings(paths: Iterable[Path]) -> list[Finding]:
    """Load several Trivy reports. A file may hold one report or a list of them."""
    findings: dict[str, Finding] = {}
    for path in paths:
        data = json.loads(Path(path).read_text())
        reports = data if isinstance(data, list) else [data]
        for report in reports:
            for f in parse_trivy_report(report):
                if f.id in findings:
                    for t in f.targets:
                        if t not in findings[f.id].targets:
                            findings[f.id].targets.append(t)
                else:
                    findings[f.id] = f
    return list(findings.values())

"""Step 2: attach exploit signals and asset context. No LLM here.

Runs offline from cached files by default so tests and evals are reproducible.
`refresh_kev` and `refresh_epss` pull live data when you want current numbers.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

import yaml

from .models import AssetContext, Enrichment, Finding, TriageInput

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


class EnrichmentCache:
    def __init__(self, kev_path: Path, epss_path: Path):
        self.kev_path = Path(kev_path)
        self.epss_path = Path(epss_path)
        self._kev = self._load_kev()
        self._epss = self._load_epss()

    def _load_kev(self) -> dict[str, dict]:
        if not self.kev_path.exists():
            return {}
        data = json.loads(self.kev_path.read_text())
        return {v["cveID"]: v for v in data.get("vulnerabilities", [])}

    def _load_epss(self) -> dict[str, dict]:
        if not self.epss_path.exists():
            return {}
        return json.loads(self.epss_path.read_text())

    def enrich(self, finding: Finding) -> Enrichment:
        kev = self._kev.get(finding.cve)
        epss = self._epss.get(finding.cve) or {}
        return Enrichment(
            epss_score=_as_float(epss.get("epss")),
            epss_percentile=_as_float(epss.get("percentile")),
            in_kev=kev is not None,
            kev_date_added=kev.get("dateAdded") if kev else None,
            kev_known_ransomware=kev.get("knownRansomwareCampaignUse") if kev else None,
        )


def _as_float(value: object) -> float | None:
    if value is None:
        return None
    return float(value)


def refresh_kev(dest: Path, timeout: float = 30.0) -> int:
    import httpx

    resp = httpx.get(KEV_URL, timeout=timeout)
    resp.raise_for_status()
    Path(dest).write_text(resp.text)
    return len(resp.json().get("vulnerabilities", []))


def refresh_epss(cves: Iterable[str], dest: Path, timeout: float = 30.0, batch: int = 100) -> int:
    import httpx

    cves = sorted(set(cves))
    out: dict[str, dict] = {}
    for i in range(0, len(cves), batch):
        chunk = cves[i : i + batch]
        resp = httpx.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=timeout)
        resp.raise_for_status()
        for row in resp.json().get("data", []):
            out[row["cve"]] = {"epss": row["epss"], "percentile": row["percentile"], "date": row.get("date")}
    Path(dest).write_text(json.dumps(out, indent=2))
    return len(out)


def load_assets(path: Path) -> dict[str, AssetContext]:
    raw = yaml.safe_load(Path(path).read_text()) or []
    assets = [AssetContext(**a) for a in raw]
    return {a.image: a for a in assets}


def build_inputs(
    findings: list[Finding], cache: EnrichmentCache, assets: dict[str, AssetContext]
) -> list[TriageInput]:
    return [
        TriageInput(finding=f, enrichment=cache.enrich(f), asset=assets.get(f.image))
        for f in findings
    ]

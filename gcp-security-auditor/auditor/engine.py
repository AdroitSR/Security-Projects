# auditor/engine.py
import asyncio
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from dotenv import load_dotenv

load_dotenv()   # reads .env automatically when running locally

@dataclass
class AuditResult:
    control_id: str
    title: str
    status: str           # PASS | FAIL | WARN | ERROR
    severity: str         # CRITICAL | HIGH | MEDIUM | LOW
    resource: str
    details: str
    frameworks: Dict[str, str]
    remediation: str = ""
    evidence: Optional[dict] = None

class GCPAuditEngine:
    def __init__(self, project_id: str = None, max_workers: int = None):
        self.project_id = project_id or os.environ["GCP_PROJECT_ID"]
        self.max_workers = max_workers or int(os.getenv("AUDIT_MAX_WORKERS", 20))
        self._controls: List = []

    def register(self, *control_fns):
        self._controls.extend(control_fns)
        return self

    async def run_all(self) -> List[AuditResult]:
        semaphore = asyncio.Semaphore(self.max_workers)
        loop = asyncio.get_event_loop()

        async def run_one(fn):
            async with semaphore:
                try:
                    return await loop.run_in_executor(None, fn, self.project_id)
                except Exception as e:
                    return AuditResult(
                        control_id=fn.__name__,
                        title=fn.__name__,
                        status="ERROR",
                        severity="LOW",
                        resource=self.project_id,
                        details=str(e),
                        frameworks={},
                    )

        tasks = [run_one(fn) for fn in self._controls]
        return await asyncio.gather(*tasks)
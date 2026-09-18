"""Scan orchestration.

Controls are independent and I/O-bound, so they run concurrently under a
bounded semaphore. The bound matters: ZIA rate-limits per endpoint, and an
unbounded gather against a production tenant is how an audit tool becomes
an availability incident.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone

from .analysis.attack_chain import AttackChainAnalyzer
from .client import ZscalerClient
from .config import Settings
from .controls import Control, select
from .models import ControlResult, ScanResult, Severity

log = logging.getLogger(__name__)

DEFAULT_CONCURRENCY = 5


async def run_controls(
    client: ZscalerClient,
    controls: Sequence[Control],
    concurrency: int = DEFAULT_CONCURRENCY,
    on_result=None,
) -> list[ControlResult]:
    """Execute ``controls`` concurrently, preserving catalogue order in output."""
    semaphore = asyncio.Semaphore(max(concurrency, 1))

    async def guarded(control: Control) -> ControlResult:
        async with semaphore:
            result = await control.run(client)
            if on_result is not None:
                on_result(result)
            return result

    results = await asyncio.gather(*(guarded(c) for c in controls))
    return sorted(results, key=lambda r: r.control_id)


async def scan(
    settings: Settings,
    *,
    products: Iterable[str] | None = None,
    control_ids: Iterable[str] | None = None,
    min_severity: Severity | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    on_result=None,
    client: ZscalerClient | None = None,
) -> ScanResult:
    """Run a full audit and return a :class:`ScanResult`.

    Args:
        settings: resolved configuration, including auth mode.
        products: restrict to ZIA / ZPA / ZCC / ZDX.
        control_ids: restrict to specific control IDs.
        min_severity: skip controls declared below this severity.
        concurrency: maximum in-flight controls.
        on_result: optional callback fired per completed control, for progress.
        client: inject an already-open client (tests, or a reused session).
    """
    controls = select(products, control_ids, min_severity)
    if not controls:
        raise ValueError(
            "No controls matched the selection. Run `list-controls` to see the "
            "catalogue."
        )

    started = datetime.now(timezone.utc)
    log.info("running %d controls in %s mode", len(controls), settings.auth_mode.value)

    if client is not None:
        results = await run_controls(client, controls, concurrency, on_result)
    else:
        async with ZscalerClient(settings) as owned:
            results = await run_controls(owned, controls, concurrency, on_result)

    chains = AttackChainAnalyzer().analyze(results)
    return ScanResult(
        tenant=settings.tenant_label,
        cloud=settings.cloud,
        auth_mode=settings.auth_mode.value,
        started_at=started,
        finished_at=datetime.now(timezone.utc),
        results=results,
        chains=chains,
    )

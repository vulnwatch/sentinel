"""Local process system test: a worker abandons broker connections that died
without a FIN or RST.

See `docs/features/platform/testing-strategy.md` (Local Process System
Testing, Broker Connection Loss Recovery) for the contract this test proves,
and `docs/features/platform/fetcher-infrastructure.md` (Celery Integration,
Broker connection loss) for the requirement. A worker that keeps waiting on
its dead connections never logs a second connection to the broker, and the
test fails with a timeout.
"""

from __future__ import annotations

import asyncio
import sys

import pytest

from tests.support.redis import DetachableRedisContainer
from tests.system.conftest import FetcherPipelineHarness

# Celery's worker log record of a connection to the broker.
_CONNECTED = "Connected to redis://"
# Longer than the 15 seconds after which the kernel gives up a connection
# whose peer is silent, plus a keepalive probe interval of margin and the
# idle time before the first probe.
_DETACHED_SECONDS = 30.0
# Bounds the reconnection, and each run.
_RECOVERY_TIMEOUT = 60.0


@pytest.mark.system
@pytest.mark.skipif(
    sys.platform != "linux",
    reason="tests a bound of the Linux kernel, on a container address that "
    "Docker Desktop does not route to",
)
async def test_worker_reconnects_after_silent_connection_loss(
    broker_connection_loss_harness: tuple[
        FetcherPipelineHarness, DetachableRedisContainer
    ],
) -> None:
    harness, broker = broker_connection_loss_harness

    harness.start_worker()
    await harness.wait_worker_ready()
    worker = harness.worker_process
    assert worker is not None
    config = await harness.wait_config_row()

    await asyncio.to_thread(harness.publish_scheduled_run, config)
    before = await harness.wait_finalized_run(_RECOVERY_TIMEOUT)
    assert before.status == "success", before.error_message
    connections = harness.worker_log_count(_CONNECTED)

    await asyncio.to_thread(broker.detach)
    await asyncio.sleep(_DETACHED_SECONDS)
    await asyncio.to_thread(broker.attach)

    # Without a new connection, the worker is still bound to the sockets
    # that the outage left behind, even if they work again.
    await harness.wait_worker_log(
        _CONNECTED, count=connections + 1, timeout_seconds=_RECOVERY_TIMEOUT
    )
    await asyncio.to_thread(harness.publish_scheduled_run, config)
    after = await harness.wait_finalized_run(
        _RECOVERY_TIMEOUT, exclude=frozenset({before.id})
    )
    assert after.status == "success", after.error_message

    worker.assert_alive()
    assert {run.id for run in await harness.list_runs()} == {before.id, after.id}

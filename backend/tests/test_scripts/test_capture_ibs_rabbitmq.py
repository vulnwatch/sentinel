"""Regression tests for the IBS RabbitMQ capture helper
(`scripts/capture-ibs-rabbitmq.py`): its reconnection after a broker-side loss
(issue #1171) and the order of its records (issue #1524).

The non-robust aio-pika connection completes `closed()` only when the client
closes it, so the helper must observe a loss through the connection and
channel close callbacks and the broker's `basic.cancel`. The message callback
can run before `Queue.consume()` returns, so the helper must hold a message
until it has recorded `consumer_ready`. The script runs as a
subprocess of the backend interpreter, whose aio-pika is the version that the
script pins (`tests/test_dependency_cooldown.py`), against the in-process
fake AMQP broker (`tests/support/amqp_server.py`) over plain TCP on
127.0.0.1, where aiormq ignores the TLS context. Its JSONL output goes to
`tmp_path`, and SIGTERM ends it through its graceful stop.

Marked `integration` because it uses loopback sockets; no database, Redis,
or external network is used.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest
from pamqp import commands

from tests.support.amqp_server import FakeAmqpServer, ServerConnection

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "capture-ibs-rabbitmq.py"

_ROUTING_KEY = "suse.obs.package.commit"
_BODY = b'{"project":"example:project","package":"example-package"}'
_EXIT_SECONDS = 10.0
"""Bound of the script's exit after SIGTERM."""


def _records(output: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in output.read_text().splitlines()]


@contextlib.asynccontextmanager
async def _capture(
    broker: FakeAmqpServer, output: Path
) -> AsyncIterator[asyncio.subprocess.Process]:
    """The script capturing from `broker`; killed if it is still running."""
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        str(SCRIPT_PATH),
        "--broker-url",
        broker.url,
        "--routing-key",
        _ROUTING_KEY,
        "--output",
        str(output),
        "--reconnect-initial",
        "1",
        "--reconnect-max",
        "1",
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        yield process
    finally:
        if process.returncode is None:
            process.kill()
            await process.communicate()


async def _stop(process: asyncio.subprocess.Process) -> str:
    """End the capture through its graceful stop; returns its stderr."""
    process.send_signal(signal.SIGTERM)
    async with asyncio.timeout(_EXIT_SECONDS):
        _, stderr = await process.communicate()
    return stderr.decode(errors="replace")


@pytest.mark.parametrize(
    ("lose", "reason"),
    [
        pytest.param(
            lambda server: server.close_connection(
                320, "CONNECTION_FORCED - example shutdown"
            ),
            "connection_lost",
            id="connection-close",
        ),
        pytest.param(ServerConnection.abort, "connection_lost", id="tcp-abort"),
        pytest.param(
            lambda server: server.close_channel(406, "PRECONDITION_FAILED - example"),
            "channel_lost",
            id="channel-close",
        ),
        pytest.param(
            ServerConnection.cancel_consumer,
            "consumer_cancelled",
            id="consumer-cancel",
        ),
    ],
)
async def test_capture_after_broker_side_loss_records_it_and_reconnects(
    tmp_path: Path, lose: Callable[[ServerConnection], None], reason: str
) -> None:
    output = tmp_path / "events.jsonl"
    # The broker withholds ConsumeOk, so that the test sends it together with
    # the delivery on the new connection.
    async with (
        FakeAmqpServer(replies={commands.Basic.Consume: None}) as broker,
        _capture(broker, output) as process,
    ):
        first = await broker.connection(0)
        consume = await first.wait_for(commands.Basic.Consume)
        first.send(
            first.consumer_channel, commands.Basic.ConsumeOk(consume.consumer_tag)
        )
        lose(first)
        # The lost connection is closed before the reconnection.
        await first.wait_closed()
        second = await broker.connection(1)
        consume = await second.wait_for(commands.Basic.Consume)
        tag = second.deliver(
            _BODY,
            routing_key=_ROUTING_KEY,
            content_type="application/octet-stream",
            preceded_by=(commands.Basic.ConsumeOk(consume.consumer_tag),),
        )
        ack = await second.wait_for(commands.Basic.Ack)
        stderr = await _stop(process)

    assert process.returncode == 0, stderr
    assert ack.delivery_tag == tag
    records = _records(output)
    assert [record["record_type"] for record in records] == [
        "session_started",
        "connection_attempt",
        "consumer_ready",
        "connection_lost",
        "reconnect_scheduled",
        "connection_attempt",
        "consumer_ready",
        "message",
        "session_ended",
    ]
    lost, message, ended = records[3], records[7], records[8]
    assert lost["reason"] == reason
    assert message["routing_key"] == _ROUTING_KEY
    assert message["payload"] == json.loads(_BODY)
    assert ended["messages_captured"] == 1


async def test_capture_delivery_sent_with_consume_ok_follows_consumer_ready(
    tmp_path: Path,
) -> None:
    output = tmp_path / "events.jsonl"
    # The broker withholds ConsumeOk, so that the test sends it together with
    # the first delivery.
    async with (
        FakeAmqpServer(replies={commands.Basic.Consume: None}) as broker,
        _capture(broker, output) as process,
    ):
        server = await broker.connection()
        consume = await server.wait_for(commands.Basic.Consume)
        tag = server.deliver(
            _BODY,
            routing_key=_ROUTING_KEY,
            content_type="application/octet-stream",
            preceded_by=(commands.Basic.ConsumeOk(consume.consumer_tag),),
        )
        ack = await server.wait_for(commands.Basic.Ack)
        stderr = await _stop(process)

    assert process.returncode == 0, stderr
    assert ack.delivery_tag == tag
    records = _records(output)
    assert [record["record_type"] for record in records] == [
        "session_started",
        "connection_attempt",
        "consumer_ready",
        "message",
        "session_ended",
    ]
    assert records[2]["consumer_tag"] == consume.consumer_tag
    assert records[3]["payload"] == json.loads(_BODY)
    assert records[4]["messages_captured"] == 1

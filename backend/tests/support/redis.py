"""Shared test-only helpers for Redis-dependent tests.

See docs/features/platform/testing-strategy.md (Redis Strategy) for the
fixture contract these helpers support: `redis_url_from_client()` serves
the shared worker database, and `dedicated_redis_container()` serves the
server-global scenarios (restart, flush, unavailability) that must never
run against the shared server. `detachable_redis_container()` is the
variant whose network the test can cut without closing a connection.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING

import redis
import redis.asyncio as redis_asyncio
from redis.exceptions import RedisError

from tests.support.container_images import REDIS_IMAGE

if TYPE_CHECKING:
    from testcontainers.community.redis import RedisContainer
    from testcontainers.core.network import Network

_REDIS_PORT = 6379

_SERVER_ARGUMENTS = ["--save", "", "--appendonly", "no"]
"""Persistence disabled, as in every deployment (docs/deployment.md,
Persistence is Disabled by Design): a restart therefore loses every key."""

_READY_DEADLINE = 30.0
_DOCKER_STOP_TIMEOUT = 10


def redis_server_container() -> RedisContainer:
    """A Redis test container, not yet started, that runs as a deployment
    runs Redis.

    It starts `redis-server` directly, as the image's non-root `redis` user
    without capabilities or privilege escalation, rather than through the
    image's entrypoint, which would load the modules that the image bundles
    (docs/deployment.md, Software Requirements), and persists nothing. Every
    testcontainers-provisioned Redis server uses it.
    """
    # Lazy import, as in tests/conftest.py: Docker is needed only here.
    from testcontainers.community.redis import RedisContainer

    container = RedisContainer(
        REDIS_IMAGE,
        entrypoint="redis-server",
        user="redis",
        cap_drop=["ALL"],
        security_opt=["no-new-privileges"],
    )
    container.with_command(_SERVER_ARGUMENTS)
    return container


def redis_url_from_client(client: redis_asyncio.Redis) -> str:
    """Reconstruct the connection URL for an existing async Redis client.

    Used to obtain a raw URL (e.g. for `_check_redis()`, which takes a
    URL rather than a client) from the shared `redis_client` fixture.
    """
    kwargs = client.connection_pool.connection_kwargs
    return f"redis://{kwargs['host']}:{kwargs['port']}/{kwargs.get('db', 0)}"


RETRYING_QUERY_STRING_URL = (
    "redis://redis.example.test:6390/0"
    "?retry_on_timeout=true&retry_on_error=ConnectionError"
)
"""A URL whose query string asks `Redis.from_url()` for command retries.

Query-string arguments win over keyword arguments in `from_url()`, so
only an explicit `retry` policy keeps a client built from this URL at
zero retries."""


def assert_client_never_retries(client: redis_asyncio.Redis) -> None:
    """Assert that `client` has an explicit zero-retry policy and that its
    connections never resend a command.

    Opens no connection: `make_connection()` only builds the connection
    object that `execute_command()` would use, whose `retry` drives every
    resend.
    """
    policy = client.get_retry()
    assert policy is not None, "the client relies on the library retry default"
    assert policy.get_retries() == 0
    # redis-py leaves `make_connection()` unannotated.
    connection = client.connection_pool.make_connection()  # type: ignore[no-untyped-call]
    assert connection.retry.get_retries() == 0


def unused_tcp_port() -> int:
    """A TCP port that was free when this function returned.

    The kernel picks the port for a loopback socket bound to port 0; the
    socket is closed again, so the caller can bind the port itself (or have
    Docker bind it) shortly afterward.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return port


class DedicatedRedisContainer:
    """A running Redis 8 container that belongs to one test.

    Its host port is fixed when the container is created, so `url` stays
    valid across `restart()` and `stop()`/`start()`. Created and removed
    by `dedicated_redis_container()`.
    """

    def __init__(self, host: str, port: int, container: RedisContainer) -> None:
        self.host = host
        self.port = port
        self._container = container

    @property
    def url(self) -> str:
        """URL of logical database 0 of the container."""
        return f"redis://{self.host}:{self.port}/0"

    def restart(self) -> None:
        """Restart the server process (losing every key) and wait until it
        answers `PING` again."""
        self._container.get_wrapped_container().restart(timeout=_DOCKER_STOP_TIMEOUT)
        wait_until_redis_ready(self.url)

    def stop(self) -> None:
        """Stop the container, keeping it, so the server is unavailable."""
        self._container.get_wrapped_container().stop(timeout=_DOCKER_STOP_TIMEOUT)

    def start(self) -> None:
        """Start a stopped container again and wait until it answers
        `PING`."""
        self._container.get_wrapped_container().start()
        wait_until_redis_ready(self.url)


def wait_until_redis_ready(url: str, *, deadline: float = _READY_DEADLINE) -> None:
    """Block until the server at `url` answers `PING`, failing at a
    monotonic `deadline` (seconds)."""
    limit = time.monotonic() + deadline
    while True:
        error: RedisError | None = None
        try:
            with redis.Redis.from_url(
                url, socket_connect_timeout=1, socket_timeout=1
            ) as client:
                if client.ping():
                    return
        except RedisError as exc:
            error = exc
        if time.monotonic() >= limit:
            raise RuntimeError(
                f"dedicated Redis at {url} not ready within {deadline} s: {error}"
            ) from error
        time.sleep(0.05)


@contextmanager
def dedicated_redis_container() -> Iterator[DedicatedRedisContainer]:
    """Run a Redis 8 container dedicated to the calling test.

    For server-global scenarios only (see docs/features/platform/
    testing-strategy.md, Redis Strategy): the test may restart, flush, or
    stop this server without affecting the shared worker databases.
    The server runs as `redis_server_container()` describes, and the host
    port is fixed so a restart keeps the URL. The container is always
    removed on exit.
    """
    port = unused_tcp_port()
    container = redis_server_container().with_bind_ports(_REDIS_PORT, port)
    try:
        container.start()
        dedicated = DedicatedRedisContainer(
            container.get_container_host_ip(), port, container
        )
        wait_until_redis_ready(dedicated.url)
        yield dedicated
    finally:
        container.stop()


class DetachableRedisContainer:
    """A running Redis 8 container that belongs to one test and that the
    test can detach from its network.

    `url` addresses the container itself, not a published port: behind a
    published port, Docker's proxy on the host would keep answering for a
    detached container. Created and removed by
    `detachable_redis_container()`.
    """

    def __init__(self, container: RedisContainer, network: Network) -> None:
        wrapped = container.get_wrapped_container()
        wrapped.reload()
        self._container = wrapped
        self._network = wrapped.client.networks.get(network.id)
        self._address: str = wrapped.attrs["NetworkSettings"]["Networks"][network.name][
            "IPAddress"
        ]
        self._attached = True

    @property
    def url(self) -> str:
        """URL of logical database 0 of the container."""
        return f"redis://{self._address}:{_REDIS_PORT}/0"

    def detach(self) -> None:
        """Cut the container's network. Neither side of an established
        connection receives a FIN or RST, as when a network path fails."""
        self._network.disconnect(self._container)
        self._attached = False

    def attach(self) -> None:
        """Restore the network under the same address and wait until the
        server answers `PING`. Does nothing while attached."""
        if self._attached:
            return
        self._network.connect(self._container, ipv4_address=self._address)
        self._attached = True
        wait_until_redis_ready(self.url)


def _free_subnet() -> str:
    """The subnet that Docker assigns to a new bridge network."""
    from testcontainers.core.docker_client import DockerClient
    from testcontainers.core.network import Network

    with Network() as network:
        attributes = DockerClient().client.networks.get(network.id).attrs
        subnet: str = attributes["IPAM"]["Config"][0]["Subnet"]
    return subnet


@contextmanager
def detachable_redis_container() -> Iterator[DetachableRedisContainer]:
    """Run a Redis 8 container dedicated to the calling test on a network
    dedicated to it (docs/features/platform/testing-strategy.md, Broker
    Connection Loss Recovery).

    The test connects to the container's own address, which the host
    reaches with a rootful Docker Engine on Linux, but not with Docker
    Desktop or a rootless daemon. The server runs as
    `redis_server_container()` describes, but without protected mode, which
    would refuse every client outside the container. The container and the
    network are always removed on exit.
    """
    from testcontainers.core.network import Network

    # Docker lets a container choose its address, as `attach()` does, only
    # in a network with a configured subnet.
    ipam = {"Driver": "default", "Config": [{"Subnet": _free_subnet()}]}
    with Network(docker_network_kw={"ipam": ipam}) as network:
        container = redis_server_container().with_network(network)
        container.with_command([*_SERVER_ARGUMENTS, "--protected-mode", "no"])
        try:
            container.start()
            detachable = DetachableRedisContainer(container, network)
            wait_until_redis_ready(detachable.url)
            yield detachable
        finally:
            container.stop()

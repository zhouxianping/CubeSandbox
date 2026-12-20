# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0

"""Live CubeEgress DNS: independent resolution and fail-closed lookup errors.

The guest dials an address that is not the authorized name's A record.
Success proves CubeEgress resolved the Host or SNI itself. An authorized
name with no A record must not fall back to a reachable guest destination.
"""

from __future__ import annotations

import ipaddress
import os
import socket

import pytest
from framework.assertions import assert_command_ok
from framework.capabilities import NETWORK_DNS_ALLOW
from framework.l7_egress import ALLOWED_DOMAIN, L7_HTTP_TIMEOUT, l7_command_timeout

PIN_IP = os.environ.get("SDK_E2E_PROXY_DNS_PIN_IP", "192.0.2.1")
MISSING_HOST = os.environ.get("SDK_E2E_PROXY_DNS_MISSING_HOST", "cube-e2e-nx.invalid")

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.sdk_compat,
    pytest.mark.network,
    pytest.mark.p1,
    pytest.mark.requires_internet,
    pytest.mark.requires_capability(NETWORK_DNS_ALLOW),
]


def _origin_ipv4(host: str) -> str:
    try:
        infos = socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        pytest.skip(f"CubeEgress must resolve {host}: {exc}")
    addresses = [sockaddr[0] for family, _, _, _, sockaddr in infos if family == socket.AF_INET]
    if not addresses:
        pytest.skip(f"{host} has no IPv4 address")
    ipaddress.IPv4Address(PIN_IP)
    if PIN_IP in addresses:
        pytest.skip(f"{host} resolved to the pinned address {PIN_IP}")
    try:
        socket.getaddrinfo(MISSING_HOST, 80, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return addresses[0]
    pytest.skip(f"{MISSING_HOST} unexpectedly resolved; choose another missing name")


def _http_probe(connect_ip: str, port: int, host: str, timeout: int) -> str:
    return f"""python3 - <<'PY'
import http.client
try:
    conn = http.client.HTTPConnection({connect_ip!r}, {port}, timeout={timeout})
    conn.request("GET", "/", headers={{"Host": {host!r}}})
    print(f"STATUS:{{conn.getresponse().status}}")
except Exception as exc:
    print(f"ERROR:{{type(exc).__name__}}:{{exc}}")
PY"""


def _https_probe(connect_ip: str, port: int, sni: str, timeout: int) -> str:
    return f"""python3 - <<'PY'
import http.client, socket, ssl
try:
    ctx = ssl._create_unverified_context()
    sock = socket.create_connection(({connect_ip!r}, {port}), timeout={timeout})
    ssock = ctx.wrap_socket(sock, server_hostname={sni!r})
    ssock.settimeout({timeout})
    conn = http.client.HTTPSConnection({connect_ip!r}, {port}, timeout={timeout}, context=ctx)
    conn.sock = ssock
    conn.request("GET", "/", headers={{"Host": {sni!r}}})
    print(f"STATUS:{{conn.getresponse().status}}")
except Exception as exc:
    print(f"ERROR:{{type(exc).__name__}}:{{exc}}")
PY"""


def _run(sandbox, config, command: str) -> str:
    timeout = max(config.network_probe_timeout, L7_HTTP_TIMEOUT)
    result = sandbox.run_command(
        command,
        timeout=l7_command_timeout(config.command_timeout, request_timeout=timeout, attempts=1),
    )
    assert_command_ok(result)
    return result.stdout.strip()


def _assert_success(line: str, label: str) -> None:
    assert line.startswith("STATUS:"), f"{label} should succeed after CubeEgress resolves the name; got {line!r}"
    status = int(line.split(":", 1)[1])
    assert status != 403 and status < 500, f"{label} returned {status}"


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={"allow_out": [ALLOWED_DOMAIN], "deny_out": ["0.0.0.0/0"]},
)
def test_authorized_name_ignores_guest_destination(sdk_sandbox, sdk_e2e_config):
    """A steered connection must follow the proxy A record, not the dialed IP."""
    _origin_ipv4(ALLOWED_DOMAIN)
    timeout = max(sdk_e2e_config.network_probe_timeout, L7_HTTP_TIMEOUT)
    _assert_success(
        _run(sdk_sandbox, sdk_e2e_config, _http_probe(PIN_IP, 80, ALLOWED_DOMAIN, timeout)),
        f"HTTP {ALLOWED_DOMAIN} via {PIN_IP}",
    )
    _assert_success(
        _run(sdk_sandbox, sdk_e2e_config, _https_probe(PIN_IP, 443, ALLOWED_DOMAIN, timeout)),
        f"HTTPS {ALLOWED_DOMAIN} via {PIN_IP}",
    )


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={"allow_out": [ALLOWED_DOMAIN, MISSING_HOST], "deny_out": ["0.0.0.0/0"]},
)
def test_dns_failure_does_not_fall_back_to_guest_ip(sdk_sandbox, sdk_e2e_config):
    """An authorized name with no A record must fail closed even if the dialed IP answers."""
    origin_ip = _origin_ipv4(ALLOWED_DOMAIN)
    timeout = max(sdk_e2e_config.network_probe_timeout, L7_HTTP_TIMEOUT)
    _assert_success(
        _run(sdk_sandbox, sdk_e2e_config, _http_probe(origin_ip, 80, ALLOWED_DOMAIN, timeout)),
        f"baseline HTTP {ALLOWED_DOMAIN}",
    )
    _assert_success(
        _run(sdk_sandbox, sdk_e2e_config, _https_probe(origin_ip, 443, ALLOWED_DOMAIN, timeout)),
        f"baseline HTTPS {ALLOWED_DOMAIN}",
    )
    http = _run(sdk_sandbox, sdk_e2e_config, _http_probe(origin_ip, 80, MISSING_HOST, timeout))
    https = _run(sdk_sandbox, sdk_e2e_config, _https_probe(origin_ip, 443, MISSING_HOST, timeout))
    assert http == "STATUS:502", (
        f"HTTP DNS failure should return 502 instead of the guest destination {origin_ip}; got {http!r}"
    )
    assert https.startswith("ERROR:"), (
        f"HTTPS passthrough DNS failure should close instead of using {origin_ip}; got {https!r}"
    )

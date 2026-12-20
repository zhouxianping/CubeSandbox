# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0

"""Live CubeEgress DNS switch hot-reload on a compute node."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
import urllib.request

import pytest
import yaml

pytestmark = [pytest.mark.e2e, pytest.mark.global_egress]

HOST = os.environ.get("SDK_E2E_DNS_ALLOW_DOMAIN", "example.com")
PIN_IP = os.environ.get("SDK_E2E_PROXY_DNS_PIN_IP", "192.0.2.1")
MISSING_HOST = os.environ.get("SDK_E2E_PROXY_DNS_MISSING_HOST", "cube-e2e-nx.invalid")
ADMIN = os.environ.get("CUBE_EGRESS_ADMIN_URL", "http://127.0.0.1:9091").rstrip("/")
PROBE_TIMEOUT = int(os.environ.get("SDK_E2E_L7_HTTP_TIMEOUT", "15"))


def _run_cmd(sandbox, cmd: str, timeout: int = 40) -> str:
    res = sandbox.commands.run(cmd, timeout=timeout)
    assert res.exit_code == 0, f"cmd failed (rc={res.exit_code}): {res.stderr}"
    return res.stdout.strip()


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


def _http_probe(connect_ip: str, host: str, timeout: int) -> str:
    return f"""python3 - <<'PY'
import http.client
try:
    conn = http.client.HTTPConnection({connect_ip!r}, 80, timeout={timeout})
    conn.request("GET", "/", headers={{"Host": {host!r}}})
    print(f"STATUS:{{conn.getresponse().status}}")
except Exception as exc:
    print(f"ERROR:{{type(exc).__name__}}:{{exc}}")
PY"""


def _https_probe(connect_ip: str, sni: str, timeout: int) -> str:
    return f"""python3 - <<'PY'
import http.client, socket, ssl
try:
    ctx = ssl._create_unverified_context()
    sock = socket.create_connection(({connect_ip!r}, 443), timeout={timeout})
    ssock = ctx.wrap_socket(sock, server_hostname={sni!r})
    ssock.settimeout({timeout})
    conn = http.client.HTTPSConnection({connect_ip!r}, 443, timeout={timeout}, context=ctx)
    conn.sock = ssock
    conn.request("GET", "/", headers={{"Host": {sni!r}}})
    print(f"STATUS:{{conn.getresponse().status}}")
except Exception as exc:
    print(f"ERROR:{{type(exc).__name__}}:{{exc}}")
PY"""


def _conf_dns_enabled(local_policy) -> bool:
    value = yaml.safe_load(local_policy.path.read_text(encoding="utf-8"))["common"].get(
        "cube_egress_dns_enabled"
    )
    return True if value is None else bool(value)


def _ready_dns() -> tuple[bool, bool] | None:
    try:
        with urllib.request.urlopen(f"{ADMIN}/admin/v1/ready", timeout=5) as resp:
            body = json.loads(resp.read().decode())
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    http, stream = body.get("dns_enabled"), body.get("stream_dns_enabled")
    if not isinstance(http, bool) or not isinstance(stream, bool):
        return None
    return http, stream


def _set_dns(local_policy, enabled: bool, timeout: float) -> None:
    local_policy.set_field("cube_egress_dns_enabled", enabled)
    deadline = time.monotonic() + timeout
    while _ready_dns() != (enabled, enabled):
        if time.monotonic() >= deadline:
            raise AssertionError(f"CubeEgress DNS switch did not become {enabled}")
        time.sleep(0.5)


def _assert_success(line: str, label: str) -> None:
    assert line.startswith("STATUS:"), f"{label} should succeed; got {line!r}"
    status = int(line.split(":", 1)[1])
    assert status != 403 and status < 500, f"{label} returned {status}"


def _assert_not_upstream(line: str, label: str) -> None:
    if line.startswith("ERROR:"):
        return
    assert line.startswith("STATUS:") and int(line.split(":", 1)[1]) >= 500, (
        f"{label} must not reach the origin; got {line!r}"
    )


@pytest.fixture
def dns_switch(local_policy, e2e_config):
    """Restore the node DNS switch after the test, before conf.yaml rollback."""
    original = _conf_dns_enabled(local_policy)
    try:
        yield local_policy
    finally:
        _set_dns(local_policy, original, e2e_config.reload_timeout)


def test_dns_switch_hot_reload(dns_switch, sandboxes, e2e_config) -> None:
    """Toggling cube_egress_dns_enabled must change new requests without a sandbox update."""
    dns_switch.apply({"deny_enabled": False, "deny_out": []})
    origin_ip = _origin_ipv4(HOST)
    timeout = max(e2e_config.probe_timeout, PROBE_TIMEOUT)
    _set_dns(dns_switch, True, e2e_config.reload_timeout)
    sandbox = sandboxes.create(
        allow_internet_access=False,
        network={"allow_out": [HOST, MISSING_HOST], "deny_out": ["0.0.0.0/0"]},
    )

    _assert_success(_run_cmd(sandbox, _http_probe(PIN_IP, HOST, timeout)), "enabled HTTP")
    _assert_success(_run_cmd(sandbox, _https_probe(PIN_IP, HOST, timeout)), "enabled HTTPS")
    _assert_success(_run_cmd(sandbox, _http_probe(origin_ip, HOST, timeout)), "enabled origin HTTP")
    assert _run_cmd(sandbox, _http_probe(origin_ip, MISSING_HOST, timeout)) == "STATUS:502"
    assert _run_cmd(sandbox, _https_probe(origin_ip, MISSING_HOST, timeout)).startswith("ERROR:")

    _set_dns(dns_switch, False, e2e_config.reload_timeout)
    _assert_not_upstream(_run_cmd(sandbox, _http_probe(PIN_IP, HOST, timeout)), "disabled HTTP")
    _assert_not_upstream(_run_cmd(sandbox, _https_probe(PIN_IP, HOST, timeout)), "disabled HTTPS")
    fallback = _run_cmd(sandbox, _http_probe(origin_ip, MISSING_HOST, timeout))
    assert fallback.startswith("STATUS:") and fallback != "STATUS:502", (
        f"disabled DNS should forward the guest destination {origin_ip}; got {fallback!r}"
    )

    _set_dns(dns_switch, True, e2e_config.reload_timeout)
    _assert_success(_run_cmd(sandbox, _http_probe(PIN_IP, HOST, timeout)), "re-enabled HTTP")
    assert _run_cmd(sandbox, _http_probe(origin_ip, MISSING_HOST, timeout)) == "STATUS:502"

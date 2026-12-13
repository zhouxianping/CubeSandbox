# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0

"""Port- and protocol-scoped allow_out entries under deny-all.

IP targets use L4 syntax (``"<ip>:<port>:tcp"``, ``"<ip>:<port>:udp"``,
``"<ip>:icmp"``) and open exactly that port/protocol directly via CubeVS NAT.
Domain targets use L7/TLS scheme syntax (``"<domain>:<port>:http|https|tls"``)
and statically steer only that TCP port to CubeEgress for SNI/Host enforcement.
"""

from __future__ import annotations

import os

import pytest
from adapters import create_adapter
from framework.assertions import assert_command_ok
from framework.capabilities import NETWORK_DNS_ALLOW, NETWORK_PORT_SCOPED
from framework.cleanup import safe_kill
from framework.l7_egress import (
    L7_HTTP_TIMEOUT,
    assert_http_blocked,
    http_json_command,
    is_mitm_ca_issuer,
    l7_command_timeout,
    tls_issuer_command,
)
from framework.network_probe import (
    ALTERNATE_TCP_TARGET_IP,
    assert_tcp_blocked,
    assert_tcp_reachable,
    tcp_probe_command,
)

# A DNS server reachable over both UDP/53 and TCP/53 without any policy. The
# TCP and UDP cases both target it, so each can show the other protocol stays
# denied.
TARGET_IP = os.environ.get("SDK_E2E_PORT_SCOPED_TARGET_IP", "183.60.83.19")
# Another port on TARGET_IP, used to show a port-scoped entry does not open the
# host's other ports.
OTHER_TCP_PORT = int(os.environ.get("SDK_E2E_PORT_SCOPED_OTHER_TCP_PORT", "443"))
# A host that answers ICMP echo without any policy.
ICMP_TARGET_IP = os.environ.get("SDK_E2E_PORT_SCOPED_ICMP_TARGET_IP", TARGET_IP)
DOMAIN = os.environ.get("SDK_E2E_DNS_ALLOW_DOMAIN", "example.com")
BLOCKED_DOMAIN = os.environ.get("SDK_E2E_DNS_ALLOW_BLOCKED_DOMAIN", "one.one.one.one")
DOMAIN_HTTPS_PORT = int(os.environ.get("SDK_E2E_DNS_ALLOW_TCP_PORT", "443"))
DOMAIN_OTHER_TCP_PORT = int(os.environ.get("SDK_E2E_PORT_SCOPED_DOMAIN_OTHER_PORT", "80"))

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.sdk_compat,
    pytest.mark.network,
    pytest.mark.p1,
    pytest.mark.requires_internet,
    pytest.mark.requires_capability(NETWORK_PORT_SCOPED),
]


def _udp_dns_probe_command(server: str, timeout: int) -> str:
    """Send one DNS A query for example.com over UDP and report whether a reply came back."""
    return (
        "python3 - <<'PY'\n"
        "import socket, struct\n"
        "q = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0)\n"
        "q += b''.join(bytes([len(p)]) + p.encode() for p in 'example.com'.split('.')) + b'\\0'\n"
        "q += struct.pack('>HH', 1, 1)\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        f"s.settimeout({timeout!r})\n"
        "try:\n"
        f"    s.sendto(q, ({server!r}, 53))\n"
        "    data, _ = s.recvfrom(512)\n"
        "    print('OK' if data[:2] == q[:2] else 'ERROR:mismatch')\n"
        "except Exception as exc:\n"
        "    print(f'ERROR:{type(exc).__name__}:{exc}')\n"
        "finally:\n"
        "    s.close()\n"
        "PY"
    )


def _icmp_echo_probe_command(host: str, timeout: int) -> str:
    """Send one ICMP echo over a raw socket and report whether the reply came back.

    Uses Python instead of ``ping`` so the case needs nothing from the template
    image and nothing installed at run time (a deny-all sandbox could not reach a
    package mirror anyway). Raw sockets need root, which run_command defaults to.
    """
    return (
        "python3 - <<'PY'\n"
        "import os, socket, struct, time\n"
        f"host, timeout = {host!r}, {timeout!r}\n"
        "def csum(b):\n"
        "    if len(b) % 2:\n"
        "        b += b'\\0'\n"
        "    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))\n"
        "    s = (s >> 16) + (s & 0xFFFF)\n"
        "    s += s >> 16\n"
        "    return ~s & 0xFFFF\n"
        "ident = os.getpid() & 0xFFFF\n"
        "payload = b'cube-icmp-probe!'\n"
        "hdr = struct.pack('!BBHHH', 8, 0, 0, ident, 1)\n"
        "pkt = struct.pack('!BBHHH', 8, 0, csum(hdr + payload), ident, 1) + payload\n"
        "try:\n"
        "    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)\n"
        "except Exception as exc:\n"
        "    print(f'SETUP:{type(exc).__name__}:{exc}')\n"
        "    raise SystemExit(0)\n"
        "s.settimeout(timeout)\n"
        "deadline = time.monotonic() + timeout\n"
        "try:\n"
        "    s.sendto(pkt, (host, 0))\n"
        "    while True:\n"
        "        s.settimeout(max(deadline - time.monotonic(), 0.01))\n"
        "        data, addr = s.recvfrom(2048)\n"
        "        ihl = (data[0] & 0x0F) * 4\n"
        "        typ, _, _, rid, _ = struct.unpack('!BBHHH', data[ihl:ihl + 8])\n"
        "        if addr[0] == host and typ == 0 and rid == ident:\n"
        "            print('OK')\n"
        "            break\n"
        "except Exception as exc:\n"
        "    print(f'ERROR:{type(exc).__name__}:{exc}')\n"
        "finally:\n"
        "    s.close()\n"
        "PY"
    )


def _assert_icmp(result, host: str, *, reachable: bool) -> None:
    assert_command_ok(result)
    out = result.stdout.strip()
    assert not out.startswith("SETUP:"), f"cannot open a raw ICMP socket in the sandbox: {out!r}"
    if reachable:
        assert out == "OK", f"ICMP echo to {host} should be answered; stdout={result.stdout!r}"
    else:
        assert out != "OK", f"ICMP echo to {host} should be blocked; stdout={result.stdout!r}"


def _run(sandbox, config, command: str):
    return sandbox.run_command(command, timeout=config.command_timeout)


def _resolve_command(host: str) -> str:
    return (
        "python3 - <<'PY'\n"
        "import socket\n"
        "try:\n"
        f"    infos = socket.getaddrinfo({host!r}, None, socket.AF_INET, socket.SOCK_STREAM)\n"
        "    print(infos[0][4][0])\n"
        "except Exception as exc:\n"
        "    print(f'ERROR:{type(exc).__name__}:{exc}')\n"
        "PY"
    )


@pytest.mark.sandbox_create_options(
    network={
        # The /32 form names the same single address as the bare IP.
        "allow_out": [f"{TARGET_IP}/32:53:tcp"],
        "deny_out": ["0.0.0.0/0"],
    },
)
def test_ip_tcp_port_entry_opens_only_that_port(sdk_sandbox, sdk_e2e_config):
    timeout = sdk_e2e_config.network_probe_timeout

    assert_tcp_reachable(
        _run(
            sdk_sandbox, sdk_e2e_config, tcp_probe_command(host=TARGET_IP, port=53, timeout=timeout)
        ),
        TARGET_IP,
        53,
    )
    assert_tcp_blocked(
        _run(
            sdk_sandbox,
            sdk_e2e_config,
            tcp_probe_command(host=TARGET_IP, port=OTHER_TCP_PORT, timeout=timeout),
        ),
        TARGET_IP,
        OTHER_TCP_PORT,
    )
    assert_tcp_blocked(
        _run(
            sdk_sandbox,
            sdk_e2e_config,
            tcp_probe_command(host=ALTERNATE_TCP_TARGET_IP, timeout=timeout),
        ),
        ALTERNATE_TCP_TARGET_IP,
    )
    _assert_icmp(
        _run(sdk_sandbox, sdk_e2e_config, _icmp_echo_probe_command(TARGET_IP, timeout)),
        TARGET_IP,
        reachable=False,
    )
    udp = _run(sdk_sandbox, sdk_e2e_config, _udp_dns_probe_command(TARGET_IP, timeout))
    assert_command_ok(udp)
    assert udp.stdout.strip() != "OK", (
        f"UDP to {TARGET_IP}:53 should stay denied by a tcp-only entry; stdout={udp.stdout!r}"
    )


@pytest.mark.sandbox_create_options(
    network={
        "allow_out": [f"{TARGET_IP}:53:udp"],
        "deny_out": ["0.0.0.0/0"],
    },
)
def test_ip_udp_port_entry_opens_udp_only(sdk_sandbox, sdk_e2e_config):
    timeout = sdk_e2e_config.network_probe_timeout

    udp = _run(sdk_sandbox, sdk_e2e_config, _udp_dns_probe_command(TARGET_IP, timeout))
    assert_command_ok(udp)
    assert udp.stdout.strip() == "OK", (
        f"UDP {TARGET_IP}:53 should be allowed; stdout={udp.stdout!r} stderr={udp.stderr!r}"
    )
    tcp = _run(
        sdk_sandbox, sdk_e2e_config, tcp_probe_command(host=TARGET_IP, port=53, timeout=timeout)
    )
    assert_tcp_blocked(tcp, TARGET_IP, 53)


@pytest.mark.sandbox_create_options(
    network={
        "allow_out": [f"{ICMP_TARGET_IP}:icmp"],
        "deny_out": ["0.0.0.0/0"],
    },
)
def test_ip_icmp_entry_opens_icmp_only(sdk_sandbox, sdk_e2e_config):
    timeout = sdk_e2e_config.network_probe_timeout

    _assert_icmp(
        _run(sdk_sandbox, sdk_e2e_config, _icmp_echo_probe_command(ICMP_TARGET_IP, timeout)),
        ICMP_TARGET_IP,
        reachable=True,
    )
    _assert_icmp(
        _run(
            sdk_sandbox, sdk_e2e_config, _icmp_echo_probe_command(ALTERNATE_TCP_TARGET_IP, timeout)
        ),
        ALTERNATE_TCP_TARGET_IP,
        reachable=False,
    )
    tcp = _run(
        sdk_sandbox,
        sdk_e2e_config,
        tcp_probe_command(host=ICMP_TARGET_IP, port=53, timeout=timeout),
    )
    assert_tcp_blocked(tcp, ICMP_TARGET_IP, 53)


def _assert_https_reachable(sdk_sandbox, sdk_e2e_config, host: str, port: int) -> None:
    timeout = max(sdk_e2e_config.network_probe_timeout, L7_HTTP_TIMEOUT)
    url = f"https://{host}/" if port == 443 else f"https://{host}:{port}/"
    result = sdk_sandbox.run_command(
        http_json_command(url, timeout=timeout, attempts=3),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, request_timeout=timeout),
    )
    assert_command_ok(result)
    first_line = result.stdout.splitlines()[0] if result.stdout else ""
    assert first_line.startswith("STATUS:"), (
        f"{url} should succeed; stdout={result.stdout[:300]!r} stderr={result.stderr[:200]!r}"
    )
    status = int(first_line.split(":", 1)[1])
    assert status != 403 and status < 500, (
        f"{url} returned unexpected status {status}; stdout={result.stdout[:300]!r}"
    )


@pytest.mark.requires_capability(NETWORK_DNS_ALLOW)
@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={"allow_out": [f"{DOMAIN}:{DOMAIN_HTTPS_PORT}:https"]},
)
def test_domain_https_port_entry_opens_only_that_port(sdk_sandbox, sdk_e2e_config):
    """``<domain>:<port>:https`` steers only that port to CubeEgress and enforces SNI/Host."""
    timeout = sdk_e2e_config.network_probe_timeout

    _assert_https_reachable(sdk_sandbox, sdk_e2e_config, DOMAIN, DOMAIN_HTTPS_PORT)

    blocked_url = (
        f"https://{BLOCKED_DOMAIN}/"
        if DOMAIN_HTTPS_PORT == 443
        else f"https://{BLOCKED_DOMAIN}:{DOMAIN_HTTPS_PORT}/"
    )
    blocked_domain = sdk_sandbox.run_command(
        http_json_command(blocked_url, timeout=L7_HTTP_TIMEOUT, attempts=1),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    assert_http_blocked(blocked_domain, blocked_url)

    resolved = _run(sdk_sandbox, sdk_e2e_config, _resolve_command(DOMAIN))
    assert_command_ok(resolved)
    ip = resolved.stdout.strip()
    assert ip and not ip.startswith("ERROR:"), (
        f"{DOMAIN} should resolve; stdout={resolved.stdout!r}"
    )
    assert_tcp_blocked(
        _run(
            sdk_sandbox,
            sdk_e2e_config,
            tcp_probe_command(host=ip, port=DOMAIN_OTHER_TCP_PORT, timeout=timeout),
        ),
        ip,
        DOMAIN_OTHER_TCP_PORT,
    )


@pytest.mark.requires_capability(NETWORK_DNS_ALLOW)
@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={"allow_out": [f"{DOMAIN}:{DOMAIN_HTTPS_PORT}:tls"]},
)
def test_domain_tls_port_entry_passthrough_without_mitm(sdk_sandbox, sdk_e2e_config):
    """``<domain>:<port>:tls`` steers to stream SNI passthrough without MITM termination."""
    timeout = sdk_e2e_config.network_probe_timeout

    _assert_https_reachable(sdk_sandbox, sdk_e2e_config, DOMAIN, DOMAIN_HTTPS_PORT)

    # Confirm the leaf cert is NOT issued by CubeEgress MITM CA (passthrough).
    issuer_res = sdk_sandbox.run_command(
        tls_issuer_command(DOMAIN, port=DOMAIN_HTTPS_PORT, timeout=L7_HTTP_TIMEOUT),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    assert_command_ok(issuer_res)
    line = issuer_res.stdout.strip()
    assert line.startswith("ISSUER:") and not line.startswith("ISSUER:ERROR:"), (
        f"expected peer leaf issuer from {DOMAIN}:{DOMAIN_HTTPS_PORT}; "
        f"stdout={issuer_res.stdout!r} stderr={issuer_res.stderr!r}"
    )
    issuer = line[len("ISSUER:") :]
    assert not is_mitm_ca_issuer(issuer), (
        f"scheme=tls must pass through upstream cert without MITM; got issuer={issuer!r}"
    )

    blocked_url = (
        f"https://{BLOCKED_DOMAIN}/"
        if DOMAIN_HTTPS_PORT == 443
        else f"https://{BLOCKED_DOMAIN}:{DOMAIN_HTTPS_PORT}/"
    )
    blocked_domain = sdk_sandbox.run_command(
        http_json_command(blocked_url, timeout=L7_HTTP_TIMEOUT, attempts=1),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    assert_http_blocked(blocked_domain, blocked_url)

    resolved = _run(sdk_sandbox, sdk_e2e_config, _resolve_command(DOMAIN))
    assert_command_ok(resolved)
    ip = resolved.stdout.strip()
    assert ip and not ip.startswith("ERROR:"), (
        f"{DOMAIN} should resolve; stdout={resolved.stdout!r}"
    )
    assert_tcp_blocked(
        _run(
            sdk_sandbox,
            sdk_e2e_config,
            tcp_probe_command(host=ip, port=DOMAIN_OTHER_TCP_PORT, timeout=timeout),
        ),
        ip,
        DOMAIN_OTHER_TCP_PORT,
    )


@pytest.mark.parametrize(
    "target",
    [
        "183.60.83.19:53",
        "183.60.83.19:tcp",
        "183.60.83.19:0:icmp",
        "183.60.83.0/24:53:udp",
        "183.60.83.19:99999:tcp",
        "183.60.83.19:443:https",
        "183.60.83.19:443:tls",
        "example.com:443:tcp",
        "example.com:53:udp",
        "example.com:icmp",
    ],
)
def test_malformed_port_scoped_entry_is_rejected_at_create(sdk_backend, sdk_e2e_config, target):
    if not sdk_e2e_config.cube_template_id:
        pytest.skip("a CubeSandbox template is required for SDK E2E create")

    adapter = None
    try:
        with pytest.raises(Exception) as exc_info:
            adapter = create_adapter(
                sdk_backend,
                sdk_e2e_config,
                metadata={
                    "test_suite": "sdk_compat",
                    "test_backend": sdk_backend,
                    "test_case": "malformed_port_scoped_entry",
                },
                create_options={
                    "network": {"allow_out": [target], "deny_out": ["0.0.0.0/0"]},
                },
            )
        message = str(exc_info.value)
        assert "allow_out" in message or "invalid" in message.lower(), (
            f"create failure should mention the allow_out target; got={message!r}"
        )
    finally:
        if adapter is not None:
            safe_kill(adapter, sdk_e2e_config)

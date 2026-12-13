# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0

"""Domain allow_out under static L7 port steering (exact and leading ``*.`` wildcard)."""

from __future__ import annotations

import os

import pytest
from framework.assertions import assert_command_ok
from framework.capabilities import NETWORK_DNS_ALLOW
from framework.l7_egress import L7_HTTP_TIMEOUT, l7_command_timeout

ALLOWED_DOMAIN = os.environ.get("SDK_E2E_DNS_ALLOW_DOMAIN", "example.com")
ALLOWED_WILDCARD = os.environ.get("SDK_E2E_DNS_ALLOW_WILDCARD", "*.example.com")
WILDCARD_SUBDOMAIN = os.environ.get(
    "SDK_E2E_DNS_ALLOW_WILDCARD_SUBDOMAIN",
    "www.example.com",
)
BLOCKED_DOMAIN = os.environ.get("SDK_E2E_DNS_ALLOW_BLOCKED_DOMAIN", "one.one.one.one")
DOMAIN_TCP_PORT = int(os.environ.get("SDK_E2E_DNS_ALLOW_TCP_PORT", "443"))

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.sdk_compat,
    pytest.mark.network,
    pytest.mark.p1,
    pytest.mark.requires_internet,
    pytest.mark.requires_capability(NETWORK_DNS_ALLOW),
]


def _resolve_and_l7_probe_command(
    host: str,
    port: int,
    timeout: int,
    *,
    resolve_attempts: int = 3,
    request_attempts: int = 1,
) -> str:
    """Resolve *host*, print addrs, then send a real HTTP/HTTPS request carrying SNI/Host.

    Under static L7 port steering, TCP/80 and TCP/443 are TPROXY'd to CubeEgress
    before TLS ClientHello / HTTP parsing, so a bare TCP ``connect_ex`` would
    succeed against the transparent proxy socket even for blocked domains.
    Enforcing domain policy requires probing at the TLS/HTTP layer (SNI + Host).
    """
    scheme = "http" if port == 80 else "https"
    default_port = 80 if scheme == "http" else 443
    url = f"{scheme}://{host}/" if port == default_port else f"{scheme}://{host}:{port}/"
    return (
        "python3 - <<'PY'\n"
        "import socket, ssl, time, urllib.error, urllib.request\n"
        f"host = {host!r}\n"
        f"port = {port!r}\n"
        f"url = {url!r}\n"
        f"timeout = {timeout!r}\n"
        f"resolve_attempts = {resolve_attempts!r}\n"
        f"request_attempts = {request_attempts!r}\n"
        "infos = None\n"
        "last = None\n"
        "for attempt in range(resolve_attempts):\n"
        "    try:\n"
        "        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)\n"
        "        break\n"
        "    except Exception as exc:\n"
        "        last = exc\n"
        "        if attempt + 1 < resolve_attempts:\n"
        "            time.sleep(min(2 ** attempt, 5))\n"
        "if infos is None:\n"
        "    print(f'RESOLVE:ERROR:{type(last).__name__}:{last}')\n"
        "    raise SystemExit(0)\n"
        "addrs = [sockaddr[0] for family, _, _, _, sockaddr in infos if family == socket.AF_INET]\n"
        "print('RESOLVED:' + ','.join(dict.fromkeys(addrs)))\n"
        "if not addrs:\n"
        "    print('PROBE:ERROR:no_ipv4')\n"
        "    raise SystemExit(0)\n"
        "ctx = ssl._create_unverified_context()\n"
        "req_err = None\n"
        "for attempt in range(request_attempts):\n"
        "    try:\n"
        "        req = urllib.request.Request(url, method='GET', headers={'User-Agent': 'curl/8.0'})\n"
        "        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:\n"
        "            print(f'PROBE:STATUS:{resp.status}')\n"
        "        break\n"
        "    except urllib.error.HTTPError as exc:\n"
        "        if exc.code in (502, 504) and attempt + 1 < request_attempts:\n"
        "            exc.close()\n"
        "            time.sleep(min(2 ** attempt, 5))\n"
        "            continue\n"
        "        print(f'PROBE:STATUS:{exc.code}')\n"
        "        break\n"
        "    except Exception as exc:\n"
        "        req_err = exc\n"
        "        if attempt + 1 < request_attempts:\n"
        "            time.sleep(min(2 ** attempt, 5))\n"
        "else:\n"
        "    print(f'PROBE:ERROR:{type(req_err).__name__}:{req_err}')\n"
        "PY"
    )


def _assert_domain_reachable(result, host: str) -> None:
    assert_command_ok(result)
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    resolve_err = next((line for line in lines if line.startswith("RESOLVE:ERROR:")), "")
    assert not resolve_err, (
        f"{host} DNS resolve failed inside sandbox (not a policy verdict); "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    resolved = next((line for line in lines if line.startswith("RESOLVED:")), "")
    probe = next((line for line in lines if line.startswith("PROBE:")), "")
    assert resolved.startswith("RESOLVED:") and resolved != "RESOLVED:", (
        f"{host} should resolve inside sandbox; "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert probe.startswith("PROBE:STATUS:"), (
        f"{host}:{DOMAIN_TCP_PORT} should be reachable through CubeEgress; "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    status = int(probe.split(":", 2)[2])
    assert status != 403 and status < 500, (
        f"{host}:{DOMAIN_TCP_PORT} returned unexpected status {status}; "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )


def _assert_domain_blocked_after_resolve(result, host: str) -> None:
    """DNS resolves, then CubeEgress rejects the TLS handshake (SNI precheck) or returns 403."""
    assert_command_ok(result)
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    resolve_err = next((line for line in lines if line.startswith("RESOLVE:ERROR:")), "")
    assert not resolve_err, (
        f"{host} DNS resolve failed inside sandbox (cannot judge L7 policy); "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    probe = next((line for line in lines if line.startswith("PROBE:")), "")
    blocked = probe == "PROBE:STATUS:403" or probe.startswith("PROBE:ERROR:")
    assert blocked, (
        f"{host}:{DOMAIN_TCP_PORT} should be blocked by CubeEgress (TLS reject or 403); "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "allow_out": [ALLOWED_DOMAIN],
        "deny_out": ["0.0.0.0/0"],
    },
)
def test_domain_allow_out_learns_dns_and_blocks_others(sdk_sandbox, sdk_e2e_config):
    """Exact domain allow_out permits matching SNI/Host and blocks other domains."""
    timeout = max(sdk_e2e_config.network_probe_timeout, L7_HTTP_TIMEOUT)
    allowed = sdk_sandbox.run_command(
        _resolve_and_l7_probe_command(
            ALLOWED_DOMAIN,
            DOMAIN_TCP_PORT,
            timeout,
            request_attempts=3,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, request_timeout=timeout),
    )
    _assert_domain_reachable(allowed, ALLOWED_DOMAIN)

    blocked = sdk_sandbox.run_command(
        _resolve_and_l7_probe_command(
            BLOCKED_DOMAIN,
            DOMAIN_TCP_PORT,
            timeout,
            request_attempts=1,
        ),
        timeout=l7_command_timeout(
            sdk_e2e_config.command_timeout, request_timeout=timeout, attempts=1
        ),
    )
    _assert_domain_blocked_after_resolve(blocked, BLOCKED_DOMAIN)


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "allow_out": [ALLOWED_WILDCARD],
        "deny_out": ["0.0.0.0/0"],
    },
)
def test_wildcard_domain_allow_matches_subdomain_not_apex(sdk_sandbox, sdk_e2e_config):
    """``*.example.com`` matches subdomain; apex and unrelated domains are rejected."""
    timeout = max(sdk_e2e_config.network_probe_timeout, L7_HTTP_TIMEOUT)
    apex = sdk_sandbox.run_command(
        _resolve_and_l7_probe_command(
            ALLOWED_DOMAIN,
            DOMAIN_TCP_PORT,
            timeout,
            request_attempts=1,
        ),
        timeout=l7_command_timeout(
            sdk_e2e_config.command_timeout, request_timeout=timeout, attempts=1
        ),
    )
    _assert_domain_blocked_after_resolve(apex, ALLOWED_DOMAIN)

    subdomain = sdk_sandbox.run_command(
        _resolve_and_l7_probe_command(
            WILDCARD_SUBDOMAIN,
            DOMAIN_TCP_PORT,
            timeout,
            request_attempts=3,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, request_timeout=timeout),
    )
    _assert_domain_reachable(subdomain, WILDCARD_SUBDOMAIN)

    other = sdk_sandbox.run_command(
        _resolve_and_l7_probe_command(
            BLOCKED_DOMAIN,
            DOMAIN_TCP_PORT,
            timeout,
            request_attempts=1,
        ),
        timeout=l7_command_timeout(
            sdk_e2e_config.command_timeout, request_timeout=timeout, attempts=1
        ),
    )
    _assert_domain_blocked_after_resolve(other, BLOCKED_DOMAIN)

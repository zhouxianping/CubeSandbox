# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0

"""E2E coverage for static L7 port steering, ``scheme="tls"`` passthrough,
and cross-rule validation invariants introduced with port-steered egress.
"""

from __future__ import annotations

import os

import pytest
from adapters import create_adapter
from framework.assertions import assert_command_ok
from framework.capabilities import (
    NETWORK_L7_CUSTOM_PORT,
    NETWORK_L7_EGRESS,
    capabilities_for_backend,
)
from framework.cleanup import safe_kill
from framework.config import SdkE2EConfig
from framework.l7_egress import (
    L7_HTTP_TIMEOUT,
    assert_http_blocked,
    http_json_command,
    is_mitm_ca_issuer,
    l7_command_timeout,
    tls_issuer_command,
)
from framework.network_probe import assert_tcp_blocked, tcp_probe_command

TLS_ALLOW_HOST = os.environ.get("SDK_E2E_TLS_PASSTHROUGH_HOST", "example.com")
TLS_BLOCKED_HOST = os.environ.get("SDK_E2E_DNS_ALLOW_BLOCKED_DOMAIN", "one.one.one.one")
TLS_PORT = int(os.environ.get("SDK_E2E_TLS_PASSTHROUGH_PORT", "443"))
NON_STEERED_PORT = int(os.environ.get("SDK_E2E_PORT_SCOPED_DOMAIN_OTHER_PORT", "80"))

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.sdk_compat,
    pytest.mark.network,
    pytest.mark.p1,
    pytest.mark.requires_capability(NETWORK_L7_EGRESS),
    pytest.mark.requires_capability(NETWORK_L7_CUSTOM_PORT),
]


def _skip_without_capabilities(backend: str) -> None:
    caps = capabilities_for_backend(backend)
    for cap in (NETWORK_L7_EGRESS, NETWORK_L7_CUSTOM_PORT):
        if cap not in caps:
            pytest.skip(f"backend {backend!r} does not support {cap}")


def _assert_create_rejected(
    sdk_backend: str,
    sdk_e2e_config: SdkE2EConfig,
    *,
    case_name: str,
    create_options: dict,
    expected_substrings: tuple[str, ...],
) -> None:
    _skip_without_capabilities(sdk_backend)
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
                    "test_case": case_name,
                },
                create_options=create_options,
            )
        message = str(exc_info.value).lower()
        assert any(token in message for token in expected_substrings), (
            f"expected error mentioning one of {expected_substrings!r}; got={exc_info.value!r}"
        )
    finally:
        if adapter is not None:
            safe_kill(adapter, sdk_e2e_config)


@pytest.mark.requires_internet
@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            {
                "name": "tls_passthrough_example",
                "match": {"scheme": "tls", "sni": TLS_ALLOW_HOST, "port": TLS_PORT},
                "action": {"allow": True},
            },
        ],
    },
)
def test_tls_passthrough_rule_forwards_upstream_cert_and_blocks_other_sni(
    sdk_sandbox, sdk_e2e_config
):
    """A ``scheme="tls"`` rule steers to :8444 SNI passthrough without TLS MITM."""
    url = f"https://{TLS_ALLOW_HOST}/" if TLS_PORT == 443 else f"https://{TLS_ALLOW_HOST}:{TLS_PORT}/"
    allowed = sdk_sandbox.run_command(
        http_json_command(url, timeout=L7_HTTP_TIMEOUT, attempts=3),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    assert_command_ok(allowed)
    first_line = allowed.stdout.splitlines()[0] if allowed.stdout else ""
    assert first_line.startswith("STATUS:"), (
        f"TLS passthrough request to {url} should succeed; "
        f"stdout={allowed.stdout[:300]!r} stderr={allowed.stderr[:200]!r}"
    )
    status = int(first_line.split(":", 1)[1])
    assert status != 403 and status < 500, (
        f"unexpected status {status} from {url}; stdout={allowed.stdout[:300]!r}"
    )

    # Verify the leaf cert comes from the real upstream CA, NOT CubeEgress MITM CA.
    issuer_res = sdk_sandbox.run_command(
        tls_issuer_command(TLS_ALLOW_HOST, port=TLS_PORT, timeout=L7_HTTP_TIMEOUT),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    assert_command_ok(issuer_res)
    line = issuer_res.stdout.strip()
    assert line.startswith("ISSUER:") and not line.startswith("ISSUER:ERROR:"), (
        f"expected peer leaf issuer from {TLS_ALLOW_HOST}:{TLS_PORT}; "
        f"stdout={issuer_res.stdout!r} stderr={issuer_res.stderr!r}"
    )
    issuer = line[len("ISSUER:") :]
    assert not is_mitm_ca_issuer(issuer), (
        f"scheme='tls' must NOT terminate TLS with CubeEgress MITM CA; got issuer={issuer!r}"
    )

    # Unmatched SNI on the same steered port must be rejected at stream preread.
    blocked_url = (
        f"https://{TLS_BLOCKED_HOST}/"
        if TLS_PORT == 443
        else f"https://{TLS_BLOCKED_HOST}:{TLS_PORT}/"
    )
    blocked = sdk_sandbox.run_command(
        http_json_command(blocked_url, timeout=L7_HTTP_TIMEOUT, attempts=1),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    assert_http_blocked(blocked, blocked_url)

    # Non-steered port (80) stays closed at L4 under deny-all.
    l4_blocked = sdk_sandbox.run_command(
        tcp_probe_command(
            host=TLS_ALLOW_HOST,
            port=NON_STEERED_PORT,
            timeout=sdk_e2e_config.network_probe_timeout,
        ),
        timeout=sdk_e2e_config.command_timeout,
    )
    assert_tcp_blocked(l4_blocked, TLS_ALLOW_HOST, NON_STEERED_PORT)


@pytest.mark.parametrize(
    ("case_name", "rule", "expected_substrings"),
    [
        (
            "tls_missing_port",
            {
                "name": "bad_tls_no_port",
                "match": {"scheme": "tls", "sni": "example.com"},
                "action": {"allow": True},
            },
            ("tls", "port"),
        ),
        (
            "tls_forbids_host",
            {
                "name": "bad_tls_host",
                "match": {"scheme": "tls", "sni": "example.com", "host": "example.com", "port": 9443},
                "action": {"allow": True},
            },
            ("tls", "host"),
        ),
        (
            "tls_forbids_method",
            {
                "name": "bad_tls_method",
                "match": {"scheme": "tls", "sni": "example.com", "port": 9443, "method": ["GET"]},
                "action": {"allow": True},
            },
            ("tls", "method"),
        ),
        (
            "tls_forbids_path",
            {
                "name": "bad_tls_path",
                "match": {"scheme": "tls", "sni": "example.com", "port": 9443, "path": "/v1"},
                "action": {"allow": True},
            },
            ("tls", "path"),
        ),
        (
            "tls_forbids_inject",
            {
                "name": "bad_tls_inject",
                "match": {"scheme": "tls", "sni": "example.com", "port": 9443},
                "action": {
                    "allow": True,
                    "inject": [{"header": "Authorization", "secret": "unused"}],
                },
            },
            ("tls", "inject"),
        ),
    ],
)
def test_tls_scheme_invalid_shapes_are_rejected_at_create(
    sdk_backend: str,
    sdk_e2e_config: SdkE2EConfig,
    case_name: str,
    rule: dict,
    expected_substrings: tuple[str, ...],
):
    """``scheme="tls"`` requires an explicit port and forbids HTTP-only match/inject fields."""
    _assert_create_rejected(
        sdk_backend,
        sdk_e2e_config,
        case_name=case_name,
        create_options={
            "allow_internet_access": False,
            "network": {"rules": [rule]},
        },
        expected_substrings=expected_substrings,
    )


def test_conflicting_schemes_on_same_port_rejected_at_create(
    sdk_backend: str, sdk_e2e_config: SdkE2EConfig
):
    """Two rules / allow_out entries on the same sandbox port cannot use different schemes."""
    _assert_create_rejected(
        sdk_backend,
        sdk_e2e_config,
        case_name="conflicting_port_schemes",
        create_options={
            "allow_internet_access": False,
            "network": {
                "allow_out": ["a.example.com:8443:https"],
                "rules": [
                    {
                        "name": "tls_same_port",
                        "match": {"scheme": "tls", "sni": "b.example.com", "port": 8443},
                        "action": {"allow": True},
                    }
                ],
            },
        },
        expected_substrings=("conflict", "scheme", "8443"),
    )


def test_exceeding_8_steered_ports_rejected_at_create(
    sdk_backend: str, sdk_e2e_config: SdkE2EConfig
):
    """A sandbox can steer at most 8 distinct L7/TLS ports."""
    _assert_create_rejected(
        sdk_backend,
        sdk_e2e_config,
        case_name="exceed_8_steered_ports",
        create_options={
            "allow_internet_access": False,
            "network": {
                "allow_out": [f"p{i}.example.com:{8001 + i}:https" for i in range(9)],
            },
        },
        expected_substrings=("8", "port", "max", "limit", "exceed"),
    )


def test_allow_out_domain_and_rules_overlap_rejected_at_create(
    sdk_backend: str, sdk_e2e_config: SdkE2EConfig
):
    """An ``allow_out`` domain overlapping ``network.rules`` on the same port is rejected (400)."""
    _assert_create_rejected(
        sdk_backend,
        sdk_e2e_config,
        case_name="allow_out_rules_domain_overlap",
        create_options={
            "allow_internet_access": False,
            "network": {
                "allow_out": ["*.example.com:9443:tls"],
                "rules": [
                    {
                        "name": "overlap_rule",
                        "match": {"scheme": "tls", "sni": "grpc.example.com", "port": 9443},
                        "action": {"allow": True},
                    }
                ],
            },
        },
        expected_substrings=("overlap", "conflict", "rules"),
    )


@pytest.mark.parametrize(
    ("case_name", "network"),
    [
        ("allow_out_domain_without_deny_all", {"allow_out": ["example.com"]}),
        ("allow_out_port_domain_without_deny_all", {"allow_out": ["example.com:8443:https"]}),
        (
            "rules_without_deny_all",
            {
                "rules": [
                    {
                        "name": "allow_example",
                        "match": {"scheme": "https", "sni": "example.com"},
                        "action": {"allow": True},
                    }
                ]
            },
        ),
    ],
)
def test_domains_or_rules_require_deny_all_at_create(
    sdk_backend: str,
    sdk_e2e_config: SdkE2EConfig,
    case_name: str,
    network: dict,
):
    """Domain ``allow_out`` and ``network.rules`` require deny-all (``allow_internet_access=False`` or ``0.0.0.0/0``)."""
    _assert_create_rejected(
        sdk_backend,
        sdk_e2e_config,
        case_name=case_name,
        create_options={
            "allow_internet_access": True,
            "network": network,
        },
        expected_substrings=("0.0.0.0/0", "deny", "allow_internet_access", "public"),
    )

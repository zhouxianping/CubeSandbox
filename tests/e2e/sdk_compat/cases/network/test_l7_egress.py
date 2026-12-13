# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0

"""CubeEgress L7 rules: inject, first-match, deny, TLS MITM CA, SNI/host."""

from __future__ import annotations

import json
import os

import pytest
from framework.assertions import assert_command_ok
from framework.capabilities import NETWORK_L7_EGRESS
from framework.l7_egress import (
    L7_ATTEMPTS,
    L7_HTTP_TIMEOUT,
    MITM_CA_CN,
    assert_http_blocked,
    http_json_command,
    is_mitm_ca_issuer,
    l7_command_timeout,
    raw_https_request_command,
    tls_issuer_command,
)

HTTPBUN_HOST = os.environ.get("SDK_E2E_L7_ECHO_HOST", "httpbun.com")
OTHER_HOST = os.environ.get("SDK_E2E_L7_OTHER_HOST", "example.com")
INJECT_HEADER = os.environ.get("SDK_E2E_L7_INJECT_HEADER", "X-Cube-E2E-Inject")
INJECT_SECRET = os.environ.get(
    "SDK_E2E_L7_INJECT_SECRET", "e2e-inject-secret-not-a-real-key"
)
pytestmark = [
    pytest.mark.e2e,
    pytest.mark.sdk_compat,
    pytest.mark.network,
    pytest.mark.p1,
    pytest.mark.requires_internet,
    pytest.mark.requires_capability(NETWORK_L7_EGRESS),
]


def _https_rule(
    name: str,
    *,
    host: str,
    allow: bool,
    path: str | None = None,
    method: list[str] | None = None,
    inject: list[dict] | None = None,
) -> dict:
    match: dict = {"scheme": "https", "sni": host, "host": host}
    if path is not None:
        match["path"] = path
    if method is not None:
        match["method"] = method
    action: dict = {"allow": allow}
    if inject is not None:
        action["inject"] = inject
    return {"name": name, "match": match, "action": action}


def _parse_status_and_body(result) -> tuple[int | None, str]:
    assert_command_ok(result)
    text = result.stdout
    assert not text.startswith("ERROR:"), (
        f"HTTPS request failed inside sandbox; stdout={text!r} stderr={result.stderr!r}"
    )
    lines = text.splitlines()
    assert lines and lines[0].startswith("STATUS:"), (
        f"expected STATUS: line; stdout={text!r} stderr={result.stderr!r}"
    )
    status = int(lines[0].split(":", 1)[1])
    return status, "\n".join(lines[1:])


def _headers_from_httpbun(body: str, *, status: int | None = None) -> dict[str, str]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"httpbun response was not JSON; status={status} body={body[:200]!r}: {exc}"
        ) from exc
    raw = data.get("headers") or data
    if not isinstance(raw, dict):
        raise AssertionError(
            f"unexpected httpbun body; status={status} body={body[:200]!r}"
        )
    return {str(k): str(v) for k, v in raw.items()}


def _header_ci(headers: dict[str, str], name: str) -> str | None:
    want = name.lower()
    for key, value in headers.items():
        if key.lower() == want:
            return value
    return None


def _tls_issuer_command(
    host: str, timeout: int = 15, attempts: int = L7_ATTEMPTS
) -> str:
    return tls_issuer_command(host, port=443, timeout=timeout, attempts=attempts)


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            _https_rule(
                "inject_httpbun_headers",
                host=HTTPBUN_HOST,
                allow=True,
                path="/headers",
                method=["GET"],
                inject=[
                    {
                        "header": INJECT_HEADER,
                        "secret": INJECT_SECRET,
                    }
                ],
            ),
        ],
    },
)
def test_l7_credential_inject_visible_on_httpbun(sdk_sandbox, sdk_e2e_config):
    """CubeEgress injects header; httpbun echoes it (secret never in VM env)."""
    env_dump = sdk_sandbox.run_command(
        "env",
        timeout=sdk_e2e_config.command_timeout,
    )
    assert_command_ok(env_dump)
    assert INJECT_SECRET not in env_dump.stdout, (
        "inject secret must not appear in the sandbox environment"
    )

    result = sdk_sandbox.run_command(
        http_json_command(
            f"https://{HTTPBUN_HOST}/headers",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    status, body = _parse_status_and_body(result)
    assert status == 200, (
        f"expected 200 from httpbun; status={status} body={body[:200]!r}"
    )
    headers = _headers_from_httpbun(body, status=status)
    assert _header_ci(headers, INJECT_HEADER) == INJECT_SECRET, (
        f"injected header {INJECT_HEADER!r} missing or wrong; headers={headers!r}"
    )


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            # First match wins: allow /headers despite a later deny for the same path.
            _https_rule(
                "allow_headers_first",
                host=HTTPBUN_HOST,
                allow=True,
                path="/headers",
                method=["GET"],
            ),
            _https_rule(
                "deny_headers_second",
                host=HTTPBUN_HOST,
                allow=False,
                path="/headers",
                method=["GET"],
            ),
            # First match wins: deny /get despite a later allow.
            _https_rule(
                "deny_get_first",
                host=HTTPBUN_HOST,
                allow=False,
                path="/get",
                method=["GET"],
            ),
            _https_rule(
                "allow_get_second",
                host=HTTPBUN_HOST,
                allow=True,
                path="/get",
                method=["GET"],
            ),
        ],
    },
)
def test_l7_first_match_wins(sdk_sandbox, sdk_e2e_config):
    """CubeEgress walks rules in order; first match decides allow/deny."""
    allowed = sdk_sandbox.run_command(
        http_json_command(
            f"https://{HTTPBUN_HOST}/headers",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    status, body = _parse_status_and_body(allowed)
    assert status == 200, (
        f"/headers should hit the first allow rule; status={status} body={body[:200]!r}"
    )

    denied = sdk_sandbox.run_command(
        http_json_command(
            f"https://{HTTPBUN_HOST}/get",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    status, body = _parse_status_and_body(denied)
    assert status == 403, (
        f"/get should hit the first deny rule; status={status} body={body[:200]!r}"
    )


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            _https_rule(
                "allow_headers_only",
                host=HTTPBUN_HOST,
                allow=True,
                path="/headers",
                method=["GET"],
            ),
            _https_rule(
                "deny_anything_explicit",
                host=HTTPBUN_HOST,
                allow=False,
                path="/anything",
                method=["GET"],
            ),
        ],
    },
)
def test_l7_deny_and_unmatched_are_blocked(sdk_sandbox, sdk_e2e_config):
    """Explicit deny and no-rule-match both return HTTP 403."""
    ok = sdk_sandbox.run_command(
        http_json_command(
            f"https://{HTTPBUN_HOST}/headers",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    status, _ = _parse_status_and_body(ok)
    assert status == 200

    explicit_deny = sdk_sandbox.run_command(
        http_json_command(
            f"https://{HTTPBUN_HOST}/anything",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    status, body = _parse_status_and_body(explicit_deny)
    assert status == 403, (
        f"explicit deny should return 403; status={status} body={body[:200]!r}"
    )

    unmatched = sdk_sandbox.run_command(
        http_json_command(
            f"https://{HTTPBUN_HOST}/get",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    status, body = _parse_status_and_body(unmatched)
    assert status == 403, (
        f"unmatched path should return 403 under L7 default-deny; "
        f"status={status} body={body[:200]!r}"
    )


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            # No path/method: this probe only does a TLS handshake with SNI
            # (no HTTP request). CubeEgress MITMs at SNI/TLS before L7 HTTP
            # match fields apply. Requires ``openssl`` in the guest image.
            _https_rule(
                "mitm_httpbun",
                host=HTTPBUN_HOST,
                allow=True,
            ),
        ],
    },
)
def test_l7_tls_mitm_issuer_is_cube_egress_ca(sdk_sandbox, sdk_e2e_config):
    """Peer cert issuer is CubeEgress CA after SNI-layer MITM (needs openssl)."""
    result = sdk_sandbox.run_command(
        _tls_issuer_command(HTTPBUN_HOST, timeout=L7_HTTP_TIMEOUT),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    assert_command_ok(result)
    line = result.stdout.strip()
    assert line.startswith("ISSUER:"), (
        f"expected ISSUER: line; stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    issuer = line[len("ISSUER:") :]
    assert not issuer.startswith("ERROR:"), (
        f"could not read peer certificate issuer inside sandbox "
        f"(openssl missing or failed?): {issuer!r}; "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    # Accept the configured CN, or any CubeEgress-style CA subject.
    assert is_mitm_ca_issuer(issuer, MITM_CA_CN), (
        f"peer certificate issuer should be CubeEgress MITM CA "
        f"(want substring {MITM_CA_CN!r}); got {issuer!r}"
    )


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            _https_rule(
                "allow_httpbun_sni_host",
                host=HTTPBUN_HOST,
                allow=True,
                path="/headers",
                method=["GET"],
            ),
            _https_rule(
                "deny_other_host",
                host=OTHER_HOST,
                allow=False,
                method=["GET"],
            ),
        ],
    },
)
def test_l7_sni_host_match_allow_and_deny(sdk_sandbox, sdk_e2e_config):
    """match.sni/host allow one destination and reject another at TLS precheck or 403."""
    allowed = sdk_sandbox.run_command(
        http_json_command(
            f"https://{HTTPBUN_HOST}/headers",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout),
    )
    status, body = _parse_status_and_body(allowed)
    assert status == 200, (
        f"{HTTPBUN_HOST} should match allow rule; status={status} body={body[:200]!r}"
    )

    denied = sdk_sandbox.run_command(
        http_json_command(
            f"https://{OTHER_HOST}/",
            timeout=L7_HTTP_TIMEOUT,
            attempts=1,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    assert_http_blocked(denied, f"https://{OTHER_HOST}/")


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            _https_rule("allow_httpbun", host=HTTPBUN_HOST, allow=True),
            _https_rule("allow_other", host=OTHER_HOST, allow=True),
        ],
    },
)
def test_l7_https_host_sni_mismatch_returns_403(sdk_sandbox, sdk_e2e_config):
    """HTTPS Host != SNI must be hard-denied (403) even when both domains are allowed."""
    matched = sdk_sandbox.run_command(
        raw_https_request_command(
            HTTPBUN_HOST,
            443,
            sni=HTTPBUN_HOST,
            host_header=HTTPBUN_HOST,
            raw_target="/headers",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    status, body = _parse_status_and_body(matched)
    assert status == 200, (
        f"matching SNI/Host should succeed; status={status} body={body[:200]!r}"
    )

    mismatched = sdk_sandbox.run_command(
        raw_https_request_command(
            HTTPBUN_HOST,
            443,
            sni=HTTPBUN_HOST,
            host_header=OTHER_HOST,
            raw_target="/headers",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    status, body = _parse_status_and_body(mismatched)
    assert status == 403, (
        f"HTTPS Host != SNI must return 403; status={status} body={body[:200]!r}"
    )


@pytest.mark.sandbox_create_options(
    allow_internet_access=False,
    network={
        "rules": [
            _https_rule("deny_other_host", host=OTHER_HOST, allow=False),
            _https_rule(
                "allow_httpbun_headers_only",
                host=HTTPBUN_HOST,
                allow=True,
                path="/headers*",
                method=["GET"],
            ),
        ],
    },
)
def test_l7_trailing_dot_and_ambiguous_path_cannot_bypass_rules(
    sdk_sandbox, sdk_e2e_config
):
    """Trailing dots cannot bypass deny rules; ambiguous paths cannot bypass path rules."""
    # Baseline allowed request succeeds (including benign query string).
    ok = sdk_sandbox.run_command(
        raw_https_request_command(
            HTTPBUN_HOST,
            443,
            sni=HTTPBUN_HOST,
            host_header=HTTPBUN_HOST,
            raw_target="/headers?ok=1",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    status, body = _parse_status_and_body(ok)
    assert status == 200, (
        f"clean /headers?ok=1 should succeed; status={status} body={body[:200]!r}"
    )

    # Trailing-dot FQDN against denied domain must still be blocked.
    denied_dot = sdk_sandbox.run_command(
        raw_https_request_command(
            OTHER_HOST,
            443,
            sni=f"{OTHER_HOST}.",
            host_header=f"{OTHER_HOST}.",
            raw_target="/",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    assert_http_blocked(denied_dot, f"trailing-dot {OTHER_HOST}.")

    # Double trailing dot must be rejected even on an allowed domain.
    double_dot = sdk_sandbox.run_command(
        raw_https_request_command(
            HTTPBUN_HOST,
            443,
            sni=f"{HTTPBUN_HOST}..",
            host_header=f"{HTTPBUN_HOST}..",
            raw_target="/headers",
            timeout=L7_HTTP_TIMEOUT,
        ),
        timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
    )
    assert_http_blocked(double_dot, f"double-dot {HTTPBUN_HOST}..")

    # Parser-differential / ambiguous paths must be rejected with 403.
    for target in (
        "/headers/../anything",
        "/headers%2f..%2fanything",
        "/headers;bypass",
        "//headers",
    ):
        res = sdk_sandbox.run_command(
            raw_https_request_command(
                HTTPBUN_HOST,
                443,
                sni=HTTPBUN_HOST,
                host_header=HTTPBUN_HOST,
                raw_target=target,
                timeout=L7_HTTP_TIMEOUT,
            ),
            timeout=l7_command_timeout(sdk_e2e_config.command_timeout, attempts=1),
        )
        status, body = _parse_status_and_body(res)
        assert status == 403, (
            f"ambiguous path {target!r} must be rejected with 403; "
            f"status={status} body={body[:200]!r}"
        )

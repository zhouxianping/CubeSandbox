# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0
"""End-to-end check that envd's access token protects nodeIP:hostPort.

An exposed port (envd's 49983 included) is DNATed from ``nodeIP:hostPort``
into the sandbox by CubeVS. That path bypasses CubeProxy, so the only thing
stopping an unauthenticated caller is envd's own token check. CubeVS's port
map applies to traffic entering through a sandbox tap (hairpin), so the test
drives the request from a second sandbox rather than from the host:

  A --http--> nodeIP:hostPort(B:49983) --DNAT--> B's envd

and asserts that the request is rejected without the token and accepted with
the token read from CubeMaster. Skipped unless CUBE_TEMPLATE_ID is set.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import urllib.error
import urllib.parse
import urllib.request

import pytest

CUBE_MASTER_URL = os.environ.get("CUBE_MASTER_URL", "http://127.0.0.1:8089")
CUBE_API_URL = os.environ.get("CUBE_API_URL", "http://127.0.0.1:3000")
TEMPLATE_ID = os.environ.get("CUBE_TEMPLATE_ID")
E2B_API_KEY = os.environ.get("E2B_API_KEY", "e2e")
REDIS_ADDR = os.environ.get("CUBE_REDIS_ADDR", "127.0.0.1:6379")
REDIS_PASSWORD = os.environ.get(
    "CUBE_REDIS_PASSWORD",
    os.environ.get("CUBE_SANDBOX_REDIS_PASSWORD", ""),
)
ROUTE_KEY = "cube:v1:shared:sandbox:proxy:"


def _request(method: str, url: str, body=None, headers=None, timeout: int = 30):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw) if raw else None
        except ValueError:
            parsed = raw.decode(errors="replace")
        return e.code, parsed


def _create_sandbox(template_id: str, node_ip: str | None = None) -> str:
    body = {"templateID": template_id, "apiKey": E2B_API_KEY}
    if node_ip:
        # A private node IP is in the always-denied range by default, so let
        # the caller sandbox reach it explicitly.
        body["network"] = {"allowOut": [node_ip]}
    status, data = _request(
        "POST", CUBE_API_URL.rstrip("/") + "/sandboxes", body=body, timeout=120
    )
    assert status in (200, 201), f"create sandbox: HTTP {status}: {data}"
    sandbox_id = (data or {}).get("sandboxID") or (data or {}).get("sandboxId")
    assert sandbox_id, f"no sandboxID in create response: {data}"
    return sandbox_id


def _delete_sandbox(sandbox_id: str) -> None:
    _request(
        "DELETE",
        CUBE_API_URL.rstrip("/") + "/sandboxes/" + urllib.parse.quote(sandbox_id),
        timeout=60,
    )


def _sandbox_info(sandbox_id: str) -> dict:
    url = (
        CUBE_MASTER_URL.rstrip("/")
        + "/cube/sandbox/info?"
        + urllib.parse.urlencode({"sandbox_id": sandbox_id, "instance_type": "cubebox"})
    )
    status, data = _request("GET", url, timeout=30)
    assert status == 200, f"CubeMaster sandbox info: HTTP {status}: {data}"
    for item in (data or {}).get("data", []):
        if item.get("sandbox_id") == sandbox_id:
            return item
    pytest.fail(f"sandbox {sandbox_id} absent from CubeMaster info: {data}")


def _redis_cli(*args: str) -> str:
    cmd = ["redis-cli", "-h", REDIS_ADDR.split(":")[0], "-p", REDIS_ADDR.split(":")[1]]
    if REDIS_PASSWORD:
        cmd += ["-a", REDIS_PASSWORD, "--no-auth-warning"]
    return subprocess.run(
        cmd + list(args), capture_output=True, text=True, timeout=15, check=True
    ).stdout.strip()


def _host_port(sandbox_id: str, container_port: int = 49983) -> str:
    """Read the hostPort CubeMaster assigned for the exposed envd port."""
    value = _redis_cli("HGET", ROUTE_KEY + sandbox_id, str(container_port))
    assert value.isdigit(), (
        f"no hostPort for sandbox {sandbox_id} port {container_port}: {value!r}"
    )
    return value


def _curl_from(sandbox_id: str, url: str, token: str | None) -> tuple[int, str]:
    """Run curl inside a sandbox, returning (curl rc, HTTP code)."""
    parts = ["curl", "-sS", "--max-time", "10", "-o", "/tmp/hp_body", "-w", "%{http_code}"]
    if token:
        parts += ["-H", f"X-Access-Token: {token}"]
    parts.append(url)
    cmd = (
        "out=$(" + " ".join(shlex.quote(p) for p in parts) + " 2>/tmp/hp_err); rc=$?; "
        "printf 'rc=%s code=%s\\n' \"$rc\" \"$out\""
    )
    # The command runner used by the e2e harness: e2b SDK when available,
    # otherwise the local curl path is not meaningful -- caller skips.
    from e2b_code_interpreter import Sandbox

    sb = Sandbox.connect(sandbox_id)
    result = sb.commands.run(cmd, timeout=20)
    first = result.stdout.splitlines()[0] if result.stdout else ""
    if not first.startswith("rc="):
        pytest.fail(f"unexpected curl output: {result.stdout!r} err={result.stderr!r}")
    _, code = first.split("code=", 1)
    return int(first[3:].split()[0]), code


@pytest.mark.skipif(not TEMPLATE_ID, reason="CUBE_TEMPLATE_ID is required for hostPort E2E")
def test_hostport_requires_envd_token():
    info_b = None
    b_id = a_id = None
    try:
        b_id = _create_sandbox(TEMPLATE_ID)
        info_b = _sandbox_info(b_id)
        token = info_b.get("envd_access_token")
        assert token, f"CubeMaster did not return envd_access_token for {b_id}: {info_b}"
        node_ip = info_b["host_ip"]
        host_port = _host_port(b_id)
        url = f"http://{node_ip}:{host_port}/envs"

        a_id = _create_sandbox(TEMPLATE_ID, node_ip=node_ip)
        rc, code = _curl_from(a_id, url, None)
        assert rc == 0 and code == "401", (
            f"hostPort call without token should be 401: rc={rc} code={code}"
        )
        rc, code = _curl_from(a_id, url, token)
        assert rc == 0 and code == "200", (
            f"hostPort call with CubeMaster token should be 200: rc={rc} code={code}"
        )
    finally:
        for sid in (a_id, b_id):
            if sid:
                _delete_sandbox(sid)

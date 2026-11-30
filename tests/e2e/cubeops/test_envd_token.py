# Copyright (c) 2026 Tencent Inc.
# SPDX-License-Identifier: Apache-2.0
"""End-to-end check of the CubeOps -> envd token path.

CubeOps does not use the E2B SDK: it fetches a sandbox's envd access token
from CubeMaster (``GET /cube/sandbox/info``) and sends it as ``X-Access-Token``
on every envd call. Those two facts -- the token is reachable from CubeMaster
and envd only accepts requests carrying it -- are what keep CubeOps working
against a sandbox whose envd runs in sandbox mode.

This test drives that chain end to end against a live deployment:

  1. create a sandbox from a template whose envd runs in sandbox mode
     (``cube.master.components.envd.sandbox-mode=true``);
  2. read the token back from CubeMaster's sandbox-info endpoint, the exact
     call CubeOps makes;
  3. reach envd directly on the sandbox IP and assert that the token from
     step 2 is accepted while an unauthenticated call is rejected.

Run with ``--run-e2e`` (or set ``CUBE_OPS_E2E=1``). Without a template ID the
test is skipped. All knobs come from the environment so it fits the existing
e2e convention; no extra Python dependency is required.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

import pytest

CUBE_MASTER_URL = os.environ.get("CUBE_MASTER_URL", "http://127.0.0.1:8089")
CUBE_API_URL = os.environ.get("CUBE_API_URL", "http://127.0.0.1:3000")
TEMPLATE_ID = os.environ.get("CUBE_TEMPLATE_ID")
E2B_API_KEY = os.environ.get("E2B_API_KEY", "e2e")


def _request(method: str, url: str, body=None, headers=None, timeout: int = 30):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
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


def _create_sandbox(template_id: str) -> str:
    status, data = _request(
        "POST",
        CUBE_API_URL.rstrip("/") + "/sandboxes",
        body={"templateID": template_id, "apiKey": E2B_API_KEY},
        timeout=120,
    )
    assert status in (200, 201), f"create sandbox: HTTP {status}: {data}"
    sandbox_id = (data or {}).get("sandboxID") or (data or {}).get("sandboxId")
    assert sandbox_id, f"create sandbox response has no sandboxID: {data}"
    return sandbox_id


def _delete_sandbox(sandbox_id: str) -> None:
    _request(
        "DELETE",
        CUBE_API_URL.rstrip("/") + "/sandboxes/" + urllib.parse.quote(sandbox_id),
        timeout=60,
    )


def _cube_master_sandbox_info(sandbox_id: str) -> dict:
    """The exact CubeMaster call CubeOps uses to obtain the envd token."""
    url = (
        CUBE_MASTER_URL.rstrip("/")
        + "/cube/sandbox/info?"
        + urllib.parse.urlencode({"sandbox_id": sandbox_id, "instance_type": "cubebox"})
    )
    status, data = _request("GET", url, timeout=30)
    assert status == 200, f"CubeMaster sandbox info: HTTP {status}: {data}"
    return data or {}


def _sandbox_ip(sandbox_id: str) -> str:
    """Read the sandbox IP from CubeMaster, just as the route lookup does."""
    info = _cube_master_sandbox_info(sandbox_id)
    for item in info.get("data", []):
        if item.get("sandbox_id") == sandbox_id and item.get("sandbox_ip"):
            return item["sandbox_ip"]
    pytest.fail(f"no sandbox_ip for {sandbox_id} in CubeMaster info: {info}")


def _envd_get(ip: str, path: str, token: str | None) -> int:
    headers = {}
    if token:
        headers["X-Access-Token"] = token
    status, _ = _request(
        "GET",
        f"http://{ip}:49983{path}",
        headers=headers,
        timeout=15,
    )
    return status


@pytest.mark.skipif(not TEMPLATE_ID, reason="CUBE_TEMPLATE_ID is required for CubeOps envd-token E2E")
def test_cubemaster_token_authorizes_envd():
    sandbox_id = _create_sandbox(TEMPLATE_ID)
    try:
        info = _cube_master_sandbox_info(sandbox_id)
        token = next(
            (
                item.get("envd_access_token")
                for item in info.get("data", [])
                if item.get("sandbox_id") == sandbox_id
            ),
            None,
        )
        assert token, f"CubeMaster did not return envd_access_token for {sandbox_id}: {info}"

        ip = _sandbox_ip(sandbox_id)

        # /health is always open; it only proves envd is reachable.
        assert _envd_get(ip, "/health", None) in (200, 204)

        # Without the token a protected envd rejects the call.
        assert _envd_get(ip, "/envs", None) == 401
        # The token CubeOps just read from CubeMaster is accepted.
        assert _envd_get(ip, "/envs", token) == 200
    finally:
        _delete_sandbox(sandbox_id)

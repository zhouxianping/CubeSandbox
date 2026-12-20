# Platform Global Egress Policy E2E

End-to-end tests for the platform global egress denylist across Cubelet `dynamicconf/conf.yaml` hot-reload and the CubeVS eBPF dataplane (`global_deny_out`).

## Test Files

- `test_framework.py` — Offline checks for editing and restoring the packaged YAML, delayed map updates, timeouts and dump errors. See `Cubelet/cmd/cubecli/commands/network/stage_config_test.go` for policy inheritance on install and upgrade, and `deploy/kubernetes/images/scripts/test-cubelet-policy.sh` for repeated container staging.
- `test_dataplane.py` — Global deny precedence, toggling, clearing a live deny via omitted/`null`/`[]` lists or policy removal, invalid reload and correction, TCP session revocation, UDP/TCP/ICMP, on-demand DNS, L7 and static IP grants beyond eight ports. Optional cases cover operator grants, custom DNS and upgrades.
  The steered HTTP probe requires a 200 with the injected marker before and after the deny. While `global_deny_out` matches, only a transport failure (`ERROR:`) passes; even HTTP 403 fails.
- `test_port_limits.py` — Live policy updates steer all nine ports for domain grants and L7 rules.
- `test_proxy_dns.py` — Hot-reload `common.cube_egress_dns_enabled` on the compute node. The case waits until `GET /admin/v1/ready` reports matching `dns_enabled` and `stream_dns_enabled`, then checks that new requests switch between independent CubeEgress resolution and original-destination forwarding. Teardown restores `conf.yaml`. Do not run this case in parallel on the same node.

## Requirements

- **Use an isolated single-node test environment only.** Tests atomically edit `common.global_egress_policy` and can change traffic for every sandbox on the node. Start with `operator_allow_out: []` so unrelated grants do not affect negative tests.
- Install `pytest` and `PyYAML` for offline checks. Live tests also need the Python SDK dependencies and permission to run `cubevsmapdump --map global_deny_out` on the compute node.
- Running Cubelet and CubeAPI (`:3000`). Set `CUBELET_DYNAMICCONF_PATH` to the compute node's `Cubelet/dynamicconf/conf.yaml` (default `/usr/local/services/cubetoolbox/Cubelet/dynamicconf/conf.yaml`).
- `CUBE_TEMPLATE_ID`: READY template with Python 3, platform DNS and no template network rules. Platform DNS cases first clear `global_deny_out` and resolve `dns.google` in an internet-enabled sandbox to establish the baseline. The first IPv4 resolver must answer UDP/53 and accept TCP/53. Offline sandboxes gain these grants only while a domain policy is present; global deny still wins. The domain grant test requires `GET https://example.com/` to return 2xx or 3xx. After revocation it verifies that the IPv4 address used by the sandbox for that connection is blocked on TCP/443.
- For local traffic checks run on the compute node or set `SDK_E2E_NODE_IP` to the test host's sandbox-reachable IPv4 address. Allow TCP/UDP on ephemeral listener ports and ICMP echo to this host. The ICMP case requires `iputils ping` with `-e` in the sandbox.
- Tests that edit `Cubelet/dynamicconf/conf.yaml` snapshot and restore it in teardown; **do not run in parallel (`-n`) against the same node**.
- `test_proxy_dns.py` also needs public HTTP/HTTPS from CubeEgress, node-local `GET /admin/v1/ready`, and a denylist that does not cover `192.0.2.1` after the case disables enforcement.
- Set `CUBE_API_KEY` if CubeAPI requires authentication. `CUBE_PYTHON_SDK_PATH` can select a Python SDK directory instead of the repository's `sdk/python`.
- Before editing, after valid changes and on restore, tests poll `global_deny_out` until it matches the expected CIDRs. `GLOBAL_EGRESS_RELOAD_TIMEOUT` defaults to `30` seconds. Invalid edits are checked across a full 10-second file check interval. `GLOBAL_EGRESS_PROBE_TIMEOUT` (default `5` seconds) configures the TCP priority probes.

## Run

Hermetic checks only:

```bash
cd tests/e2e/global_egress
python3 -m pytest
```

Regular live run (check the `-rs` output for missing prerequisites such as `conf.yaml`, template, test host IP or `ping`):

```bash
cd tests/e2e/global_egress
CUBELET_DYNAMICCONF_PATH=/usr/local/services/cubetoolbox/Cubelet/dynamicconf/conf.yaml \
CUBE_API_URL=http://127.0.0.1:3000 \
CUBE_TEMPLATE_ID=tpl-xxxxxxxxxxxxxxxxxxxxxxxx \
python3 -m pytest --run-e2e -rs
```

Optional cases, enabled separately in the same environment:

- `CUBE_CUSTOM_DNS_TEMPLATE_ID`: template with explicit IPv4 DNS and no business rules. Its first IPv4 resolver must answer `dns.google` over UDP/53 and accept TCP/53.
- `GLOBAL_EGRESS_DNS_CONTROL_PORT`: a known listening TCP port other than 53 on that resolver. The test verifies reachability when explicitly allowed before checking that custom DNS alone does not authorize it.
- `GLOBAL_EGRESS_RESTART_HOOK`: path to a local executable that restarts Cubelet without recreating sandboxes and waits for Cubelet and CubeEgress to be ready (no arguments, 120-second timeout per call). This test temporarily changes `operator_allow_out` from a CIDR to a TCP port. The existing sandbox retains the old grant until replacement; its clone and a fresh sandbox receive only the current grant. The test also checks global deny and L7 HTTP rejection, then restores the list. The hook runs three times including cleanup. Omit it to avoid restarts.
- `GLOBAL_EGRESS_LEGACY_SANDBOX_ID`: a disposable, running sandbox created before upgrade with an explicit IPv4 resolver recorded in `dnsAllowOutCIDRs` and a domain policy. The test replaces its policy with `allow_out: ["dns.google"]` plus deny-all (no `rules`) and checks UDP/TCP 53 before and after. It does **not** restore the sandbox policy or delete the sandbox; remove it after testing.

### Failed update, restart and clone

Run `python3 -m pytest --run-e2e -k test_policy_recovery_and_clone` on a **dedicated single compute node** with room for the parent and two clones. The test is skipped unless `GLOBAL_EGRESS_RECOVERY_HOOK` points to an executable. It calls `HOOK ACTION PARENT_SANDBOX_ID` (120 seconds per call):

- `stop-egress`: verify the parent is the only workload, prevent other placements and wait for CubeEgress to stop.
- `start-egress`: ensure CubeEgress is ready and restore scheduling. This runs in `finally`, including when `stop-egress` fails; it must be safe to repeat.
- `restart-cubelet`: check isolation again, restart Cubelet without recreating the guest, verify the process changed and wait for both services and scheduling to recover.

The hook owns service and scheduling cleanup on failure. Install `openssl` and allow the test to read `allow_out_v3` via `cubevsmapdump`, Cubelet snapshots (`CUBELET_NETWORK_STATE_DIR`, default `/dev/shm/cubelet/network-runtime/state`), the bootstrap dump (`CUBE_EGRESS_BOOTSTRAP_URL`, default `http://127.0.0.1:9998/v1/policies/dump`) and CubeEgress (`CUBE_EGRESS_ADMIN_URL`, default `http://127.0.0.1:9091`).

The failed update must leave the old policy intact through recovery, restart and the first clone. An explicit retry must advance the revision once, affect the second clone but not the first, and be idempotent on resubmission. The test checks the API, persisted state, bootstrap, HTTP/stream versions, TAP steering and local HTTP/HTTPS traffic. The guest dials the node IP; Host/SNI use `before.<node-ip>.sslip.io` and `after.<node-ip>.sslip.io`, which CubeEgress must resolve back to that origin.

### CubeEgress DNS switch

`test_dns_switch_hot_reload` edits `common.cube_egress_dns_enabled` and needs the same node-local admin URL as the recovery case (`CUBE_EGRESS_ADMIN_URL`, default `http://127.0.0.1:9091`). The compute node and CubeEgress must resolve `SDK_E2E_DNS_ALLOW_DOMAIN` (default `example.com`) on TCP/80 and TCP/443, and must not resolve `SDK_E2E_PROXY_DNS_MISSING_HOST` (default `cube-e2e-nx.invalid`). While DNS is enabled, the guest dials `SDK_E2E_PROXY_DNS_PIN_IP` (default `192.0.2.1`) with the allowed Host or SNI; success means CubeEgress ignored that unreachable destination. The same allowed name with the missing Host must return HTTP 502 or close HTTPS passthrough even though the guest dials the real origin IPv4. After the switch is `false`, those pinned probes must fail and the missing Host must reach the origin. The case first clears the node denylist so the pinned address is not rejected before steering, then restores `conf.yaml`.

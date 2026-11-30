# envd Access Token

Every port a template declares with `--expose-port` — including envd's
`49983` — is also reachable as `<nodeIP>:<hostPort>` from the node network
(see [Sandbox-to-Sandbox Access](/guide/sandbox-to-sandbox)). That path does
not go through CubeProxy, so CubeProxy-side checks such as
[Restrict Public Access](/guide/restrict-public-access) do not apply to it.

To keep envd itself from accepting unauthenticated calls on that path,
Cube Sandbox uses E2B envd's own access token: envd rejects every request
that does not carry the sandbox's token in the `X-Access-Token` header.
The check runs inside the sandbox, so it holds no matter how the request
reached envd.

## How it works

- Every sandbox (create, clone, fork, created from a snapshot) gets its own
  token. The create, connect, resume, fork and get-sandbox responses return
  it as `envdAccessToken`; the list response does not.
- Cube Sandbox publishes the token's SHA-512 on a Firecracker-compatible
  metadata service (MMDS) at `169.254.169.254` that every guest can reach,
  regardless of its egress policy. envd uses it to decide whether a request
  to change its token is authorized.
- When the template's envd runs in sandbox mode (without `-isnotfc`),
  Cubelet sets the token through envd `/init` right after the sandbox
  starts. A clone or fork gets a new token; the source sandbox's token no
  longer works in it.

The Cube Sandbox, E2B Python/JS and Go SDKs read `envdAccessToken` and send
`X-Access-Token` automatically; no code change is needed.

## Which sandboxes are protected

| Template / snapshot | Token returned | envd enforces it |
| --- | --- | --- |
| envd running without `-isnotfc` (templates built after this release) | yes | yes |
| envd running with `-isnotfc` (templates built before this release) | yes | no — rebuild the template |
| no envd | yes | not applicable |
| sandboxes created before the upgrade | no | no |

Whether a template's envd runs in sandbox mode is detected at build time and
recorded as the `cube.master.components.envd.sandbox-mode` annotation.

## Calling envd directly

Clients that bypass the SDK must send the token themselves:

```bash
curl -H "X-Access-Token: $ENVD_ACCESS_TOKEN" \
     http://<nodeIP>:<hostPort>/envs
```

Without it a protected envd answers `401`. `GET /health` stays open.

## Upgrade notes

1. Upgrade Cubelet on every node before rebuilding templates. A template whose
   envd expects the metadata service, scheduled on a node without it, waits
   for the metadata lookup to time out on every `/init`.
2. The metadata service listens on the cube-dev address, TCP port `8254`. If
   the host firewall filters INPUT, allow traffic from the cube-dev interface
   to that port.
3. Rebuild templates whose envd was started with `-isnotfc`. `cube-entrypoint.sh`
   and the injected envd no longer add it; remove it from custom entrypoints.

## Known limits

- **Mixed-version cluster.** A template whose envd expects the metadata
  service, scheduled on a node that has not been upgraded, waits for the
  metadata lookup to time out on every `/init`. There is no technical fallback;
  follow the upgrade order above.
- **Snapshot carries the source token.** A snapshot committed from a sandbox
  contains that sandbox's token in its memory image. Sandboxes created from it
  get their own token, but anyone who can read the snapshot storage can recover
  the source sandbox's token.
- **Clone/fork window.** Between a clone or fork starting and its `/init`
  setting the new token, the child still accepts the source sandbox's token.
  Only callers that already hold the source token can use this window.
- **Plaintext token on the node.** Cubelet keeps the token in the sandbox's
  `OriginalRequest` (in the local bolt store) so a sandbox restart can set the
  same token again. This only applies to sandboxes configured with a restart
  policy. A caller with root on the node can read it — but root can already
  enter the sandbox directly.
- **Leftover Redis keys.** The token key has no TTL. A failed delete is logged
  as a warning and does not fail the destroy, so the key can linger. It belongs
  to a sandbox that no longer exists, so its token cannot be used.
- **Guest-side envd restart.** A process that restarts envd in place (rather
  than through Cubelet's restart policy) leaves it without a token until the
  next `/init`. The metadata service still prevents anyone from setting a
  different token. Detecting and replaying the token in this case is planned
  for a later release.
- **Third-party envd clients.** Clients that bypass the SDK and call a
  protected envd without `X-Access-Token` receive `401`. Update them to read
  `envdAccessToken` and send the header. `GET /health` remains open.
- **Upstream Go envd.** E2B's official envd image also writes the sandbox
  marker, so it is supported. Removing `-isnotfc` additionally enables its
  memory-limit handling, CPU management, OOM watcher and `PinMMDSRoute`
  iptables rule. Those were designed for Firecracker VMs and should be
  regression-tested on the "container inside a VM" deployment before rolling
  out such templates.

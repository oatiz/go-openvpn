# SecureLink compatibility patch branch

This fork maintains the `patched` branch for
[securelink2socks](https://github.com/alkali210/securelink2socks).
Upstream: https://github.com/n0madic/go-openvpn
Base: `12597991e31263f9309a6589dfd63a304349bafc`.
The upstream module path and AGPL-3.0-or-later license remain unchanged.
The complete upstream tree is retained, including separate nested modules.

## Migrated commits

| Fork commit | Original securelink2socks commit | Scope |
| --- | --- | --- |
| `40494e2` | `a6b0883` | Raw PUSH API and regression |
| `ef45132` | `f5cd271` | Opt-in plain control, command records, transport and peer info |
| `85562b3` | `22f39ef` | Handshake records, PUSH continuation, EKM/PRF selection |
| `41852ac` | `226fcea` | Session completion and restart on authorization changes |

All 79 files in the former vendored snapshot were compared byte-for-byte
as Git blobs after migration. Files absent from that snapshot were retained
from upstream, not treated as deletions.

Production delta:

1. Add `Raw string` to public `openvpn.PushReply`, documenting that it excludes
   the `PUSH_REPLY,` prefix and trailing NUL.
2. Copy internal `proto.PushReply.Raw` into that field in PushedOptions.
3. Extract the conversion into private `publicPushReply` for a regression test.
4. Add explicit `AllowPlainControl` config/parser opt-in for OpenVPN control
   framing without tls-auth/tls-crypt. Default parsing still rejects missing
   control protection. The inner TLS certificate policy is independent.
5. Write each NUL-terminated control command with one TLS Write, so native
   OpenVPN's per-record command reader sees a complete command.
6. Advertise the actual TCP/UDP transport and cipher key size in both initial
   and rekey option strings, instead of always UDPv4 and 256 bits.
7. Use native OpenVPN platform names (`win`/`mac`) and advertise `IV_TCPNL=1`,
   consistent with the existing AEAD replay window.
8. Disable Go adaptive TLS record sizing on initial/rekey client connections
   without mutating caller TLS configs; cap KEY_METHOD 2 at one 16 KiB record.
   Native OpenVPN parses peer-info within a single SSL_read result. Long
   synthetic provider fields reproduce the failure before this correction.
9. Assemble bounded PUSH continuation bundles (2 = more, 1 = final) before
   interpreting cipher/IP/ACL. Reject incomplete or malformed sequences.
10. Select TLS-EKM only when pushed via key-derivation/protocol-flags;
    otherwise use the standard OpenVPN KEY_METHOD 2 PRF for AEAD keys.
    Retain/clear pre_master at the correct lifetime and apply the same policy
    during rekey. Add an independent Python HMAC golden and memory AEAD echo
    coverage for PRF; EKM test peers now explicitly advertise their policy.
11. Expose current-session completion/cause for an application-owned supervisor
    with AutoReconnect disabled. Add opt-in RestartOnPush and OnPushReload:
    when OnPushReload is set, post-handshake PUSH_RELOAD_ALL continuation
    bundles are reassembled, parsed, and handed to OnPushReload in place
    without closing the tunnel, failing closed on any reassembly, parse, or
    callback error; post-handshake PUSH_REPLY/PUSH_UPDATE, unhandled
    PUSH_RELOAD_ALL, and loss of the active control stream close the session
    under RestartOnPush. Old TLS readers closed during rekey are excluded.

`raw_push_test.go` verifies that an unknown `app` option survives the internal
parser, public conversion and reconnect callback dispatch. Additional tests
cover plain-control golden bytes, opt-in validation, an in-memory TLS/AEAD ping,
TLS command record boundaries, transport/key-size options and platform names.
These tests do not prove XMU accepts AEAD or that its raw ACL is compatible.

Protocol references used for these corrections:
- [OpenVPN control packet format](https://build.openvpn.net/doxygen/network_protocol.html)
- [OpenVPN 2.6.14 control message reader](https://github.com/OpenVPN/openvpn/blob/v2.6.14/src/openvpn/forward.c)
- [OpenVPN 2.6.14 options string](https://github.com/OpenVPN/openvpn/blob/v2.6.14/src/openvpn/options.c)
- [OpenVPN 2.6.14 peer info](https://github.com/OpenVPN/openvpn/blob/v2.6.14/src/openvpn/ssl.c)

## Restored upstream test coverage

The complete upstream tree also restores `test/auto_reconnect_test.go`, which
was absent from the vendored snapshot. Its synthetic server uses TLS-EKM and
now explicitly advertises `key-derivation tls-ekm` in PUSH, matching the
existing patched session test peers. Both reconnect tests pass with this
fixture correction; no production code was changed during migration.
Docker integration tests remain opt-in via the `integration` build tag.

## Development and validation

Commit changes and their regression tests on `patched`; consumers pin a
specific commit. Publish that commit before updating a consumer's submodule.
Do not rewrite commits already referenced by consumers.

```sh
go test -parallel 1 -timeout 5m ./...
go vet ./...
go -C pkg/netstack test -timeout 5m ./...
```

Tests use synthetic data and local/in-memory peers. The root module does not
include nested modules in `./...`; netstack is checked separately. Session
timing tests have previously timed out under concurrent Windows test load,
so CI limits intra-package test parallelism. No live VPN credentials are used.

The upstream README below its fork notice describes upstream capabilities;
this patch series does not imply that every feature is supported by
securelink2socks or validated against a live SecureLink deployment.

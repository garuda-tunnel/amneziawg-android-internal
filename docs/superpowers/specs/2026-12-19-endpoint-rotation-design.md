# Endpoint rotation across A records (Android)

Status: design, pending approval. Base: upstream `amnezia-vpn/amneziawg-android` at `ff15093b`, amneziawg-go pinned at `v3.1.20260814` (`tunnel/tools/libwg-go/go.mod`).

## Why

A server is reachable on several public IPv4 addresses (all A records of one hostname, DNAT'ed to the same WireGuard server). A single address can stop working for a particular client: ISP block, DPI cutting the flow after the handshake, a dead uplink. The stock client resolves the first IPv4 once at tunnel UP and never changes it, so the tunnel shows "connected" while no traffic flows. The client should notice that inbound traffic stopped and move to the next address on its own.

## Goals

- A per-tunnel "Endpoint rotation" switch, turned on by the user.
- With rotation on, the client resolves **all** IPv4 addresses of the `Endpoint` hostname (CNAME chains included) and, when inbound traffic stops, switches the peer to the next address **in place**: no VPN interface teardown, so TCP sessions inside the tunnel survive.
- When every address is dead, keep cycling silently with backoff; the tunnel stays "connected" in the UI.

## Non-goals

- Windows, iOS, Linux.
- Rotation over AAAA (IPv6).
- Threshold settings in the UI, notifications, per-address statistics, remembering good addresses across restarts.
- Server-side changes (only requirements on the server, see Constraints).

## Anti-goals (failure even if it "works")

- The user sees anything more than one switch.
- A config **without** the flag serializes differently or behaves differently than today.
- Traffic leaking outside the tunnel during rotation.
- A VPN interface flap on every rotation.

## Constraints and prerequisites

- **Server-side keepalive is mandatory.** The server must send `PersistentKeepalive` to the client at an interval no longer than the client's own `PersistentKeepalive` for that peer (the client derives its thresholds from its own value). Without it an idle tunnel looks dead and rotates for nothing.
- **Server-side DNAT.** An in-place switch keeps the client's source port. If several public addresses DNAT to one `server:port`, the conntrack reply tuple collides and the new entry may fail to insert. Deployments must DNAT each public address to a distinct server address, or SNAT at ingress. Infrastructure requirement, not a client task.
- By default the app is not excluded from its own VPN (`GoBackend` calls `addDisallowedApplication` only for `ExcludedApplications`), so the app's DNS traffic goes into the tunnel while it is up. Re-resolution therefore always uses the underlying (non-VPN) network.
- One tunnel is active at a time (`GoBackend.currentTunnel`).
- The Go tunnel-handle table in `libwg-go` is guarded by a lock: a call on a turned-off handle returns "unknown handle" instead of racing with `awgTurnOff`. The rotation monitor therefore never has to block tunnel teardown; it stops itself as soon as its tunnel session is no longer the current one. Handles are never reused within a process (monotonic counter, wraps only after 2^31 activations), so a late call or a stale rollback that names an old handle reaches no other tunnel.
- Rotation is a `GoBackend` (userspace) feature. The kernel-module backend (`AwgQuickBackend`) hands the awg-quick text to the native `awg setconf`, which rejects unknown keys; bringing a rotation-enabled tunnel UP on that backend fails fast with a dedicated `BackendException` reason instead of passing the flag through or silently ignoring it.
- **amneziawg-go is not modified.** Guarantees we rely on, verified in its source at the pinned version (pinned by a test, see Testing):
  - `IpcSet` with an existing peer's `public_key` finds it via `LookupPeer` and does not recreate it (`device/uapi.go:596-601`); `endpoint=` only replaces `peer.endpoint.val` (`:653-661`), keys and session are kept.
  - Roaming stays disabled after an endpoint change: `disableRoaming` is set by `DisableSomeRoamingForBrokenMobileSemantics` (`device/mobilequirks.go`, called from `awgTurnOn`) and only re-evaluated for newly created peers (`uapi.go:566`).
  - `(*Peer).SendHandshakeInitiation(isRetry bool)` is exported (`device/send.go:106`).
  - `rx_bytes` grows only for authenticated handshake (`device/receive.go:425,456`) and transport packets (`:573`); AmneziaWG junk packets and injected garbage do not move it.
  - `IpcGet` and `IpcSetOperation` are serialized by `device.ipcMutex` (`uapi.go:52,235`), so UI statistics and the monitor can call concurrently.
  - Default timers (`device/constants.go`): `RekeyTimeout` 5 s, `RekeyAfterTime` 120 s.

## Definitions

Let `K` be the peer's `PersistentKeepalive` (seconds). `RekeyTimeout` and `RekeyAfterTime` are the `[Interface]` overrides if present, otherwise the amneziawg-go defaults above.

- **Inbound traffic** = growth of the peer's `rx_bytes` (`Statistics.PeerStats.rxBytes`).
- **Link is dead** when either holds:
  1. `rx_bytes` unchanged for `3 × K`;
  2. after at least one handshake: the latest handshake is older than `max(RekeyAfterTime, RejectAfterTime) + 3 × K` (`RejectAfterTime`: `[Interface]` override upper bound, 0 = unset, default 180 s). This covers a one-way block (client to server): server handshake initiations still reach the client and move `rx_bytes`, but the handshake never completes. A healthy idle link may not re-handshake every `RekeyAfterTime`: when the server's keepalives keep postponing the client's own, the client sends nothing, and an initiator re-keys only on receive after `RejectAfterTime - KeepaliveTimeout - RekeyTimeout` (amneziawg-go `keepKeyFreshReceiving`, 165 s with defaults), the responder never re-keys on time. The bound therefore follows `RejectAfterTime`.
  - Trial success is inferred, not attributed to the address: any handshake completed after the switch counts. A response from the previous address arriving right after the switch also counts, while the endpoint stays on the new address (libwg-go enables the roaming guard on Android, `api-android.go` / amneziawg-go `mobilequirks.go`); the next dead-link check corrects it.
- **New address did not come up**: no handshake completed after the switch within `3 × RekeyTimeout` (three initiation attempts). A trial needs a completed handshake, not just `rx_bytes` growth: under a one-way block server initiations still move `rx_bytes`.
- The handshake-age rule (2) measures from the later of the latest handshake and the start of the current address's trial, so a freshly switched address gets a full window.
- **Clocks.** All durations are measured on a monotonic clock (`SystemClock.elapsedRealtime`), so wall-clock corrections cannot stall or fake a decision. The handshake timestamp from amneziawg-go (wall clock) is never compared with the current time; the policy only observes when its value changes and timestamps that observation on the monotonic clock. A handshake observed after the trial deadline because a poll was delayed (e.g. device doze) still counts as success: the address works, the deadline only bounds waiting.
- `RekeyTimeout` / `RekeyAfterTime` overrides whose upper bound is 0 mean "unset" (amneziawg-go treats an all-zero range as unset), so the defaults apply.
- A decrease of `rx_bytes` resets the baseline but is not inbound traffic.

No threshold is a user setting. Fixed constants: poll period 1 s, backoff 5, 10, 20, 40, 60 s (cap), at most 16 addresses taken from one resolution (DNS answer size is external input).

## Behaviour

```
UP of a tunnel with rotation:
  ips = shuffle(first 16 IPv4 addresses of host)   # before establish(), ordinary resolver
  no IPv4 address                       -> fail UP with DNS_RESOLUTION_FAILURE
  i = 0; bring the tunnel up with endpoint = ips[0]

every 1 s:
  current address on trial and no handshake since trial start within 3 x RekeyTimeout  -> NEXT
  link dead (rule 1 or 2)                                              -> NEXT

NEXT:
  i++
  if i == len(ips):
     resolve again via the underlying network; on success ips = shuffle(result), i = 0
     on failure keep the previous list, i = 0          # agreed: keep cycling silently
     sleep backoff (5 -> 60 s cap); reset backoff after an address comes up
  set endpoint ips[i]:port, send handshake initiation, mark as trial
```

- Hostname with a single A record: a one-element list; the client retries the same address with backoff and re-resolves every round (useful when DNS itself rotates a single A record).
- Literal IPv4 `Endpoint`: valid, a one-element list that is never re-resolved; the client re-sends the handshake initiation to the same address with backoff.
- Multiple peers: each peer with an endpoint rotates independently.
- Network change (Wi-Fi to LTE) needs no special handling; the rules move off an address that does not work on the new network.
- **UI unchanged:** the existing `statusCallback.onStatusChanged(true)` on first handshake stays as is. During rotation and with an all-dead list the tunnel shows connected. No new states or callbacks.
- The monitor runs for the whole lifetime of a rotating tunnel and stops on DOWN. Tunnels without rotation keep today's `StatusJob` behaviour.
- Logging via `android.util.Log` with the backend tag: INFO per switch (peer public key, old and new address, reason), WARN when a full round failed; nothing per poll.

## Validation (fail fast)

Config validation in `Config`/`Peer` builders, reported as `BadConfigException` so the editor and importer show it like any other config error:

- Rotation on and a peer with `Endpoint` has no `PersistentKeepalive` (or 0): `Section.PEER`, `Location.PERSISTENT_KEEPALIVE`, `Reason.MISSING_ATTRIBUTE`. This is the only validation rule rotation adds.

## Storing the flag

- `[Interface]` key `EndpointRotation = on`, next to the Android-specific `ExcludedApplications`/`IncludedApplications`. Accepted values follow the existing boolean parsing (`on/1/true/t/yes`, see `Interface.toUapiBool`).
- Held as a `boolean` in `Interface` (deliberate deviation: `RandomTrailers`/`DisableCookies` keep the raw string in `Optional<String>`; a UI switch has no raw text to round-trip).
- Written by `toAwgQuickString()` **only when on**; never passed to UAPI (`toAwgUserspaceString()`).
- Part of `Interface.equals`/`hashCode` like every other field, so toggling it on a running tunnel restarts the tunnel, same as any other edit (`TunnelManager.setTunnelConfig` -> `setState` with the new `Config`).
- Accepted consequence: an exported config with the flag fails to import into stock amneziawg-android (`UNKNOWN_ATTRIBUTE`). Configs without the flag are unchanged.

## Architecture

| Unit | Responsibility |
|---|---|
| `tunnel/tools/libwg-go/` new Go package (e.g. `rotation`) | `SetEndpoint(device, publicKey, endpoint)`: `IpcSet` of the peer's endpoint plus `SendHandshakeInitiation`. Plain Go, no cgo, so it is testable on the host. |
| `api-android.go` | Thin `//export awgSetEndpoint(handle, publicKeyHex, endpoint) int32` delegating to the package; negative return on error, like the other exports. |
| `org.amnezia.awg.backend` policy class | Pure decision logic: state + (stats sample, now) -> action (wait / switch to address / re-resolve). No Android or JNI dependencies; time passed in. |
| `org.amnezia.awg.backend` driver class | Owns the monitor thread: samples `getStatistics()`, feeds the policy, performs resolve and `awgSetEndpoint`. `GoBackend` only starts it after UP and stops it on DOWN. |
| `InetEndpoint` | Gains resolution of all IPv4 addresses (existing single-address `getResolved()` unchanged); the underlying `Network` is passed in for re-resolution. Resolution stays in one class. |
| `Interface` / `Peer` / `Config` builders | Flag parsing, serialization, validation above. |
| `InterfaceProxy` + `tunnel_editor_fragment.xml` + `tunnel_detail_fragment.xml` | Switch in the interface section with a one-line hint about the server keepalive requirement; shown in details when on. |
| `ErrorMessages.kt` | Messages for the new `Location` entry. |

Reused rather than re-implemented: `Statistics`/`getStatistics()` for `awgGetConfig` parsing, `BadConfigException` reasons, `BackendException.Reason.DNS_RESOLUTION_FAILURE`, the existing truthy-value set.

## Approaches (considered, A chosen)

- **A. In-place endpoint switch, logic in Java, minimal Go lever.** Chosen. No interface flap, TCP survives, smallest Go change, resolution through the standard Android API on the underlying network.
- **B. Everything in Go** (goroutine monitors, resolves, switches). Rejected: resolving from Go on Android is fragile (no `/etc/resolv.conf`; bypassing the VPN needs the network handed over from Java). Only pays off if the logic is reused on Windows.
- **C. Reconnect the tunnel** (`setState` DOWN/UP on the next address). Rejected: interface flap and broken TCP on every rotation, noisy with silent cycling every few `K`; also has to bypass the ~2 min cache in `InetEndpoint.getResolved()`.
- Dropped earlier: DNS-only health checking (cannot see per-client blocks, Android never reconnects by itself), a local UDP relay (second app), sing-box/Amnezia Box (client replacement).

## Decided in discussion

Android only; fork of amneziawg-android; per-tunnel switch turned on by the user; criterion is absence of inbound traffic with mandatory server keepalive; thresholds derived from the peer's `PersistentKeepalive` (`3 × K`), missing keepalive is the only config error; a literal IP endpoint is valid (one-element list); silent cycling when all addresses are dead; approach A.

## Design author's calls (open to challenge)

Handshake-age rule and its threshold `RekeyAfterTime + 3 × K`; trial window `3 × RekeyTimeout`; backoff 5 -> 60 s; poll 1 s; cap of 16 addresses; shuffling; `EndpointRotation` key in `[Interface]` held as `boolean` (confirmed); no backward compatibility with stock imports (confirmed); a hostname with no IPv4 address at UP fails the UP; per-peer rotation; IPv4 only; UI state unchanged.

## Testing

- Policy class: JUnit in `tunnel/src/test`, fake time, table of scenarios (healthy keepalive flow, dead after `3 × K`, one-way block via handshake age, trial failure, full round -> re-resolve + backoff, backoff reset, single-address list, literal-IP list without re-resolve).
- Config: `ConfigTest` cases for parse/serialize round-trip with and without the flag (without: byte-identical to today), the missing-keepalive error, and a literal-IP endpoint accepted with rotation on.
- Go package: host test with `conn/bindtest` + `tun/tuntest` from amneziawg-go (two devices): after handshake, `SetEndpoint` to a new endpoint keeps the session (traffic flows without a new handshake) and roaming stays disabled. This pins the amneziawg-go guarantees listed in Constraints.
- Manual: server with two or more addresses, block one with iptables, check the switch, the full-round backoff, and that a config without the flag is unchanged.

## Left to the builder

- How to obtain the underlying network (e.g. `ConnectivityManager` with `NET_CAPABILITY_NOT_VPN`, `Network.getAllByName`).
- How to apply the chosen address at UP (build the UAPI string with it, or `awgSetEndpoint` right after `awgTurnOn`).
- Class and package names, widget type and placement.
- A short "Endpoint rotation" section in the README with the server requirements.

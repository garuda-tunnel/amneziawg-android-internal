# Endpoint rotation across A records (Android), ICMP-probe design

Status: approved, implemented on this branch. Supersedes the 2026-12-19 rx/handshake design. Base: upstream `amnezia-vpn/amneziawg-android` at `ff15093b`, amneziawg-go pinned at `v3.1.20260814`.

## Why

A server is reachable on several public IPv4 addresses: all A records of one hostname, DNAT'ed to the same WireGuard server. A single address can stop working for a particular client because of an ISP block, DPI cutting the flow, or a dead uplink. The stock client resolves the first IPv4 once at tunnel UP and never changes it, so the tunnel shows "connected" while nothing flows. The client must notice that the path through a peer is dead and move that peer to the next address on its own, without tearing the VPN interface down.

The previous design inferred liveness from `rx_bytes` growth and handshake timers. That proved wrong. An empty keepalive gets no reply, the keepalive timer is reset by traffic in either direction, and an idle healthy tunnel may re-key only after 165 s. Liveness is now measured directly: an ICMP Echo through the peer, answered or not.

## Goals

- Per-peer rotation, enabled by setting a probe target on the peer.
- The client resolves all IPv4 addresses of the peer's `Endpoint` hostname, following CNAMEs. When probes through the peer fail, it switches the peer to the next address **in place**. There is no VPN interface teardown, so TCP sessions inside the tunnel survive.
- When every address is dead, it keeps cycling silently with backoff, and the tunnel stays "connected" in the UI.
- When the underlying network changes (Wi-Fi to LTE, or to another Wi-Fi), a rotating tunnel stays up in place.
- The details screen shows each peer's active endpoint address and, for rotating peers, the candidate list.

## Non-goals

- Windows, iOS, Linux. Rotation over AAAA (IPv6). IPv6 probe targets.
- Probe timing settings in the UI, notifications and per-address statistics.
- Server-side changes (see Constraints for the requirements on the server).
- Fixing upstream's concurrent-UP handling beyond what this feature needs (see Lifecycle).

## Anti-goals (failure even if it "works")

- A probe answered by the underlay network, or through a different peer, counts as success.
- A config without a probe target serializes or behaves differently than today, except for the lifecycle fixes listed below, which apply to all tunnels.
- Traffic leaks outside the tunnel during rotation.
- The VPN interface flaps on rotation or on a network change of a rotating tunnel.
- A slow DNS answer or probe for one peer delays decisions for another peer.
- A delayed result from an old tunnel session touches a newer session. That includes DNS, probes, cleanup, the status job, and UI callbacks.

## Constraints

- **amneziawg-go is not modified.** All new native code lives in `tunnel/tools/libwg-go` (our code). Facts relied on, all at the pinned version:
  - `IpcSet` with an existing peer's `public_key` and `update_only=true` replaces only the endpoint. Keys and the session are kept (`device/uapi.go`), which the existing Go retention test pins.
  - Roaming is disabled on Android (`DisableSomeRoamingForBrokenMobileSemantics`, called in `awgTurnOn`). An inbound packet never moves the endpoint, so the applied endpoint is exactly the last one set.
  - Outbound packets read from the TUN are routed to a peer by longest-prefix match on the destination over the effective AllowedIPs (`device/send.go` `RoutineReadFromTUN`, `allowedips.Lookup`). There is no exported way to hand a packet to a specific peer: `QueueOutboundElement` fields are unexported.
  - Inbound packets are accepted only if their source address is in the receiving peer's AllowedIPs (cryptokey routing).
  - The TUN device is created by libwg-go (`tun.CreateUnmonitoredTUNFromFD` in `api-android.go`) and passed to `device.NewDevice`, so libwg-go can wrap it.
- **Symmetric return path.** A probe proves a round trip through the intended peer, not which public address the reply came back through. The TUN boundary does not see the outer source address. With DNAT, conntrack returns the reply through the public address the client sent to, so a block in either direction fails the probe. Deployments must keep that symmetry.
- **Server side.** An in-place switch keeps the client's source port. If several public addresses DNAT to one `server:port`, the conntrack reply tuple collides. Deployments must DNAT each public address to a distinct server address, or SNAT at ingress. The server needs no keepalive setting for rotation. It must answer ICMP Echo for the chosen probe target, either its tunnel IP or the egress path to an external target.
- Re-resolution uses the underlying (non-VPN) network, because the app's own DNS goes into the tunnel while it is up. Go cannot reach that network on its own, so resolution stays in Java.
- One tunnel is active at a time (`GoBackend.currentTunnel`).
- Rotation is a `GoBackend` (userspace) feature. `AwgQuickBackend` refuses UP of a config with any probe target, with `BackendException.Reason.ENDPOINT_ROTATION_UNSUPPORTED`, once the target state is known: an explicit UP before any root command, a TOGGLE after the state read that resolves it, and both before other tunnels are torn down. This is kept from the superseded rx/handshake implementation.

## Configuration

- `[Peer]` key `EndpointRotationProbe = <IPv4 address>`. Its presence enables rotation for that peer. It is written by `toAwgQuickString()` only when set, and never passed to UAPI.
- The interface-level `EndpointRotation` flag of the superseded rx/handshake implementation is removed. It was never released, so there is no backward compatibility to keep. The keepalive requirement and its validation are removed. `PersistentKeepalive` is again an independent WireGuard option.
- Validation reports a `BadConfigException`, so the editor and importer show it like any other config error. A peer with a probe target must satisfy all of these:
  1. the peer has an `Endpoint` with a nonzero port;
  2. the target is a valid IPv4 address;
  3. the interface has at least one IPv4 `Address`, which is the probe's source;
  4. the target is routed to this peer. Over the effective AllowedIPs of the whole config, the longest-prefix owner of the target is this peer. "Effective" means what amneziawg-go builds: sections are applied in order, repeated public-key sections merge into one peer, and a later identical prefix for another peer takes the prefix over;
  5. the peer's public key appears in exactly one `[Peer]` section. Otherwise the endpoint and host that Go ends up using would differ from the section that carries the probe;
  6. the interface's `RekeyTimeout`, if set, is a valid single value or range with no value above 5 s. The device preserves its last initiation time on an endpoint change and uses the range for suppression and retransmission.
- Accepted consequence: a config with the key fails to import into stock amneziawg-android (`UNKNOWN_ATTRIBUTE`).

## Behaviour

### Probing (per rotating peer, in Go)

- A probe is an ICMP Echo Request sent through the TUN wrapper. Its source is the interface's first IPv4 address, its destination is the target. The identifier is random per tunnel session and the sequence number increases. amneziawg-go routes it to the peer by AllowedIPs, and validation guarantees that this is the intended peer.
- The TUN wrapper delivers injected probes to amneziawg-go promptly even when the TUN is idle. It also removes matching Echo Replies from the stream before they reach Android. A reply matches on source = target, ICMP identifier, and the sequence of an outstanding probe. Cryptokey routing guarantees the reply came through the intended peer, and the underlay never sees the probe. A reply to a probe sent before the current address was applied does not count; replies are tracked by sequence number. Only a parsed Echo Reply with the session's identifier takes the probe lock; a write batch without a consumed reply reaches the device unchanged.
- Timings are fixed constants, to be tuned later:
  - **Healthy:** one probe every 30 s, with a 5 s reply deadline.
  - **Confirming:** after a miss, up to two more probes 5 s apart. Three consecutive misses mean the address is dead. Worst-case detection is about 45 s.
  - **Trial** after start, a switch, or a reset: the first probe is sent immediately with a fixed 10 s deadline, followed by up to two confirmations with 5 s deadlines. A matching reply returns the peer to healthy. Three consecutive misses move to the next address. The validated `RekeyTimeout` does not scale these deadlines.
  - **Backoff** after a full failed round: 5, 10, 20, 40, then 60 s (cap). It resets when an address passes its trial.
- **Next address:** the peer cycles through its shuffled candidate list, at most 16 addresses taken from one resolution. After the last address, it asks Java for a fresh resolution, then applies backoff. If no fresh list arrives, it keeps the old list. A literal IPv4 `Endpoint` is a one-element list that is never re-resolved.
- **Endpoint update result.** Applying an address uses `IpcSet` only, with no forced handshake initiation; probe traffic triggers the handshake. If `IpcSet` fails, the address was not applied. This is logged and treated as a failed trial of that address, separate from a probe failure. The "applied endpoint" shown to the user is read back: for an ordinary peer from amneziawg-go, for a rotating peer from the engine's status snapshot, which changes only after `IpcSet` succeeded.
- **Peer independence.** Each rotating peer has its own goroutine and deadlines. Nothing one peer waits for in rotation code (probe replies, resolution) blocks another. Accepted limit: an `IpcSet` takes amneziawg-go's device-wide lock and can wait behind a stalled native send. That shared native work is outside both the independence and the bounded-teardown guarantees, as already accepted for `awgTurnOff` on the main thread.
- **Sole writer.** Rotation is the only writer of peer endpoints in a running device. The UAPI socket lives in the app's private cache directory. Startup validation therefore stays valid for the session.

### Session lifetime (Go)

- The per-peer goroutines, TUN wrapper, UAPI accept loop and handlers, and device-close watcher belong to the tunnel handle. Teardown closes the UAPI listener and every connection it handed off (at most one connection still queued in the pinned listener is never handed off and is closed by Go's finalizer at GC), stops rotation before `device.Close`, and waits for its workers. No goroutine outlives its handle except work stuck inside amneziawg-go; the UAPI accept loop consumes both pinned listener workers' terminal errors, so neither waits on it. The wait is bounded to 1 s; on timeout, log a WARN with the handle ID. A device self-close tears down outside the watcher, and a concurrent `awgTurnOff` waits for it within the same bound. The existing handle-table lock and non-reused handles stay. Startup reads and protects the transport socket descriptors in one native bind read-lock window; bind close and open take the write lock, and a closed bind or an unopened family reports no descriptor.
- A terminal TUN error can close the device before `awgTurnOff`. The handle watches the device's close signal and stops rotation before retiring; a terminal poll retires the matching Java session and delivers DOWN. Both this path and explicit DOWN defer the idle `stopSelf()` request for 2 s. A new registration cancels that request, and the timer rechecks idleness under the same monitor as registration. A failed startup re-arms the idle stop if it still owns the session. If Android destroys the captured service before publication, startup fails visibly and does not retry on a fresh service. An UP about 2 s after DOWN or a failed UP can still race the deferred stop and fail visibly. Ordinary live handles also answer the poll.
- The Android native build uses the pinned Go 1.25 toolchain with the Linux runtime's monotonic reads patched to `CLOCK_BOOTTIME`, so Go timers can account for suspend. Automatic toolchain switching is disabled, and the Android CI build prints the version used for `libwg-go`.

### Java side

- **UP:** before `establish()`, one 30 s monotonic deadline covers all ordinary and rotating endpoint lookups and retries in each startup. Exceeding it fails UP with `DNS_RESOLUTION_FAILURE` even if a platform lookup remains stuck. Rotating peers use up to 16 shuffled IPv4 addresses from the ordinary resolver; no IPv4 address fails UP. If the last-good record for the peer's key and configured `host:port` names an address in this resolution, that address moves to the front and the rest keep their shuffled order; otherwise the record is deleted. A literal endpoint never consults it (see the 2026-12-25 diagnostics design). UAPI uses the captured results without resolving again. Each rotating peer's ordered candidate list is the one startup record: the UAPI applies its first address, and the native start spec uses the same list; the display reads native rotation's list. Go's assumption that the first candidate is applied holds. After `awgTurnOn`, hand each rotating peer's target, interface source address, and candidate list to Go.
- **Re-resolution on request.** Go raises a per-peer request. The Java session picks it up within about 1 s. It resolves on the underlying network, trying INTERNET + NOT_VPN networks with VALIDATED ones first, as in the superseded implementation. It does this on a worker separate from other peers and with a timeout, then hands the result to Go. An empty result or a timeout is reported to Go as "no new list".
- **DNS worker ownership.** Startup and re-resolution share the backend owner's pool of at most 32 workers, with no queue. The owner holds one physical lookup slot per peer public key across session replacements; timeout, cancellation, and teardown do not release a still-running lookup. A busy slot or saturated pool skips the lookup. During startup both peer types warn once per lookup with the first refusal reason, then retry admission within the same 30 s budget without consuming a physical lookup attempt. Re-resolution logs the skip once and returns an empty answer to Go.
- **Network change** (`Application.onNetworkChange`):
  - A tunnel with at least one rotating peer is not restarted. On a network-change event, Java tells Go to reset every rotating peer's miss count, so the current address gets fresh probes. The hint returns no result: it reaches only the asking tunnel's current rotating handle, and a handle without live rotation ignores it.
  - The event is only a hint. If it never comes, for example because Android cannot validate a network where Google is blocked, ordinary probing still finds a dead path.
  - There is no pause while offline. `NetworkState` cannot reliably tell "no underlying network at all" from a handoff, and a missed resume would strand probing. Offline, a peer cycles under the 60 s backoff cap, which costs nothing because there is no network to send on, and recovers on the next probe or reset.
  - Tunnels without rotating peers keep today's restart unchanged.
- **Display:** a newly published Go session resets connection status to CONNECTING, even if the retired session's DOWN was suppressed; only a handshake from the new session marks it CONNECTED. `Statistics.PeerStats` gains the applied endpoint for every peer: for an ordinary peer it is parsed from the `endpoint=` that `awgGetConfig` already returns; for a rotating peer it comes from the engine's status snapshot, so it always agrees with the markers. For rotating peers it also gains the engine's committed candidate list, each candidate with its state: active (applied, last probe answered), trying (applied, in a trial or confirming), dead (failed in the current round) or untried. The details screen shows "active endpoint" for every peer while the tunnel is UP, and "candidates" with a (ACTIVE), (TRYING) or (DEAD) marker per candidate whenever the live statistics carry a nonempty list; the saved profile does not decide, since it can lag behind the running config after a failed save. It uses the per-second refresh it already does for transfer and handshake; the manager owns that refresh, so one refresh reads the backend at most once, a passive read of the cached snapshot never fetches, and a snapshot from a retired session is neither cached nor shown.
- **Logging** under the tunnel's own tag (`AmneziaWG/<name>`), with the peer printed as amneziawg-go prints it (`peer(AAEC…dHh8)`):
  - INFO per switch: peer, old and new address, and the reason: `probes missed` or `endpoint update failed`.
  - WARN when a full round fails, with its number in the current failure streak and the backoff before the next round.
  - One line per re-resolution: the delivered list, or "kept previous list" with the cause (empty, timeout, skipped or failed). A request that Go saw expire unanswered is logged by Go.
  - Nothing per probe.

### Lifecycle (all tunnels)

- **Operations are serialized in `TunnelManager`**, the one place every user intent passes through: state changes, config saves, rename, delete, restore, network-change handling and the Always-on callback. A single coroutine mutex covers each operation from config selection through the backend call to persistence, for both backends. `VpnService.onDestroy` is backend-internal, runs on the main thread and does not take it.
- **State commits:** `GoBackend` declares in-memory state queries. The manager reads them on Main immediately before committing a successful transition, refreshing after a failure (including rollback), or publishing a state snapshot or running-name list. These reads cannot overwrite a DOWN callback already delivered on Main with a stale IO result. Root-shell state queries stay on IO.
- **Restore state:** backend DOWN callbacks update the observable and enqueue a fresh running-name snapshot through the same gate, after any write already in progress. A revoked or self-closed tunnel is not restored on boot. Rename saves the new running name and delete removes it. Requests on an object no longer in the manager never affect a replacement with the same name. Stale power and delete requests are ignored; stale save and rename requests fail without writing to the store, and the editor shows the error rather than closing as if the edit succeeded.
- **A config save is not a power command.** Under its session-owner lock, Go replaces only the live session of the exact tunnel and does not prepare the VPN again. If the session is already gone, the save only persists the config. Other backends retain the state-read and reapply path under the manager mutex. A save queued during an in-flight UP runs after that intent.
- **Session ownership.** One session object owns:
  - the handle, tunnel, and config;
  - the status job;
  - the logical DNS requests (physical lookup slots belong to the owner);
  - the probe-pass events for the last-good store.

  The live session is the only record of the config a running Go tunnel uses, so rename and network change read it from the backend (`Backend.LiveConfig.getActiveConfig`) even after a failed disk write. Other backends use the saved config.

  Cleanup of a failed or stale startup touches only its own session. It never touches the status job or callbacks of a newer session. This matters against `onDestroy`, the one path outside the manager's mutex. An internal DOWN before a replacement UP does not stop the VPN service; this is kept from the superseded implementation.
- The manager runs commit, membership changes, callback reconciliation, and running-name persistence through a JVM-testable lifecycle unit. Android observables and the persistence sink are adapters; backend session ownership is tested independently of JNI.

## Architecture

| Unit | Responsibility |
|---|---|
| `libwg-go/rotation` (Go, host-testable) | Per-peer state machine (healthy, confirming, trial, backoff, waiting for resolution) on an injected clock. Candidate cycling and per-candidate states (untried, trying, active, dead). One probe-pass event per address pass. `SetEndpoint` via `IpcSet`. |
| `libwg-go` TUN wrapper (Go) | Probe injection and Echo Reply interception. It wraps the TUN only when the config has a rotating peer; otherwise the TUN is passed through as today. |
| `api-android.go` + `jni.c` | Thin exports to: start rotation for a handle with per-peer target, source, and candidates; poll pending resolution requests and probe-pass (`pass`) rows; read status rows carrying the applied endpoint and the candidate states (`awgGetRotationStatus`); deliver a resolution result; signal network reset. Rotation stops inside `awgTurnOff`. The existing `awgSetEndpoint` export is removed if Go no longer needs Java to call it. |
| Java session unit (`org.amnezia.awg.backend`) | Session ownership, status job, resolver workers, probe-pass events for the last-good store. Pure Java over a JNI interface; `GoBackendWire` alone encodes and decodes the Java/Go rotation wire format, so the session handles only typed values. |
| `GoBackend` | State, replacement and rollback policy over the session unit. The Android and JNI calls it drives (`VpnService`, TUN establishment, native activation) sit behind one `Platform` boundary that JVM tests replace. |
| `InetEndpoint` | `resolveAllIpv4(resolver, max)`, kept from the superseded implementation. |
| `Peer` / `Config` | `EndpointRotationProbe` parsing, serialization, and the validation above. |
| UI: `PeerProxy`, peer editor/detail layouts, `TunnelDetailFragment`, `Application`, `TunnelManager` | Probe target field (empty = off), detail rows, and network-change routing. Go saves use conditional replacement under the session-owner lock. Other backends read state then reapply under the manager mutex. |

Removed from the superseded implementation: `EndpointRotationPolicy`, `EndpointRotationMonitor` and their tests, the interface flag and its UI switch, the keepalive validation and its tests, and the Go "gate" test. JVM unit tests run on AGP's mockable `android.jar` without default values (see [docs/workarounds.md](../../workarounds.md#androidutillog-test-double-in-jvm-unit-tests)). The clock and a rotating peer's startup lookup come through `GoBackend.Platform`; ordinary peers resolve through `InetEndpoint.getResolved()`, which JVM tests do not stub.

## Approaches (considered, A chosen)

- **A. Rotation engine in Go.** Chosen. Per-peer goroutines live and die with the device handle, so the Java monitor thread and its lifecycle races disappear. Peers are independent by construction. Probe path and state sit in one place. Cost: the state machine is rewritten in Go, but the old rules are superseded anyway. Java keeps only the parts Go cannot do: DNS on the underlying network, network events, UI.
- **B. Engine in Java, probe via JNI.** Rejected. It keeps the Java monitor thread and its lifecycle complexity, and needs per-peer threads for independence.
- **Dropped:** an ICMP socket from Java bound to the VPN network. Under per-app VPN or app exclusion, the underlay can answer, which breaks an anti-goal. The rx/handshake liveness of the previous design is superseded.

## Decided in discussion

ICMP probe criterion, per-peer probe target in `[Peer]`, three consecutive misses, no keepalive requirement. In-place behaviour on network change for rotating tunnels: reset misses on a network change (the offline pause was later dropped, see the calls below), the event is only a hint, and non-rotating tunnels are unchanged. Detection of about 90 s is acceptable, to be tuned later. The details screen shows the active endpoint and the candidates, with no per-probe status. Approach A. Amended on 2026-12-25: the details screen shows per-candidate status markers.

## Design author's calls (open to challenge)

- The 30 s / 5 s / 10 s timings and the confirm-after-miss scheme.
- IPv4-only targets, with the interface's first IPv4 address as the probe source.
- The validation rules 1-4.
- No forced handshake initiation on switch.
- An `IpcSet` failure counts as a failed trial.
- Active endpoint shown for every peer, not only rotating ones.
- The re-resolution request picked up by Java within about 1 s.
- The manager mutex orders saves and power requests. Go applies saves as conditional replacements under the session-owner lock; other backends read state and reapply under the manager mutex.
- No probe pause while offline; the earlier discussion had one, dropped after the builder check because the signal is unreliable.
- A probe key on a repeated public-key section is rejected.
- Stalls in shared native work are outside the guarantees. Return-path symmetry is a deployment requirement. Rotation is the sole endpoint writer.
- The two upstream `BadConfigExceptionTest` cases: no `@Ignore`. Determine the intended contract from upstream history, then fix the fixture or the parser accordingly, and document the choice.
- CI runs `go test -race` for the rotation package.

## Testing

- **Go state machine:** host tests on a fake clock and fake probe/endpoint seams. Cover healthy, a single miss recovered, three misses, trial success and failure, a stale reply ignored, a full round with resolution request and backoff, an `IpcSet` failure, a reset, and two peers where one is blocked while the other keeps probing and recovers.
- **Go integration with real amneziawg-go** (two devices, `bindtest`/`tuntest`):
  - a probe through the peer gets a reply;
  - blocking the current path in either direction moves to a distinct reachable endpoint with the session kept;
  - a reply arriving through another peer, or a packet with the target's source from elsewhere, does not count;
  - an idle tunnel without `PersistentKeepalive` does not rotate;
  - `awgTurnOff`-equivalent teardown stops the goroutines.
- **Config:** parse/serialize round-trip with and without the key (without it, byte-identical to today), and each validation rule, including repeated public-key sections and overlapping AllowedIPs.
- **Java units** (JVM, fakes):
  - a save during a slow UP keeps the tunnel up with the new config;
  - a save while DOWN persists without starting;
  - an explicit DOWN queued behind UP;
  - a stale startup's cleanup does not stop a newer session's status job;
  - `onDestroy` during startup;
  - `onDestroy` after the Go state command returns UP or rolls back and throws, but before the manager commits or persists;
  - backend DOWN while a running-name write is suspended, rename/delete persistence, and an object request queued behind deletion;
  - startup DNS timeout and a physically blocked lookup spanning session replacement;
  - network-change reset routing.
- **On device** (manual, recorded in the PR):
  - an idle tunnel without keepalive stays put;
  - blocking the current address client-to-server and server-to-client each fails over;
  - recovery after all candidates fail;
  - an established TCP connection survives failover and a Wi-Fi/LTE switch;
  - ordinary traffic stays inside the VPN during rotation;
  - internal and external probe targets both work;
  - with per-app VPN and a blocked VPN path, the underlay never produces a false success;
  - a config save during UP keeps the tunnel up;
  - renaming an UP Go tunnel leaves it UP under its new name;
  - back-to-back `SET_TUNNEL_DOWN` and `SET_TUNNEL_UP` intents leave the Go tunnel UP;
  - after a native self-close, immediately bringing the same Go tunnel UP succeeds;
  - during a Go UP, and again during the UP portion of renaming an UP Go tunnel, disconnect under Settings → VPN → Disconnect or connect another VPN app after Go has begun startup but before it publishes UP. The Go tunnel stays DOWN and any other VPN keeps the slot.

## Left to the builder

- How the TUN wrapper wakes an idle read (a pump goroutine, polling the fd, or similar), within the "promptly, bounded" requirement.
- JNI signatures, the Go-to-Java request polling mechanism, and the class and package names.
- Exact editor and detail widgets and their placement, following the existing peer layouts.
- README "Endpoint rotation" section, rewritten for this design.

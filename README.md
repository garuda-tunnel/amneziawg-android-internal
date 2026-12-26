# Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg)

**[Download from the Play Store](https://play.google.com/store/apps/details?id=org.amnezia.awg)**

This is an Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg).

## Building

```
$ git clone --recurse-submodules https://github.com/amnezia-vpn/amneziawg-android
$ cd amneziawg-android
$ ./gradlew assembleRelease
```

macOS users may need [flock(1)](https://github.com/discoteq/flock).

## Endpoint rotation

This fork lets a peer move between the public IPv4 addresses of its server when the current one stops working (ISP block, DPI cut, dead uplink), without bringing the VPN interface down, so TCP sessions inside the tunnel survive. Design: [docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md](docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md), diagnostics: [docs/superpowers/specs/2026-12-25-endpoint-rotation-diagnostics-design.md](docs/superpowers/specs/2026-12-25-endpoint-rotation-diagnostics-design.md).

### Configuration

- Rotation is enabled **per peer** with a `[Peer]` key: `EndpointRotationProbe = <IPv4 address>`. In the tunnel editor it is the peer field "Endpoint rotation probe"; leave it blank to keep the peer ordinary. A config with the key does not import into the stock client (`UNKNOWN_ATTRIBUTE`).
- The probe target is the IPv4 address the client pings (ICMP Echo) **through this peer** to learn whether the path is alive. The server must answer ICMP Echo for it: either its own tunnel IP (for example the server's WireGuard address), or any external address the server can reach. The target must be routed to the same peer by `AllowedIPs`; the client rejects the config otherwise.
- A config with a probe is validated when it is saved or imported, and rejected with an ordinary config error unless the probe peer has an `Endpoint` with a nonzero port, the target is a valid IPv4 address, the interface has an IPv4 address, the target is routed to this peer over the effective `AllowedIPs` of the whole config (longest prefix wins; a later equal prefix for another peer takes it over; repeated public-key sections merge), and the peer's public key appears in exactly one `[Peer]` section.
- `Endpoint` may be a literal `IPv4:port` or a `hostname:port`. A hostname is resolved to all of its IPv4 addresses (following CNAMEs, at most 16, shuffled) on the underlying network before the tunnel goes up; a literal address is a single candidate that is never re-resolved. The first chosen address is what UAPI starts with. If the last address that passed a probe for this peer and host:port is among the addresses kept from the fresh resolution, it goes first; otherwise that record is forgotten.
- `PersistentKeepalive` is an ordinary, independent option: rotation does not need it on the client or from the server.
- The probe's source is the interface's first IPv4 `Address`, so the interface needs one.
- Saved configs are re-serialized with the probe key only when it is set; the key is never sent to the kernel or UAPI. Only the userspace (Go) backend supports rotation; the kernel module backend refuses to bring such a tunnel up.

### Behaviour

- **Healthy:** one probe every 30 s with a 5 s reply deadline.
- **Confirming:** after a miss, two more probes 5 s apart. Three consecutive misses mean the address is dead; worst-case detection is about 45 s.
- **Trial** after start, a switch, or a reset: the first probe goes out immediately with a fixed 10 s deadline, followed by up to two confirmations with 5 s deadlines. Three misses move to the next address; a reply returns the peer to healthy. With a probe configured, `RekeyTimeout` (including a range's upper bound) cannot exceed 5 s: the peer's handshake rate limit survives an endpoint change.
- **Backoff:** after every address failed once, the client waits 5, 10, 20, 40, then 60 s (cap) before the next round. The delay resets when an address passes its trial.
- **Candidates:** after the last address of the list, the client asks for a fresh DNS resolution on the underlying network. An empty answer or a timeout keeps the old list. When all addresses are dead, the client keeps cycling silently and the tunnel stays "connected".
- A switch changes only the peer's endpoint in place (`IpcSet`): the keys and the session are kept, the client's source port is kept, and there is no forced handshake, teardown, VPN interface flap or per-probe log line.
- **Network change** (Wi-Fi to LTE, or to another Wi-Fi): a tunnel with a rotating peer stays up; the client resets the miss counts so the current address is probed afresh. The event is only a hint: if Android never sends it, ordinary probing still finds a dead path. There is no pause while offline; a peer simply cycles under the backoff cap and recovers on the next probe or reset. A tunnel without a rotating peer keeps the stock client's restart on network change.
- **Failure modes:** an address whose probes fail is replaced; an address whose endpoint update fails counts as a failed trial. A failure that is shared by every candidate (the server's own egress to an external probe target, or the client's uplink) fails all addresses alike: the client cycles under the 60 s cap and the tunnel stays "connected", but rotation cannot help. Shared native work (for example an endpoint update waiting behind a stuck send, or `awgTurnOff` on the main thread) is outside both the per-peer independence and the bounded-teardown guarantees.
- **Logs:** every per-peer rotation line, from the engine (round, and switch with its reason, `probes missed` or `endpoint update failed`, whichever was the last failure before the switch) and from the client's DNS re-resolution (delivered, discarded, or which previous list is kept and why), is logged under the tunnel's own tag `AmneziaWG/<name>` and starts with the peer as the device prints it, `peer(XXXX…YYYY)`, so one peer's lines read together in logcat. Two JNI-boundary warnings (`awgStartRotation`, `awgSubmitRotationResolution`) stay under `AmneziaWG/GoBackend`.
- **Status rows:** while the tunnel is up, the details screen shows each peer's **Active endpoint** (the address currently applied, read back from the backend, for a rotating peer from the same snapshot as its markers; "Not available" if none is reported) and, for rotating peers only, the **Candidates** of the latest resolution, each marked (ACTIVE), (TRYING) or (DEAD); an unmarked address was not tried in the current round, and during backoff after a failed round every tried address shows (DEAD). After a network reset during backoff the applied address can be outside the latest list; then no candidate is marked and **Active endpoint** still shows it.

### Server requirements

- **Symmetric return path.** A probe proves a round trip through the intended peer, not which public address the reply came back through. DNAT must keep conntrack symmetric so that the reply to a client goes back through the public address that client used; a block in either direction then fails the probe. SNAT at ingress is an alternative.
- **Distinct server address per public address.** An in-place switch keeps the client's source port, so if several public addresses DNAT to the same `server:port`, the conntrack reply tuples collide. DNAT each public address to a distinct server address, or SNAT at ingress.
- The server needs no keepalive setting for rotation.

### Limits

- Userspace (Go) backend only; IPv4 only (no AAAA rotation, no IPv6 probe targets).
- No probe timing settings in the UI, no notifications and no per-address statistics.
- Nothing here changes the host's cryptokey-routing behaviour: inbound packets are still accepted only from a peer's `AllowedIPs`.

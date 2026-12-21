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

This fork adds a per-tunnel "Endpoint rotation" switch in the interface section of the tunnel editor.

- When it is on, the client resolves all IPv4 addresses of the peer's `Endpoint` hostname (each resolution supplies up to 16 candidates) and, when the link looks dead, switches the peer to the next address in place, without bringing the VPN interface down, so TCP sessions inside the tunnel survive. When every address is dead, it keeps cycling silently with backoff and the tunnel stays "connected".
- The link is considered dead when the peer's received byte count does not grow for `3 × K`, or when, after at least one handshake, the latest handshake is older than `max(RekeyAfterTime, RejectAfterTime) + 3 × K`. A newly selected address gets a trial of `3 × RekeyTimeout` to complete a handshake, otherwise the client moves on. `K` is the upper bound of the peer's `PersistentKeepalive` (seconds); `RekeyAfterTime`, `RejectAfterTime` and `RekeyTimeout` are the `[Interface]` values when set, otherwise the amneziawg-go defaults of 120 s, 180 s and 5 s.
- The client requires an enabled `PersistentKeepalive` on every peer that has an `Endpoint`: absent, `off` or an upper bound of 0 is rejected as a config error.
- The server must send `PersistentKeepalive` to the client at an interval no longer than the client's own value for that peer, and must forward each public address to a distinct server address (or apply SNAT per public address), because an in-place switch keeps the client's source port.
- It works only with the userspace (Go) backend. The kernel module backend refuses to bring a tunnel with rotation up.

The flag is stored as `EndpointRotation = on` in the `[Interface]` section; such a config does not import into the stock client. Design: [docs/superpowers/specs/2026-12-19-endpoint-rotation-design.md](docs/superpowers/specs/2026-12-19-endpoint-rotation-design.md).

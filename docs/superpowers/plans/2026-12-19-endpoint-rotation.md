# Endpoint Rotation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Per-tunnel switch that, when inbound traffic stops, moves each peer to the next IPv4 address of its `Endpoint` in place.

**Architecture:** Config gains an `EndpointRotation` flag validated against `PersistentKeepalive`. A pure Java policy decides wait / switch / re-resolve from `rx_bytes` and handshake time; a monitor thread in the backend feeds it from `getStatistics()` and applies switches through a new Go export `awgSetEndpoint` (IpcSet endpoint + forced handshake). amneziawg-go itself is not modified.

**Tech Stack:** Java 17 (records) + Kotlin/Android data binding, JUnit 4, Go 1.25 module `tunnel/tools/libwg-go` on amneziawg-go `v3.1.20260814`, JNI (`jni.c`).

**Spec:** `docs/superpowers/specs/2026-12-19-endpoint-rotation-design.md`

## Global Constraints

- Code, comments, commit messages, README: English. No emojis.
- No new dependencies (Gradle or Go).
- Formatting: gofmt for Go; existing file style for Java/Kotlin/XML.
- Configs without `EndpointRotation` must serialize exactly as before and behave exactly as before.
- Thresholds: `K` = upper bound of peer `PersistentKeepalive`; dead if `rx_bytes` unchanged `3 × K`; dead if latest handshake older than `RekeyAfterTime + 3 × K`; trial window `3 × RekeyTimeout`. `RekeyTimeout`/`RekeyAfterTime` = upper bound of the `[Interface]` override, else 5 s / 120 s.
- Constants: poll 1 s; backoff 5, 10, 20, 40, 60 s (cap); max 16 addresses per resolution.
- Values `N` or `lo-hi` follow amneziawg-go `UintRange.FromString` (`device/noise-types.go:106`).
- The only new validation error: rotation on + peer with `Endpoint` lacking `PersistentKeepalive` (or upper bound 0).
- Java unit tests need the Android SDK: run `./gradlew :tunnel:testDebugUnitTest` where the SDK is available (CI `build.yml` environment). Go tests run on the host.

## Review Focus

1. A config without the flag (including `PersistentKeepalive = off`, ranges, AWG fields) round-trips byte-identically — golden test in Task 1.
2. Keepalive given as a range (`15-25`) or `off` — Task 1 validation tests and Task 4 `timings_*` tests.
3. No underlying network / DNS down during re-resolve: the monitor keeps cycling with backoff, no tight loop, no crash — Task 4 `failed_resolve_keeps_previous_list`, `backoff_*`; Task 5 step for resolver failure.
4. Tunnel brought DOWN while the monitor sleeps or resolves: no `awgSetEndpoint` on a closed handle — Task 2 `awgSetEndpoint` returns -1 for unknown handle; Task 5 joins the monitor before `awgTurnOff`.
5. Hostname resolving to IPv6 only with rotation on: UP fails with `DNS_RESOLUTION_FAILURE` — Task 3 `hostname_without_ipv4_returns_empty`, Task 5 UP check.

---

### Task 1: Config flag, range helper, validation

**Files:**
- Modify: `tunnel/src/main/java/org/amnezia/awg/config/Attribute.java`
- Modify: `tunnel/src/main/java/org/amnezia/awg/config/BadConfigException.java` (enum `Location`)
- Modify: `tunnel/src/main/java/org/amnezia/awg/config/Interface.java`
- Modify: `tunnel/src/main/java/org/amnezia/awg/config/Config.java` (`Builder.build()`)
- Test: `tunnel/src/test/java/org/amnezia/awg/config/EndpointRotationConfigTest.java`, `tunnel/src/test/java/org/amnezia/awg/config/AttributeTest.java`
- Test resource: `tunnel/src/test/resources/working.conf.expected`

**Interfaces:**
- Produces: `Attribute.parseUintRangeUpperBound(String value): long` (throws `NumberFormatException` on bad format or `hi < lo`); `Location.ENDPOINT_ROTATION("EndpointRotation")`; `Interface.isEndpointRotation(): boolean`; `Interface.Builder.setEndpointRotation(boolean)`, `Interface.Builder.parseEndpointRotation(String) throws BadConfigException`; `Config.Builder.build() throws BadConfigException`.

- [ ] **Step 1: Capture the golden file before any change**

Write a throwaway JUnit (or jshell) run that prints `Config.parse(working.conf).toAwgQuickString()` and save the output verbatim as `tunnel/src/test/resources/working.conf.expected`. Do not commit the throwaway runner.

- [ ] **Step 2: Write failing tests**

`AttributeTest`: `upper_bound_of_single_value` (`"25"` -> 25), `upper_bound_of_range` (`"15-25"` -> 25), `inverted_range_rejected` (`"25-15"` throws `NumberFormatException`), `garbage_rejected` (`"x"` throws).

`EndpointRotationConfigTest` (parse configs from inline strings via `Config.parse(new ByteArrayInputStream(...))`; minimal valid interface + one peer with `Endpoint = vpn.example.com:51820`):
- `config_without_flag_serializes_unchanged`: `Config.parse(working.conf).toAwgQuickString()` equals `working.conf.expected`.
- `flag_round_trips`: `EndpointRotation = on` + `PersistentKeepalive = 25` -> `isEndpointRotation()` true; `toAwgQuickString()` contains the line `EndpointRotation = on`; re-parsing that output gives an equal `Config`.
- `flag_off_is_not_written`: `EndpointRotation = off` -> `isEndpointRotation()` false, output has no `EndpointRotation`.
- `flag_not_passed_to_uapi`: `toAwgUserspaceString()` contains no `rotation` (case-insensitive).
- `flag_invalid_value_rejected`: `EndpointRotation = maybe` -> `BadConfigException` with `Location.ENDPOINT_ROTATION`, `Reason.INVALID_VALUE`.
- `rotation_without_keepalive_rejected`: no `PersistentKeepalive` -> `BadConfigException` `Section.PEER`, `Location.PERSISTENT_KEEPALIVE`, `Reason.MISSING_ATTRIBUTE`.
- `rotation_with_keepalive_off_rejected`: `PersistentKeepalive = off` -> same as above.
- `rotation_with_zero_keepalive_rejected`: `PersistentKeepalive = 0` -> same as above.
- `rotation_with_keepalive_range_accepted`: `PersistentKeepalive = 15-25` parses.
- `rotation_with_literal_ip_endpoint_accepted`: `Endpoint = 192.0.2.10:51820` parses.
- `rotation_ignores_peer_without_endpoint`: second peer without `Endpoint` and without keepalive parses.
- `flag_participates_in_equality`: two configs differing only in the flag are not equal.

- [ ] **Step 3: Run, expect failures**

Run: `./gradlew :tunnel:testDebugUnitTest --tests '*EndpointRotationConfigTest' --tests '*AttributeTest'`
Expected: compilation failure / FAIL (`parseUintRangeUpperBound`, `isEndpointRotation` missing); `config_without_flag_serializes_unchanged` PASSES already.

- [ ] **Step 4: Implement**

- `Attribute.parseUintRangeUpperBound`: split on `-`, 1 or 2 parts, `Long.parseLong`, reject negative and `hi < lo`.
- `Interface`: `private final boolean endpointRotation`; parse case `"endpointrotation"`; truthy `on/1/true/t/yes`, falsy `off/0/false/f/no` (case-insensitive, trimmed), anything else -> `BadConfigException(Section.INTERFACE, Location.ENDPOINT_ROTATION, Reason.INVALID_VALUE, value)`; include in `equals`/`hashCode`; in `toAwgQuickString()` append `EndpointRotation = on\n` right after the `IncludedApplications` line, only when true; nothing in `toAwgUserspaceString()`. Javadoc on the getter states the contract (Android-only, not sent to UAPI).
- `Config.Builder.build()`: now `throws BadConfigException`; when `interfaze.isEndpointRotation()`, for every peer with `getEndpoint().isPresent()`: keepalive absent or upper bound 0 -> `MISSING_ATTRIBUTE`; `NumberFormatException` -> `BadConfigException(Section.PEER, Location.PERSISTENT_KEEPALIVE, Reason.INVALID_NUMBER, value)`. Keep the existing `IllegalArgumentException` for a missing interface. `Config.parse` already declares the exception; Kotlin `ConfigProxy.resolve()` needs no change (editor catches `Throwable`, `TunnelEditorFragment.kt:118-127`).

- [ ] **Step 5: Run, expect PASS**

Run: same command as Step 3, plus `--tests '*ConfigTest'` and `--tests '*BadConfigExceptionTest'`.
Expected: all PASS.

- [ ] **Step 6: Commit**

```bash
git add tunnel/src
git commit -m "feat(config): EndpointRotation flag with keepalive validation"
```

### Task 2: Go lever `awgSetEndpoint`

**Files:**
- Create: `tunnel/tools/libwg-go/rotation/rotation.go`
- Test: `tunnel/tools/libwg-go/rotation/rotation_test.go`
- Modify: `tunnel/tools/libwg-go/api-android.go`, `tunnel/tools/libwg-go/jni.c`
- Modify: `tunnel/src/main/java/org/amnezia/awg/backend/GoBackend.java` (native declaration only)

**Interfaces:**
- Produces (Go): `func SetEndpoint(dev *device.Device, publicKeyHex string, endpoint string) error` — `IpcSet("public_key=<hex>\nupdate_only=true\nendpoint=<endpoint>\n")`, then `LookupPeer` (key via `NoisePublicKey.FromHex`) and `peer.SendHandshakeInitiation(false)`; error if the peer does not exist.
- Produces (Java): `private static native int awgSetEndpoint(int handle, String publicKeyHex, String endpoint);` returns 0 on success, -1 unknown handle, -2 error (logged on the Go side with the existing `AndroidLogger`).

- [ ] **Step 1: Write failing Go tests**

Use `bindtest.NewChannelBinds()` and `tuntest.NewChannelTUN()` to build two devices configured with each other's keys and `bindtest` endpoints (see `device/device_test.go:56-200` in amneziawg-go for the pattern; copy the minimal setup, the helpers are unexported). After a ping succeeds:
- `TestSetEndpointKeepsPeerAndSession`: `LookupPeer` returns the same `*Peer` before and after `SetEndpoint(dev0, pk1hex, sameEndpoint)`; a ping sent immediately after (before any new handshake can complete) is delivered; within 5 s `last_handshake_time_sec` in `IpcGet` is newer than before.
- `TestSetEndpointKeepsRoamingDisabled`: on dev0 call `DisableSomeRoamingForBrokenMobileSemantics()`, `SetEndpoint` to an endpoint string that reaches nothing; dev1 sends a ping to dev0; `IpcGet` on dev0 still reports the new endpoint.
- `TestSetEndpointUnknownPeerFails`: random hex key -> non-nil error and no peer created (`IpcGet` lists one peer).

- [ ] **Step 2: Run, expect failure**

Run: `cd tunnel/tools/libwg-go && go test ./rotation/`
Expected: FAIL, `SetEndpoint` undefined.

- [ ] **Step 3: Implement `SetEndpoint`**; package doc comment lists the amneziawg-go guarantees it relies on (spec "Constraints").

- [ ] **Step 4: Run, expect PASS**

Run: `cd tunnel/tools/libwg-go && go test ./rotation/ && go vet ./rotation/`
Expected: `ok`.

- [ ] **Step 5: Export and JNI**

`api-android.go`: `//export awgSetEndpoint` with signature `func awgSetEndpoint(tunnelHandle int32, publicKeyHex string, endpoint string) int32`, delegating to `rotation.SetEndpoint`. `jni.c`: `extern int awgSetEndpoint(int handle, struct go_string publicKeyHex, struct go_string endpoint);` and `Java_org_amnezia_awg_GoBackend_awgSetEndpoint(JNIEnv *env, jclass c, jint handle, jstring publicKeyHex, jstring endpoint)` following the string handling of `awgTurnOn` (Get/ReleaseStringUTFChars). Add the native declaration to `GoBackend`.

- [ ] **Step 6: Verify the native build**

Run: `./gradlew :tunnel:assembleDebug`
Expected: BUILD SUCCESSFUL (needs SDK/NDK).

- [ ] **Step 7: Commit**

```bash
git add tunnel/tools/libwg-go tunnel/src/main/java/org/amnezia/awg/backend/GoBackend.java
git commit -m "feat(libwg-go): awgSetEndpoint switches a peer endpoint in place"
```

### Task 3: Resolve all IPv4 addresses

**Files:**
- Modify: `tunnel/src/main/java/org/amnezia/awg/config/InetEndpoint.java`
- Test: `tunnel/src/test/java/org/amnezia/awg/config/InetEndpointTest.java`

**Interfaces:**
- Produces: nested `@FunctionalInterface public interface Resolver { InetAddress[] resolve(String host) throws UnknownHostException; }`; `public List<Inet4Address> resolveAllIpv4(Resolver resolver, int max) throws UnknownHostException`; `public boolean isResolved()` (getter for the existing field: true when the host is a literal address). Existing `getResolved()` unchanged.

- [ ] **Step 1: Write failing tests** (fake answers built with `InetAddress.getByAddress`, no DNS):
- `literal_ipv4_returned_without_resolver`: `192.0.2.10:51820` -> `[192.0.2.10]`; resolver that throws `AssertionError` is never called.
- `literal_ipv6_returns_empty`.
- `hostname_keeps_ipv4_in_order_without_duplicates`: answers `[2001:db8::1, 192.0.2.1, 192.0.2.1, 198.51.100.1]` -> `[192.0.2.1, 198.51.100.1]`.
- `hostname_caps_at_max`: 20 IPv4 answers, `max = 16` -> first 16.
- `hostname_without_ipv4_returns_empty`.
- `resolver_failure_propagates`: `UnknownHostException` thrown.

- [ ] **Step 2: Run, expect FAIL**; Run: `./gradlew :tunnel:testDebugUnitTest --tests '*InetEndpointTest'`
- [ ] **Step 3: Implement** (literal: parse via existing numeric path, no resolver call).
- [ ] **Step 4: Run, expect PASS** (same command).
- [ ] **Step 5: Commit** — `git commit -m "feat(config): resolve all IPv4 addresses of an endpoint"`

### Task 4: Rotation policy

**Files:**
- Create: `tunnel/src/main/java/org/amnezia/awg/backend/EndpointRotationPolicy.java`
- Test: `tunnel/src/test/java/org/amnezia/awg/backend/EndpointRotationPolicyTest.java`

**Interfaces:**
- Consumes: `Attribute.parseUintRangeUpperBound` (Task 1), `Interface.getRekeyTimeout()/getRekeyAfterTime()` (existing `Optional<String>`), `Peer.getPersistentKeepalive()`.
- Produces:
```java
public final class EndpointRotationPolicy {
    public record Timings(long deadRxMillis, long handshakeMaxAgeMillis, long trialMillis) {
        public static Timings from(Interface iface, Peer peer); // config already validated by Config.Builder
    }
    public enum Kind { WAIT, SWITCH, RESOLVE }
    public record Decision(Kind kind, @Nullable InetAddress address) { }
    public EndpointRotationPolicy(Timings timings, List<? extends InetAddress> addresses,
                                  boolean resolvable, long rxBytes, long nowMillis);
    public InetAddress current();
    public Decision onSample(long rxBytes, long latestHandshakeEpochMillis, long nowMillis);
    public Decision onResolved(List<? extends InetAddress> addresses, long nowMillis);
}
```

State machine (the tests pin it):
- Constructor: `addresses` non-empty (already shuffled by caller), `current()` = first, starts a trial at `nowMillis` with `rxBytes` as baseline.
- `onSample`: if a switch is pending and `now < notBefore` -> `WAIT`; when it falls due -> start trial on `current()`, baseline = this sample's rx, return `SWITCH`. If rx changed: record time; a running trial succeeds and backoff resets. Trial running and `now - trialStart >= trialMillis` -> advance. No trial and (`now - lastRxChange >= deadRxMillis` or (`handshake > 0` and `now - handshake >= handshakeMaxAgeMillis`)) -> advance. Otherwise `WAIT`.
- Advance: next index -> trial, return `SWITCH(next)` with baseline = this sample's rx. Past the end: `resolvable` -> return `RESOLVE` and answer `WAIT` until `onResolved`; not resolvable -> index 0, pending switch after the current backoff step, return `WAIT`.
- `onResolved`: non-empty list replaces addresses (empty = failed resolve, keep old); index 0; pending switch after the current backoff step; step advances (5, 10, 20, 40, 60, 60, ... s); return `WAIT`.

- [ ] **Step 1: Write failing tests** (time in millis, `K = 25`, defaults, so dead 75 000, trial 15 000, handshake max age 195 000; addresses `192.0.2.1`, `192.0.2.2`):
- `timings_from_single_keepalive`: keepalive `25` -> (75 000, 195 000, 15 000).
- `timings_from_keepalive_range_and_overrides`: keepalive `15-25`, `RekeyTimeout = 3-4`, `RekeyAfterTime = 100` -> (75 000, 175 000, 12 000).
- `healthy_flow_never_switches`: rx +32 every 25 s and handshake refreshed every 120 s for 10 min -> only `WAIT`.
- `rx_silence_switches_after_3k`: trial succeeds at t=1 s, then rx frozen -> `WAIT` at t=75 999, `SWITCH(192.0.2.2)` at t=76 000.
- `stale_handshake_switches_while_rx_grows`: rx grows every 25 s, handshake fixed at t=1 s -> `SWITCH` at t = 1 000 + 195 000.
- `failed_trial_moves_on_after_trial_window`: rx frozen from start -> `SWITCH(192.0.2.2)` at t=15 000.
- `full_round_requests_resolve_for_hostname`: both trials fail -> `RESOLVE` at t=30 000, then `WAIT` on later samples until `onResolved`.
- `resolved_list_replaces_addresses_after_backoff`: `onResolved([198.51.100.7], 30 000)` -> `WAIT` until 34 999, `SWITCH(198.51.100.7)` at 35 000.
- `failed_resolve_keeps_previous_list`: `onResolved([], 30 000)` -> `SWITCH(192.0.2.1)` at 35 000.
- `backoff_doubles_up_to_60s_cap`: consecutive failed rounds produce waits 5, 10, 20, 40, 60, 60 s.
- `trial_success_resets_backoff`: after two failed rounds, a successful trial, then a failed round -> wait 5 s again.
- `literal_address_never_requests_resolve`: single address, `resolvable = false` -> never `RESOLVE`; `SWITCH` to the same address after each backoff.

- [ ] **Step 2: Run, expect FAIL**; Run: `./gradlew :tunnel:testDebugUnitTest --tests '*EndpointRotationPolicyTest'`
- [ ] **Step 3: Implement** (class Javadoc: purpose, threshold derivation, link to the spec; no Android imports).
- [ ] **Step 4: Run, expect PASS** (same command).
- [ ] **Step 5: Commit** — `git commit -m "feat(backend): endpoint rotation policy"`

### Task 5: Monitor thread and backend wiring

**Files:**
- Create: `tunnel/src/main/java/org/amnezia/awg/backend/EndpointRotationMonitor.java`
- Modify: `tunnel/src/main/java/org/amnezia/awg/backend/GoBackend.java` (`setStateInternal`, new field)

**Interfaces:**
- Consumes: Tasks 2-4.
- Produces (package-private):
```java
final class EndpointRotationMonitor {
    EndpointRotationMonitor(String tunnelName, Map<Key, PeerRotation> peers,
                            Supplier<Statistics> stats,
                            BiFunction<Key, InetSocketAddress, Boolean> setEndpoint,
                            Function<InetEndpoint, List<Inet4Address>> resolve,
                            LongSupplier clock);
    void start();   // applies current() of every peer via setEndpoint, then polls every 1 s
    void stop();    // interrupts and joins (bounded, e.g. 2 s)
}
record PeerRotation(InetEndpoint endpoint, EndpointRotationPolicy policy) { }
```
`resolve` returns an empty list on failure (it logs and maps `UnknownHostException`); `setEndpoint` returns false when `awgSetEndpoint` != 0.

- [ ] **Step 1: Wire UP in `GoBackend.setStateInternal`** (only when `config.getInterface().isEndpointRotation()`):
  - Before `builder.establish()`: for each peer with an endpoint, `resolveAllIpv4(InetAddress::getAllByName, 16)`; empty -> `throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, host)`; `Collections.shuffle`; build `EndpointRotationPolicy` with `Timings.from(iface, peer)`, `resolvable = !endpoint.isResolved()`, `rxBytes = 0`, now.
  - After the two `service.protect(...)` calls: create the monitor with `stats = () -> getStatistics(tunnel)`, `setEndpoint` -> `awgSetEndpoint(currentTunnelHandle, key.toHex(), ip.getHostAddress() + ":" + port)`, `resolve` using the underlying network (below), `clock = SystemClock::elapsedRealtime` (monotonic; see spec "Clocks"); `start()`. `launchStatusJob()` stays as is.
  - Underlying network: `ConnectivityManager.getAllNetworks()`, first with `NET_CAPABILITY_INTERNET` and `NET_CAPABILITY_NOT_VPN`; none -> empty result (logged WARN); resolver = `network::getAllByName`.
- [ ] **Step 2: Wire DOWN**: `rotationMonitor.stop()` before `awgTurnOff(handleToClose)`; field cleared.
- [ ] **Step 3: Monitor loop**: per tick, for each peer read `stats.peer(key)` (skip if null), feed `onSample`; on `SWITCH` call `setEndpoint` and log INFO `rotation <tunnel> peer=<base64 key> <old> -> <new> reason=<trial|rx-silence|handshake-age|backoff>`; on `RESOLVE` call `resolve` then `onResolved` and log WARN `rotation <tunnel> peer=<key> full round failed, resolved <n> addresses`. Never log per tick. Exit cleanly on interrupt.
- [ ] **Step 4: Build**: `./gradlew :tunnel:assembleDebug :tunnel:testDebugUnitTest` — BUILD SUCCESSFUL, all tests PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(backend): run endpoint rotation monitor for rotating tunnels"`

### Task 6: UI switch and README

**Files:**
- Modify: `ui/src/main/java/org/amnezia/awg/viewmodel/InterfaceProxy.kt`
- Modify: `ui/src/main/res/layout/tunnel_editor_fragment.xml`, `ui/src/main/res/layout/tunnel_detail_fragment.xml`, `ui/src/main/res/values/strings.xml`
- Modify: `README.md`

**Interfaces:**
- Consumes: `Interface.isEndpointRotation()`, `Interface.Builder.setEndpointRotation(boolean)` (Task 1).
- Produces: `@get:Bindable var endpointRotation: Boolean` in `InterfaceProxy`; strings `endpoint_rotation` ("Endpoint rotation"), `endpoint_rotation_hint` ("Switches to the next address of the endpoint when no traffic arrives. Requires PersistentKeepalive on every peer and keepalives from the server.").

- [ ] **Step 1: `InterfaceProxy`**: property with `notifyPropertyChanged(BR.endpointRotation)`; parcel write/read appended at the end of both (`writeInt`/`readInt != 0`); copy from `Interface`; `resolve()` calls `builder.setEndpointRotation(endpointRotation)`.
- [ ] **Step 2: Editor**: a switch bound two-way to `config.interface.endpointRotation` in the interface section with the hint text under it. Details: a row "Endpoint rotation: on", visible only when true.
- [ ] **Step 3: README**: `## Endpoint rotation` with three bullets: behaviour, client requirement (`PersistentKeepalive` on peers with an endpoint), server requirements (keepalive no longer than the client's; distinct DNAT targets or SNAT per public address). Link the spec.
- [ ] **Step 4: Build**: `./gradlew :ui:assembleDebug` — BUILD SUCCESSFUL. Manually: toggle saves into the `.conf` (`EndpointRotation = on`), toggle off removes the line, saving with rotation on and no keepalive shows the config error.
- [ ] **Step 5: Commit** — `git commit -m "feat(ui): endpoint rotation switch"`

### Task 7: Manual end-to-end check

No code. Device + a server reachable on two addresses (documentation examples: `192.0.2.10`, `198.51.100.10`) under one hostname, server peer `PersistentKeepalive = 20`, client peer `PersistentKeepalive = 25`, rotation on.

- [ ] Tunnel up, browse: no rotation logs (`adb logcat -s AmneziaWG/GoBackend`).
- [ ] Block the current address on the server side (`iptables -I INPUT -d <addr> -p udp --dport <port> -j DROP`): within ~75 s one INFO rotation line, traffic resumes, an open SSH session survives.
- [ ] Block both: WARN "full round failed" lines with growing gaps capped at 60 s; unblock one: traffic resumes within one backoff period.
- [ ] Airplane mode on/off with rotation on: no crash, recovers.
- [ ] Tunnel without the flag: behaviour and `.conf` contents unchanged.

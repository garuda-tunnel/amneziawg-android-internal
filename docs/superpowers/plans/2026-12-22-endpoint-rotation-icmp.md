# ICMP Endpoint Rotation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Detect a dead IPv4 path with per-peer in-tunnel Echo probes and move the peer to the next candidate without tearing down the VPN.

**Architecture:** Config validation establishes which peer owns each probe target; a userspace TUN decorator injects and intercepts probes for independent Go state machines owned by the native handle. A JVM-testable Java session owns DNS, statistics and status delivery; `TunnelManager` serializes user intents above both backends.

**Tech Stack:** Java 17, Kotlin/Android data binding (min SDK 24), JUnit 4, JNI, Go (`go.mod` declares `1.25.0`), amneziawg-go `v3.1.20260814`.

**Spec:** `docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md` (approved; its design author's calls are binding).

## Global Constraints

- Work on `feat/endpoint-rotation` from `110cb71f` (upstream base `ff15093b`); do not modify or repin **amneziawg-go**. All new native code lives in `tunnel/tools/libwg-go`.
- `[Peer]` `EndpointRotationProbe = <IPv4 address>` enables per-peer rotation, is never sent to UAPI, and is not importable by the stock client (`UNKNOWN_ATTRIBUTE`).
- Without a probe target, serialization and behavior stay unchanged except for the specified lifecycle fixes and applied-endpoint display. One Go tunnel is active at a time. Rotation is userspace-only; the kernel refusal is `ENDPOINT_ROTATION_UNSUPPORTED`.
- Healthy: one probe every **30 s**, with a **5 s** reply deadline. Confirming: probes **5 s** apart, **three consecutive misses** (about **45 s** worst-case detection).
- Trial: send immediately, deadline `max(10 s, 2 × RekeyTimeout)`; override upper bound or **5 s** when unset. After that, probes every **5 s** with a **5 s** deadline; **three consecutive misses** fail the address.
- Backoff: **5, 10, 20, 40, then 60 s (cap)**; reset on a successful trial. At most **16** shuffled IPv4 addresses per resolution; Java polls requests within **about 1 s**. A literal IPv4 endpoint is never re-resolved.
- `IpcSet` only, no forced initiation. Go is the sole endpoint writer; retain Android roaming disablement, private UAPI socket, original source port and session. No direct/underlay ICMP, no teardown on rotation or rotating network change, no offline pause and no per-probe logging.
- Symmetric return path is required. DNAT each public address to a distinct server address, or SNAT at ingress. Target must answer ICMP Echo; no server keepalive prerequisite.
- Do not share a peer's probe or DNS wait with another peer. Shared native stalls (including `IpcSet` behind a stalled send) remain outside the independence and bounded-teardown guarantees. Stale session results/callbacks must not reach a replacement.
- Apply CAPR; English throughout, Javadoc/Go doc for public contracts, canonical formatting, deterministic tests with documented intent. No new production dependency or blanket test relaxation.
- Go host gate from `tunnel/tools/libwg-go`: `go test -race ./rotation/... && go vet ./rotation/...`. SDK/NDK gate from repo root: `./gradlew --no-daemon --stacktrace :tunnel:testDebugUnitTest :ui:testDebugUnitTest :ui:assembleDebug` (add the UI unit gate in Task 8). Only SDK/NDK CI proves Android glue, JNI and the APK here.
- `JVM` below means `.superpowers/sdd/2026-12-19-endpoint-rotation/jvm-test.sh` from the repo root. It is a local, untracked tunnel-only harness; confirm the JUnit output lists real tests. Do not commit harness edits or claim it proves Android/Gradle/UI behavior.

## Review Focus

1. Textually different AllowedIPs with the same network bits must not let the wrong peer own a probe target (Task 1).
2. A batched TUN write with both a matching reply and app traffic must deliver all app packets in order with the original write offset (Task 3).
3. An old reply after the ICMP sequence wraps must not establish health on a different trial (Task 2).
4. A resolver returns after its timeout and then the handle is replaced: neither Go candidates nor displayed candidates may change (Task 7).
5. A network event queued behind an explicit DOWN must not resurrect the tunnel from an old UI snapshot (Task 8).

---

**File map and order:** config and validation (1) → packet codec (2) → TUN decorator (3) → engine (4) → real-device integration and endpoint lever (5) → native bridge (6) → Java owner and Android wiring (7) → manager serialization (8) → editor/detail/docs and verification (9). These are successive gates for one feature, not independent projects. Until Task 7 the older Java monitor remains the active implementation of the unreleased interface flag; keep every intermediate commit buildable, but do not ship a partial branch. Task 9 removes the flag and all of its consumers together.

### Task 1: Probe configuration and ordinary parser regressions

**Files:**
- Modify: `tunnel/src/main/java/org/amnezia/awg/config/Peer.java` (`parse`, builders, serializers, equality), `tunnel/src/main/java/org/amnezia/awg/config/Config.java` (`Builder.build`, UAPI serializer), `tunnel/src/main/java/org/amnezia/awg/config/BadConfigException.java` (`Location`), `tunnel/src/main/java/org/amnezia/awg/backend/AwgQuickBackend.java` (`setState`).
- Test: `tunnel/src/test/java/org/amnezia/awg/config/{EndpointRotationConfigTest,BadConfigExceptionTest}.java`.
- Modify fixtures: `tunnel/src/test/resources/{invalid-number,syntax-error}.conf`; reuse `tunnel/src/test/resources/working.conf.expected`.

**Interfaces:**
- Consumes: `InetAddresses.parse(String): InetAddress`, ordered `Config.getPeers(): List<Peer>`, `Interface.getAddresses(): Set<InetNetwork>`, `Peer.getAllowedIps(): Set<InetNetwork>`, and the existing `Config.Builder.build() throws BadConfigException`.
- Produces: `Peer.getEndpointRotationProbe(): Optional<Inet4Address>`, `Peer.Builder.parseEndpointRotationProbe(String): Peer.Builder throws BadConfigException`, `Config.hasEndpointRotationProbe(): boolean`, `Config.toAwgUserspaceString(Map<Key, Inet4Address> endpointOverrides): String`, `Location.ENDPOINT_ROTATION_PROBE("EndpointRotationProbe")`.

- [ ] **Step 1: Write failing config tests.** Use synthetic keys, `192.0.2.0/24`, `198.51.100.0/24` and `2001:db8::/32` fixtures, no DNS. In the snippets below, `parse`, `uapi`, `bad`, `assertReason` and `config` denote test-local fixture/typed-error helpers, not new production APIs.

  ```java
  // probeRoundTripsWithoutKeepaliveAndNeverReachesUapi
  assertEquals(config, parse(config.toAwgQuickString()));
  assertTrue(config.toAwgQuickString().contains("EndpointRotationProbe = 192.0.2.9\n"));
  assertFalse(uapi(config).contains("RotationProbe"));
  // omittedProbeKeepsGoldenSerializationAndOrdinaryKeepalive
  assertEquals(workingGolden, parse(working).toAwgQuickString());
  assertEquals("15-25", parse(ordinaryRange).getPeers().get(0).getPersistentKeepalive().orElseThrow());
  // missingPrerequisitesAreConfigErrors
  assertReason(noEndpoint, Section.PEER, Location.ENDPOINT, Reason.MISSING_ATTRIBUTE);
  assertReason(noIpv4InterfaceAddress, Section.INTERFACE, Location.ADDRESS, Reason.MISSING_ATTRIBUTE);
  assertReason(hostnameProbe, Section.PEER, Location.ENDPOINT_ROTATION_PROBE, Reason.INVALID_VALUE);
  assertReason(ipv6MappedProbe, Section.PEER, Location.ENDPOINT_ROTATION_PROBE, Reason.INVALID_VALUE);
  assertReason(emptyProbe, Section.PEER, Location.ENDPOINT_ROTATION_PROBE, Reason.INVALID_VALUE);
  // effectiveOwnerUsesLongestPrefixAndLastEqualPrefix
  assertTrue(parse(own32AgainstOther24).hasEndpointRotationProbe());
  assertReason(other32AgainstOwn24, Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
  assertReason(laterDifferentHostBitsSame24, Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
  assertReason(earlierNonrotating32StillOwnedAfterSameKeyEmptySection,
               Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
  // repeatedRotatingKeyRejectedEvenIfSecondSectionHasNoEndpoint
  assertReason(repeatedRotatingKey, Section.PEER, Location.PUBLIC_KEY, Reason.INVALID_VALUE);
  // resolvedOverrideAffectsOnlyNamedPeer
  assertTrue(uapiWithOverride.contains("endpoint=198.51.100.7:51820\n"));
  assertEquals(unselectedPeerBefore, unselectedPeerAfter);
  ```

  Also assert `persistent_keepalive_interval` is unchanged with a range, `off` is accepted, and the non-probe-only repeated-peer fixture still parses. Give the later-equal-prefix fixture `192.0.2.8/24` then `192.0.2.99/24`, both covering `192.0.2.9`; reverse order to assert acceptance when the probe peer wins.

- [ ] **Step 2: Verify red.** `JVM EndpointRotationConfigTest BadConfigExceptionTest` should fail compiling the new probe contract. Independently remove the two `@Ignore`s with the old fixtures first: `JVM BadConfigExceptionTest` must show both formerly skipped failures.
- [ ] **Step 3: Restore typed parser coverage with corrected fixtures.** Upstream `093139bc` tests error categories, `108ae682` deliberately permits empty attribute values at the grammar layer, and `6e067b65` replaced integer keepalive with AWG3 raw/range strings. Do not tighten either parser. In `invalid-number.conf` use `[Interface] ListenPort = 0L` and assert `INVALID_NUMBER / LISTEN_PORT / INTERFACE`; in `syntax-error.conf` use `Endpoint 192.0.2.1:51820` (no `=`) and retain `SYNTAX_ERROR / TOP_LEVEL / PEER`. Add a positive class-level note explaining the fixture choices and a test that `Endpoint =` produces `INVALID_VALUE / ENDPOINT / PEER`; remove the `Ignore` import. Use separate fixture streams per test when exercising the same fixture twice.
- [ ] **Step 4: Implement peer parsing and validation.** Accept dotted IPv4 literals only: reject any `:` before `InetAddresses.parse` (Java can collapse a mapped address to IPv4), require `Inet4Address`, and report empty/invalid text at the probe location. Store the optional in peer construction/equality/hash and write it after `Endpoint` in awg-quick only. In `Config.Builder.build`, validate endpoint, first IPv4 interface address, effective owner and unique rotating key. Java startup UAPI emits `allowed_ip` additions in section order, with no per-section `replace_allowed_ips`: scan ordered sections, ignoring self-key sections (dummy in pinned `device/uapi.go`), taking the longest matching IPv4 prefix and replacing equal-length matches in encounter order. Compare masked address bytes, including `/0`; compare ownership by public key. Earlier allowed prefixes of a repeated nonrotating key remain effective. Route mismatch also covers no matching prefix. Skip the new validation on configs without a probe.
- [ ] **Step 5: Implement numeric UAPI overrides and the early kernel guard.** No-arg serializer delegates with an empty map; the peer serializer uses an override's numeric host and the original port rather than ordinary resolution only when overridden. Do not clone the peer or rewrite the saved hostname. At the existing AwgQuick guard before any teardown/commands, reject `UP` when `hasEndpointRotationProbe()` (retain the legacy flag as a second condition until Task 9).
- [ ] **Step 6: Verify green.** `JVM EndpointRotationConfigTest BadConfigExceptionTest AttributeTest InetEndpointTest ConfigTest` → `OK`, and `:tunnel:testDebugUnitTest :ui:assembleDebug` in SDK CI → green. The SDK gate compiles the changed guard.
- [ ] **Step 7: Commit** the listed files as `feat(config): add peer endpoint rotation probe`.

### Task 2: IPv4 Echo packet codec

**Files:**
- Create: `tunnel/tools/libwg-go/rotation/probe.go`.
- Test: `tunnel/tools/libwg-go/rotation/probe_test.go`.

**Interfaces:**
- Produces (package-private): `internetChecksum(packet []byte) uint16`; `echoRequest(source, target netip.Addr, id uint16, serial uint64) []byte`; `parseEchoReply(packet []byte) (source, destination netip.Addr, id uint16, serial uint64, ok bool)`.
- Wire contract: sequence is the low 16 bits of the monotonically increasing serial; the 8-byte big-endian serial is the echoed payload. Match source/identifier/current sequence and require the reflected full serial, so sequence wrap never aliases a retired request.

- [ ] **Step 1: Write failing codec tests.**

  ```go
  // TestInternetChecksumVectors: independent RFC 1071 and odd-byte vectors.
  check(internetChecksum([]byte{0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7}), uint16(0x220d))
  check(internetChecksum([]byte{1}), uint16(0xfeff))
  // TestEchoRequestIsIPv4ICMP: 20-byte header + 8-byte ICMP header + 8-byte serial.
  check(len(request), 36); check(request[9], byte(1)); check(request[20], byte(8))
  check(headerChecksum, uint16(0)); check(icmpChecksum, uint16(0))
  check(seqAtSerial65536, uint16(0)); check(payloadAtSerial65536, uint64(65536))
  // TestEchoReplyParsingRejectsMalformedFrames: table; feed independently built replies.
  check(validReplyWithIPv4OptionsOK, true); check(truncatedOrFragmentedOrBadChecksumOK, false)
  check(nonEchoOrInvalidCodeOrLengthOK, false); check(headerSequenceDiffersFromSerialOK, false)
  // TestEchoReplySerialSurvivesSequenceWrap
  check(oldWireSequence, newWireSequence); check(oldSerial == newSerial, false)
  ```

- [ ] **Step 2: Verify red.** `go test ./rotation -run 'Test(InternetChecksum|Echo)'` → undefined codec symbols.
- [ ] **Step 3: Implement the codec.** One's-complement IPv4/ICMP checksums, network byte order, Echo type 8/code 0 and a fixed nonzero TTL (64). Reply type 0/code 0; validate IPv4 version, IHL, total length, protocol, fragment bits and checksums before reading fields; use IHL to locate the ICMP header. The parser returns identity, not policy; only Task 3 may accept a reply against an outstanding ticket.
- [ ] **Step 4: Verify green.** `go test -race ./rotation -run 'Test(InternetChecksum|Echo)'` → `ok`.
- [ ] **Step 5: Commit** both files as `feat(rotation): encode and identify IPv4 echo probes`.

### Task 3: TUN injection, interception and idle wake-up

**Files:**
- Create: `tunnel/tools/libwg-go/rotation/tun.go`.
- Test: `tunnel/tools/libwg-go/rotation/tun_test.go`.

**Interfaces:**
- Consumes: Task 2 `echoRequest` / `parseEchoReply`, pinned `tun.Device` (`Read`/`Write` with offset, fixed `BatchSize`).
- Produces: `type ProbeReply struct { At time.Time }`; `type ProbeFunc func(source, target netip.Addr) (replies <-chan ProbeReply, cancel func(), err error)`; `WrapTUN(inner tun.Device, enabled bool, id uint16, now func() time.Time) (tun.Device, *ProbeTUN)`; `(*ProbeTUN).Probe(source, target netip.Addr) (<-chan ProbeReply, func(), error)`; `(*ProbeTUN).StopPump() error`; `(*ProbeTUN).Close() error`. Disabled returns `(inner, nil)` with no pump.

- [ ] **Step 1: Write failing wrapper tests.** Use a blocking fake TUN with a close signal, batch size > 1 and channel barriers; test with nonzero offsets and independent reply fixtures.

  ```go
  // TestProbeWakesIdleRead: fake Read has entered but not supplied a packet.
  check(readCount, 1); check(readBytesAtOffset, wantEcho); check(rawReadStillIdle, true)
  // TestTUNPreservesMixedWriteBatch: ordinary, matched reply, ordinary.
  check(rawWritesAtOffset, [][]byte{firstAppPacket, secondAppPacket})
  check(probeReplies, 1); check(forwardedOffset, originalOffset)
  // TestUnmatchedAndRetiredRepliesDoNotCompleteProbe
  check(deliveredToProbeAfterWrongSourceIDSequenceDestinationOrRetirement, 0)
  check(deliveredToProbeForOldFullSerialWithSameWireSequence, 0)
  // TestTUNPreservesReadBatchAndClose: count/data with recoverable error, then idle close.
  check(copiedSizesAndData, wantBatch); check(readErr, tun.ErrTooManySegments)
  check(rawClosesAfterStopPumpThenClose, 1); check(pumpExited, true); check(readErrAfterClose, os.ErrClosed)
  // TestDisabledTUNReturnsOriginal
  check(tunUsedForAppTraffic, rawTUN); check(pump, nil)
  ```

- [ ] **Step 2: Verify red.** `go test ./rotation -run 'Test(ProbeWakes|TUN|Unmatched|DisabledTUN)'` → undefined wrapper contract.
- [ ] **Step 3: Implement idle read multiplexing.** Embed the real `tun.Device` for metadata/events. One dedicated pump reads full batches into owned storage at offset 0, transfers counts/sizes/errors without reusing storage until consumed, and keeps at most one batch in flight. Wrapper `Read` selects a ready probe or real batch, copies into the caller's offset, and avoids starving either source. Size for pinned `device.MaxMessageSize` and `BatchSize`; preserve data returned with `tun.ErrTooManySegments`. Queue at most one outstanding probe per validated target, without a blocking producer; cancel retires its ticket and removes any still-queued injection. Register before wake; publish the reply timestamp and completion at most once on a buffered channel so TUN writes never wait on a worker.
- [ ] **Step 4: Implement write filtering and shutdown.** Inspect `buf[offset:]` under ticket synchronization; compare source target, local destination, session identifier and active serial, and filter only a current matching reply to a ticket already emitted by `Read`. Forward app packets as ordered, original buffers at the original offset; do not call raw `Write` for an all-probe batch. Preserve the underlying result for forwarded traffic (the pinned Linux implementation reports bytes; the caller uses its error) and never mutate the caller's slice during filtering. `StopPump` quiesces the wrapper, signals pump cancellation and closes raw TUN once to release blocking `Read`; join the pump. Park device-facing `Read` during deliberate quiescence until final `Close`, avoiding a premature upstream auto-close from `RoutineReadFromTUN`. Final `Close` releases the parked reader and is idempotent; unexpected underlying terminal read errors still propagate. Do not wait on the pump while holding ticket locks.
- [ ] **Step 5: Verify green.** `go test -race ./rotation -run 'Test(ProbeWakes|TUN|Unmatched|DisabledTUN)'` → `ok` with no races or blocked cleanup. Android idle-FD wake/close still needs Tasks 6 and 9.
- [ ] **Step 6: Commit** both files as `feat(rotation): inject probes through a wakeable TUN decorator`.

### Task 4: Independent per-peer engine

**Files:**
- Create: `tunnel/tools/libwg-go/rotation/session.go` (workers, request exchange, shutdown), `peer.go` (state transitions and timers).
- Test: `tunnel/tools/libwg-go/rotation/session_test.go`.

**Interfaces:**
- Consumes: `ProbeFunc` / `ProbeReply` (Task 3); endpoint seam `type ApplyEndpoint func(publicKeyHex string, endpoint netip.AddrPort) error`.
- Produces: `const MaxCandidates = 16`; `type PeerConfig struct { PublicKeyHex string; Target netip.Addr; Candidates []netip.AddrPort; Resolve bool }`; `type ResolveRequest struct { PublicKeyHex string; ID int64 }`; `type Clock interface { Now() time.Time; NewTimer(time.Duration) Timer }`; `type Timer interface { C() <-chan time.Time; Stop() }`; `type SystemClock struct{}` implementing `Clock`; `type Log struct { Infof, Warnf func(string, ...any) }`.
- Produces: `Start(clock Clock, source netip.Addr, rekeyTimeout time.Duration, peers []PeerConfig, probe ProbeFunc, apply ApplyEndpoint, log Log) (*Session, error)`; `(*Session).PollResolutionRequests() []ResolveRequest`; `(*Session).SubmitResolution(request ResolveRequest, addresses []netip.AddrPort) bool`; `(*Session).Reset()`; `(*Session).Stop()`. First candidate is already applied by UAPI. An empty result means keep the current list; a returned `true` acknowledges the live request only.

- [ ] **Step 1: Write fake-clock and seam tests.** Use a fake clock/timer harness with worker handshakes; `at` advances to an exact virtual timestamp and drains the observable event, not a real sleep. Use distinct `A`, `B` endpoints.

  ```go
  // TestHealthyConfirmingAndRecovery (initial immediate trial succeeds at t=0).
  noProbeBefore(30*time.Second); probeAt(30*time.Second)
  probeAt(35*time.Second); replyAt(36*time.Second); noSwitch(); probeAt(65*time.Second)
  // TestThreeMissesStartTrialAndRejectRetiredReply (first healthy probe t=30).
  probeAt(30*time.Second); probeAt(35*time.Second); probeAt(40*time.Second)
  noSwitchBefore(45*time.Second); switchAndProbeAt(45*time.Second, B)
  rejectOldReply(); replyToCurrentProbe(); noSwitch()
  // TestTrialDeadlinesAndThreeMisses: small/default rekey -> 10 s; upper bound 8 -> 16 s.
  check(firstTrialDeadline(2*time.Second), 10*time.Second)
  check(firstTrialDeadline(5*time.Second), 10*time.Second)
  check(firstTrialDeadline(8*time.Second), 16*time.Second)
  check(probeOffsetsFromSwitch, []time.Duration{0, 16*time.Second, 21*time.Second})
  check(moveAfterThirdMiss, 26*time.Second)
  // TestResolutionBackoffAndCap
  check(fullRoundRequests, 1); check(addressesUsedFrom20, 16); check(staleTokenAccepted, false)
  check(backoffSeconds, []int{5, 10, 20, 40, 60, 60}); check(afterTrialSuccess, 5*time.Second)
  check(emptyOrExpiredResultFirstCandidate, A); check(freshResultFirstCandidate, B)
  check(literalResolutionRequests, 0)
  // TestApplyFailureDoesNotProbeFailedCandidate; TestNetworkResetRetiresPendingWork
  check(probesOnRejectedAddress, 0); check(switchReason, "update failure")
  check(networkResetProbeAddress, lastApplied); check(oldResolutionAccepted, false)
  // TestBlockedPeerDoesNotHoldOtherPeerAndStopJoins
  check(peerBTrialSucceededWhilePeerAWaitedForResolutionOrReply, true)
  check(probeOrEndpointCallsAfterStop, 0)
  ```

- [ ] **Step 2: Verify red.** `go test ./rotation -run 'Test(HealthyConfirming|ThreeMisses|TrialDeadlines|ResolutionBackoff|ApplyFailure|NetworkReset|BlockedPeer)'` → engine contract missing.
- [ ] **Step 3: Implement the per-peer timing and sequencing.** Initial and newly applied candidates start an immediate trial. A valid reply before the deadline (compare monotonic arrival time, not select ordering) retires the probe and schedules the next healthy probe 30 s after its send time. One miss starts confirmation immediately with the next deadlines five seconds apart. Cancel a ticket before switching/resetting. Keep separate attempted index and last successfully applied endpoint; a rejected apply counts as a failed trial, logs the cause, and does not schedule a probe for that address. An actual switch logs public key, old/new address and probe/update failure reason; log full failed rounds at WARN and nothing per probe.
- [ ] **Step 4: Implement resolution, reset and stop.** At round end issue one monotonically tokenized request for a hostname, wait for a result, then start backoff. Poll drains only unclaimed requests. Under the peer's short request lock, accept/commit a single matching response before acknowledging; defensively copy/deduplicate/cap the list, leaving it unchanged on empty. A reset invalidates unaccepted tokens, not already-committed lists. Use an **8 s** Go-side request expiry (builder choice: 1 s pickup + 5 s Java budget + margin) to keep cycling if Java never responds. Literal endpoints skip the request and enter backoff directly. A reset coalesces per worker, retires any outstanding probe/DNS request, clears misses and immediately trials the currently applied address without reapplying it; begin a new scan from there, retaining the backoff level until a successful trial. Reset/submit never wait for a peer's I/O; signal all peers before joining on Stop. Ordinary stop cancels the timers and probe/resolve waits immediately; a synchronous native apply is the specified exception, not a detached goroutine.
- [ ] **Step 5: Verify green.** `go test -race ./rotation/... && go vet ./rotation/...` → `ok`, no races or vet findings.
- [ ] **Step 6: Commit** the listed files as `feat(rotation): run independent peer probe state machines`.

### Task 5: Prove rotation against real amneziawg-go and narrow `SetEndpoint`

**Files:**
- Modify: `tunnel/tools/libwg-go/rotation/rotation.go`, `tunnel/src/main/java/org/amnezia/awg/GoBackend.java` (legacy native method documentation until Task 7).
- Test: `tunnel/tools/libwg-go/rotation/rotation_test.go`.
- Modify: `.github/workflows/tests.yml` (`go` job).

**Interfaces:**
- Consumes: Task 3 `WrapTUN`/`ProbeTUN`, Task 4 `Start`/`Session`/`Clock`; pinned `bindtest.NewChannelBinds()`, `tuntest.NewChannelTUN()`, `device.NewDevice`, `IpcGet` and `IpcSet`.
- Produces: existing `SetEndpoint(dev *device.Device, publicKeyHex string, endpoint string) error` with **only** the update result; keeps argument/unknown-peer checks and `update_only=true`. Returns no send/handshake error.

- [ ] **Step 1: Write failing host integration tests.** Adapt `genTestPair`/`ping`; use known initial/replacement channel ports, not `ChannelBind.Open`'s random reported port. Replace the test's blocking gate with a synchronized silent drop wrapper over `bindtest`: it routes both aliases to the same responder and models return symmetry by dropping responder sends only while the client's selected alias is the blocked path. Cut one direction per subtest; don't simulate outage by making `IpcSet` wait. Give each channel wait a wall-clock watchdog; timing assertions use the injected engine clock and receive/reply barriers.

  ```go
  // TestRotationProbeTraversesPeerAndHealthyIdleNeedsNoKeepalive
  check(responderObservedRequest, true); check(appTUNSawProbeReply, false)
  check(endpointAfterRepeatedThirtySecondProbes, firstEndpoint)
  // TestRotationMovesAfterDirectionalPathFailure (subtests outbound/inbound)
  check(appliedAfterTwoMisses, firstEndpoint); check(appliedAfterThreeMisses, secondEndpoint)
  check(echoReplyAndOrdinaryTrafficOnReplacement, true); check(peerAfter, peerBefore)
  check(sessionHandshakeTimestampAfter, establishedHandshakeTimestamp)
  // TestRotationRejectsEchoFromWrongPeerOrWrongSource
  check(positiveControlWrongPeerTrafficWithItsOwnSourceReachedApp, true)
  check(endpointAfterThreeMissesDespiteForgedEcho, secondEndpoint)
  // TestSetEndpointDoesNotInitiateAndRejectsBadApply
  check(applyToUnreachableButValidNumericEndpointErr, nil)
  check(outerSendsDueToIdleSetEndpoint, 0)
  check(invalidEndpointReturnedError, true); check(endpointAfterBadApply, lastGood)
  // TestRotationTeardownJoinsBeforeDeviceClose
  check(outstandingEngineWorkAfterStopAndClose, 0); check(rawTUNCloses, 1)
  ```

  Have the responder read ordinary IPv4 Echo through its `Inbound` channel and emit a checksum-correct Echo Reply via `Outbound`; don't feed the client wrapper on the happy path. For wrong-peer proof, give the client an alternate public key with a covering but less-specific prefix. In that subtest, capture the current Echo ticket via the real responder, switch the test responder to the alternate identity, and send the exact matching Echo Reply through that peer; keep virtual time held until a legitimate packet from that identity and its own allowed source reaches the client app TUN. Also send an Echo with a different inner source through the intended peer in a separate case; it must not satisfy the ticket even if routable. Test the negative by advancing to three misses and observing failover, not only by waiting for absence. Check real authenticated payload delivery and unchanged handshake time after failover; keep the transfer within the original session lifetime and do not use transfer counters as health.
- [ ] **Step 2: Verify red.** `go test ./rotation -run 'TestRotation|TestSetEndpointDoesNotInitiate'` must fail at least the old `SetEndpoint` contract (old branch returns a bind/handshake-dependent result or emits initiation). For that red test, capture native sends with no staged packets and allow initiation by arranging an idle/unhandshaken peer or moving past the dependency's initiation rate limit; don't let the existing rate limit mask the old call.
- [ ] **Step 3: Implement the endpoint lever change.** Remove the second peer lookup and forced initiation; return only the wrapped `IpcSet` result. Retain tests for bad UAPI input, unknown peer, session retention and disabled roaming; replace the old expectation that switching triggers a handshake. Remove `TestGatedBindConcurrentToggle` and the handshake-age/keepalive criterion test. Refresh both native/Java contract documentation.
- [ ] **Step 4: Verify green at the Go gate.** Change the existing Go job to `go test -race ./rotation/...` and retain `go vet ./rotation/...` with `go-version-file: tunnel/tools/libwg-go/go.mod`. Locally run both plus `go test -race ./rotation -run 'TestRotation' -count=10`; expect `ok`. Verify the red behavior test reaches the new command and that the actual Go job runs on the feature push and PR, not just an APK job.
- [ ] **Step 5: Commit** the listed files as `test(rotation): prove in-place ICMP failover with the pinned device`.

### Task 6: Handle-owned Go control and JNI bridge

**Files:**
- Create: `tunnel/tools/libwg-go/rotation/control.go`.
- Test: `tunnel/tools/libwg-go/rotation/control_test.go`.
- Modify: `tunnel/tools/libwg-go/api-android.go` (`TunnelHandle`, `awgTurnOn/Off`, rotation exports), `tunnel/tools/libwg-go/jni.c`, `tunnel/tools/libwg-go/Makefile` (private UAPI linker symbol); `tunnel/src/main/java/org/amnezia/awg/GoBackend.java` (JNI declarations), `tunnel/src/main/java/org/amnezia/awg/backend/GoBackend.java` (temporarily pass `false` to new `awgTurnOn` arity).

**Interfaces:**
- Consumes: Task 3 wrapper and Task 4 session contract, Task 5 `SetEndpoint`. Nonrotating handles still use the raw device and no control object.
- Produces (Go host): `NewControl(clock Clock, probe ProbeFunc, stopPump func() error, apply ApplyEndpoint, log Log) *Control`; `(*Control).Start(spec string) error`; `(*Control).Poll() string`; `(*Control).Submit(publicKeyHex string, id int64, endpoints string) (bool, error)`; `(*Control).Reset() bool`; `(*Control).Stop() error`.
- Produces (JNI Java declarations in `org.amnezia.awg.GoBackend`): `int awgTurnOn(String ifName, int tunFd, String settings, boolean rotating)`; `int awgStartRotation(int handle, String spec)`; `@Nullable String awgPollRotationRequests(int handle)`; `int awgSubmitRotationResolution(int handle, String publicKeyHex, long id, String endpoints)`; `int awgResetRotation(int handle)`. Go exports have the same names, `int32` handle/results, `bool` for the wrap choice (C declaration `GoUint8`-equivalent unsigned byte), `int64` request ID and Go strings; poll returns a caller-freed `*C.char`.
- Wire contract (internal ASCII): Start header `<source IPv4>\t<RekeyTimeout seconds>\n`, then `<64 lowercase hex key>\t<target IPv4>\t<0 literal | 1 DNS>\t<comma-separated numeric IPv4:port>\n` per peer. Poll rows `<hex key>\t<positive decimal request ID>\n`, or `""` when live and idle; `null` when no live control. Submit accepts the same comma-separated endpoints (`""` means no new list). Return `0` success, `-1` missing/stopped handle or no control, `-2` invalid input/start rejected, `1` stale request (submit only).

- [ ] **Step 1: Write failing control tests.**

  ```go
  // TestControlRejectsMalformedStartWithoutWork
  check(startInvalidKeyTargetCandidateOrEmptyPeerListErr, true); check(probesStarted, 0)
  // TestControlPollClaimsAndSubmitAcknowledgesOnlyLiveToken
  check(firstPoll, publicKeyHex+"\t1\n"); check(secondPoll, "")
  check(malformedResultAccepted, false); check(validLiveResultAccepted, true)
  check(duplicateOrAfterResetAccepted, false)
  // TestControlStopQuiescesBeforeClosingPump
  check(pumpCloseObservedAfterPeerExit, true); check(repeatedStopCallsPump, 1)
  check(lateStartOrSubmitCanAffectNewControl, false)
  ```

- [ ] **Step 2: Verify red.** `go test ./rotation -run 'TestControl'` → control symbols missing.
- [ ] **Step 3: Implement the host control boundary.** Parse complete settings before starting any goroutine; reject invalid IPv4/port, public keys, duplicate key or target, missing candidates, counts over 16, and malformed unsigned 32-bit timeout. Validate refresh port against that peer's original endpoint port; empty is valid. Close control first, stop/join peers, then quiesce/join the pump once; don't hold the control mutex while joining. After a stop/replace or reset the old request token cannot be acknowledged. Do not move protocol/state logic into cgo.
- [ ] **Step 4: Wire the native lifetime and exact ABI.** On rotating `awgTurnOn`, choose one random 16-bit session identifier (`crypto/rand`, handle read failure), wrap the FD's actual TUN before `device.NewDevice`, and store control with the handle. Keep roaming disablement; use handle-scoped INFO/WARN loggers with `AmneziaWG/GoBackend`. Failed startup closes the device/wrapper/listener it owns exactly once (do not raw-close a detached FD already owned by a `Device`). Keep the `RWMutex`; assign monotonically up to `MaxInt32` and fail/clean up on exhaustion rather than wrapping/reusing. On `awgTurnOff`, delete the handle under the write lock, release it before blocking shutdown, close the listener, stop the control before `device.Close()`. Keep the old endpoint export only for the old Java caller until Task 7. Copy JVM string data synchronously, release all acquired UTF chars on all paths, free poll C strings after `NewStringUTF`, and use exact-size C types consistent with the generated cgo header (including 64-bit ID on 32-bit ABIs). Check both debug and release package path substitution: the current `-X` names `.../amneziawg-go/ipc`, but the linked variable is **`github.com/amnezia-vpn/amneziawg-go/v3/ipc.socketDirectory`**. Correct that symbol without disturbing Go/C prerequisites; check the private socket on device in Task 9.
- [ ] **Step 5: Verify green.** `go test -race ./rotation/... && go vet ./rotation/...` → `ok`; SDK CI `:ui:assembleDebug` must compile/link the Go/C bridge and Java signatures. This is build evidence only, not proof of JNI invocation at runtime.
- [ ] **Step 6: Commit** the listed files as `feat(libwg-go): bind rotation control to the native tunnel handle`.

### Task 7: Java session ownership, underlying DNS and statistics

**Files:**
- Create: `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendSession.java` (owner, native/worker seams, request processing), `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendStatistics.java` (UAPI parser).
- Test: `tunnel/src/test/java/org/amnezia/awg/backend/{GoBackendSessionTest,GoBackendStatisticsTest}.java`.
- Modify: `tunnel/src/main/java/org/amnezia/awg/backend/{GoBackend,Statistics,StatusCallback,AwgQuickBackend}.java` (startup/stop, stats/status); `ui/src/main/java/org/amnezia/awg/model/TunnelManager.kt` (callback consumer only).
- Remove: `tunnel/src/main/java/org/amnezia/awg/backend/{EndpointRotationMonitor,EndpointRotationPolicy}.java` and `tunnel/src/test/java/org/amnezia/awg/backend/{EndpointRotationMonitorTest,EndpointRotationPolicyTest}.java`; `testOptions.unitTests.isReturnDefaultValues` from `tunnel/build.gradle.kts`; legacy `awgSetEndpoint` declaration/export from `tunnel/src/main/java/org/amnezia/awg/GoBackend.java` and `tunnel/tools/libwg-go/{api-android.go,jni.c}`.

**Interfaces:**
- Consumes: Task 1 config/accessors/numeric serializer, Task 6 JNI contract, existing `InetEndpoint.resolveAllIpv4(InetEndpoint.Resolver, int): List<Inet4Address>`, `InetEndpoint.isResolved(): boolean`, `Attribute.parseUintRangeUpperBound(String): long`.
- Produces (package-private, pure Java): `GoBackendSession.PeerPlan(InetEndpoint endpoint, Inet4Address target, List<Inet4Address> initialCandidates)`; `GoBackendSession.Owner` with `begin(Object serviceToken, Tunnel tunnel, Config config): GoBackendSession`, `attachHandle(GoBackendSession session, int handle): boolean`, `publish(GoBackendSession session): boolean`, `current(): @Nullable GoBackendSession`, `close(GoBackendSession session): void`, `destroyService(Object serviceToken): void`, `isCurrent(GoBackendSession session): boolean`. Session exposes `tunnel()`, `config()`, `handle()`, `candidates(): Map<Key, List<String>>` (immutable numeric `IP:port` snapshot), `enableRotation(Inet4Address source, long rekeyTimeoutSeconds, Map<Key, PeerPlan> peers): void` and `resetRotation(): boolean` (true for an enabled current session only).
- Seams: `GoBackendSession.Native` with `turnOff(int)`, `startRotation(int, String): int`, `pollRotationRequests(int): @Nullable String`, `submitResolution(int, String, long, String): int`, `resetRotation(int): int`, `getConfig(int): @Nullable String`; `GoBackendSession.Resolver.resolve(InetEndpoint endpoint): List<Inet4Address>` (interruptible, empty on no usable answer); `Owner(Native nativeCalls, Resolver resolver, ScheduledExecutorService scheduler, ExecutorService dnsExecutor, Executor callbackExecutor, StatusCallback statusCallback, Consumer<String> warn)`. Inject manual scheduler/executors in tests; play no real Android methods. Let `Owner` own references and each session own only its tasks/cancellations, not the shared executor lifetime.
- Produces: `GoBackendStatistics.parse(String uapi, Map<Key, List<String>> candidates, LongSupplier elapsedMillis, BooleanSupplier current): Statistics`; `Statistics.PeerStats(long rxBytes, long txBytes, long latestHandshakeEpochMillis, @Nullable String appliedEndpoint, List<String> endpointCandidates)`; package-private `Statistics(LongSupplier elapsedMillis, BooleanSupplier current)` and `add(Key, long, long, long, @Nullable String, List<String>)`; public `Statistics.isCurrent(): boolean`. `StatusCallback.onStatusChanged(Tunnel tunnel, boolean connected)` runs on the main executor after ownership recheck. Public backend entrypoint `GoBackend.resetEndpointRotation(Tunnel tunnel): boolean`.

- [ ] **Step 1: Write failing Java unit tests.** Use manual queues/fake time plus fake JNI, including blocked/delayed jobs completed in deliberately wrong order. A fake service token is an identity object, not an Android service. Use the actual session owner and parser.

  ```java
  // staleStartupCleanupCannotStopReplacementStatusJob
  assertEquals(List.of(oldHandle), handlesClosed);
  assertEquals(List.of(newTunnel), deliveredConnectedCallbacks);
  // onDestroyDuringStartupRejectsLateHandleAndEmitsNoUp
  assertFalse(owner.attachHandle(destroyedSession, lateHandle));
  assertEquals(List.of(lateHandle), handlesClosed);
  assertNull(owner.current());
  // lateOnDestroyFromALeavesBRunning; staleQueuedStatusDoesNotFollowActiveTunnel
  assertSame(bSession, owner.current());
  assertEquals(List.of(bTunnel), deliveredConnectedCallbacks);
  // blockedDnsDoesNotDelayOtherPeerAndLateResultCannotAlterCandidates
  assertEquals(1000, requestPollPeriodMillis);
  assertEquals(5000, timeoutMillis);
  assertEquals("", submittedTimedOutAnswer);
  assertEquals(newPeerBEndpoints, currentCandidates.get(peerB));
  assertEquals(List.of(oldPeerAEndpoint), currentCandidates.get(peerA));
  assertEquals(List.of(), lateSubmissionsToReplacement);
  // onlyAcceptedNonemptyResultsReplaceImmutableCandidates
  assertEquals(16, acceptedCandidates.size());
  assertEquals(beforeRejectedToken, afterRejectedToken);
  // parsesAppliedEndpointPerPeerWithoutInheritingPreviousBlock
  assertEquals("198.51.100.3:51820", parsed.peer(rotatingKey).appliedEndpoint());
  assertEquals("[2001:db8::1]:51820", parsed.peer(ordinaryKey).appliedEndpoint());
  assertNull(parsed.peer(noEndpointKey).appliedEndpoint());
  assertEquals(List.of(), parsed.peer(ordinaryKey).endpointCandidates());
  assertFalse(staleStatistics.isCurrent());
  ```

- [ ] **Step 2: Verify red.** Use `:tunnel:testDebugUnitTest --tests '*GoBackendSessionTest' --tests '*GoBackendStatisticsTest'` on SDK CI → missing production contracts. For the local JVM option, extend the untracked harness's allowlist to add `GoBackendSession`, `GoBackendStatistics`, `Tunnel`, and `StatusCallback` (and no Android glue); require named, nonzero JUnit results. Leave the harness untracked.
- [ ] **Step 3: Implement pure Java session ownership and delivery.** `begin` registers a pending session (not reported UP); `attachHandle` adopts once or closes the rejected late handle itself; publish only the same still-live session after socket protection and native setup, and start its existing handshake status polling, never using handshake or RX for rotation. Keep token/handle/job transitions under one short owner lock; close only the captured session, perform native close and cancels outside it, and make cleanup idempotent. `destroyService` only claims the pending/current session owned by the supplied service token. Queue status/state notifications with the captured tunnel/session generation and recheck ownership **on delivery**, not before posting; discard old same-tunnel publications and stale DOWN against replacements. Handshake polling uses the captured handle, not a reread of a global tunnel. The manager status callback consumes the explicit tunnel on Main directly (do not launch another coroutine or find the current first UP tunnel). Bind the kernel status job to its captured tunnel and give queued delivery a job identity guard; don't change its handshake semantics.
- [ ] **Step 4: Implement the re-resolution and Android DNS adapter.** Schedule request polling every 1,000 ms with one active result race per peer; start a 5,000 ms deadline covering the whole per-peer lookup. On timeout submit empty exactly once and cancel work; on a newer token for the same peer cancel the older job, suppress its completion, and update display only when native acknowledges a live, nonempty result for the same session. A worker that was logically canceled cannot publish even if the DNS call later returns. Pick `INTERNET` + `NOT_VPN`, `VALIDATED` first, using existing `ConnectivityManager` selection; divide the remaining total budget across remaining networks so a quick failure can fall through. Use one path on every API level: `Network.getAllByName` on an isolated per-peer worker, adapted through `resolveAllIpv4`, capped at 16 and shuffled. Interrupt on timeout. Do not queue another physical call for that peer/session until the previous one returns; report empty for later requests while it is stuck. The platform call may finish late: no late delivery, no wait during cleanup, no bounded worker queue shared across peers. (Controller call: no second `DnsResolver` path. A stuck lookup costs one parked thread per peer.) Log empty/timeouts at WARN, not per poll.
- [ ] **Step 5: Wire startup and explicit stop.** In backend `GoBackend`, replace the shared handle/config/tunnel/status fields with `Owner` snapshots. Resolve only probe peers to distinct shuffled IPv4 candidates (ordinary resolver, existing 10 attempts and 1 s retry spacing for transient failures); empty/IPv6-only fails with `DNS_RESOLUTION_FAILURE` before `establish()`. Resolve ordinary peers as before. Use the first IPv4 `Address` for source, `parseUintRangeUpperBound` for an explicit `RekeyTimeout`, and a typed `BadConfigException` at `Location.REKEY_TIMEOUT` for a malformed override on rotating UP; default to 5 s, use a `long`. Serialize only selected numeric overrides into UAPI, pass the rotating bit into `awgTurnOn`, protect sockets, start rotation, publish; failure rolls back only the captured session. Use the service's own destruction flag/monitor for registration versus `onDestroy` (no native I/O in that critical section); reset the static service future only if it still refers to the destroyed generation. Keep rollback to previous config and `stopSelf` only on explicit DOWN, not internal replacement DOWN. Remove the old monitor/policy, legacy JNI setter and blanket default-values setting.
- [ ] **Step 6: Wire statistics and the reset endpoint.** Parse each `public_key=` block independently, flush the last one and clear preceding fields even on malformed keys; preserve transfer/handshake parsing. Store `endpoint=` as the numeric string from UAPI, never the configured hostname or the last requested candidate. Parse kernel `awg show ... dump` peer field `parts[2]` (`(none)` → null) and expose empty candidates there. Feed `Statistics` an ownership predicate for Go snapshots; `isStale()` also invalidates retired snapshots. Expose `resetEndpointRotation(tunnel)` by exact current session/tunnel identity (returns false if nonrotating/down; if a rotating session is lost during the hint, callers must not fall back to restarting that session).
- [ ] **Step 7: Verify green.** `JVM GoBackendSessionTest GoBackendStatisticsTest EndpointRotationConfigTest BadConfigExceptionTest` with the local allowlist → `OK` (pure Java only); SDK CI `:tunnel:testDebugUnitTest :ui:assembleDebug` → green, including no skipped parser tests; Go host gate stays green after removing the old export.
- [ ] **Step 8: Commit** the listed files as `feat(backend): own rotation DNS and status by tunnel session`.

### Task 8: Serialize manager operations and route network events

**Files:**
- Create: `ui/src/main/java/org/amnezia/awg/model/TunnelOperations.kt` (private-to-module, no Android/Data Binding dependencies).
- Test: `ui/src/test/java/org/amnezia/awg/model/TunnelOperationsTest.kt` (new default JVM test source set; the repo has no existing `ui/src/test` or UI JUnit dependency).
- Modify: `ui/src/main/java/org/amnezia/awg/model/TunnelManager.kt`, `ObservableTunnel.kt`, `ui/src/main/java/org/amnezia/awg/Application.kt`, `ui/build.gradle.kts`, `.github/workflows/tests.yml` (`android` job).

**Interfaces:**
- Consumes: `Backend.getState(Tunnel): Tunnel.State`, `Backend.setState(Tunnel, Tunnel.State, Config?): Tunnel.State`, Task 1 `Config.hasEndpointRotationProbe()`, Task 7 `GoBackend.resetEndpointRotation(Tunnel): boolean` and `Statistics.isCurrent()`.
- Produces: `internal class TunnelOperations(private val backendDispatcher: CoroutineDispatcher = Dispatchers.IO)` with `suspend fun <T> serialize(action: suspend () -> T): T`, `suspend fun setStateLocked(backend: Backend, tunnel: Tunnel, state: Tunnel.State, selectConfig: suspend () -> Config?, commitState: suspend (Tunnel.State) -> Unit): Tunnel.State`, `suspend fun saveLocked(backend: Backend, tunnel: Tunnel, config: Config, persist: suspend (Config) -> Config): Config`, `suspend fun networkChangedLocked(backend: Backend, networkLost: Boolean, tunnels: List<Tunnel>, selectConfig: suspend (Tunnel) -> Config, reset: suspend (Tunnel) -> Unit, restart: suspend (Tunnel) -> Unit)`. Only `serialize` acquires the mutex; the other functions run within its critical section, including in tests. Call synchronous backend APIs on `backendDispatcher`; the `reset`/`restart` adapters contain backend-specific calls, delays and per-tunnel error reporting.
- Produces: `TunnelManager.onNetworkChange(networkLost: Boolean)` (suspending, called from `Application`); existing public manager API preserved. Saved config goes through the real `saveLocked`, not a parallel test-only copy of its decision.

- [ ] **Step 1: Write failing UI-module JVM tests and enable discovery.** Add `testImplementation(libs.junit)`; use existing coroutine core (`runBlocking`, `CompletableDeferred`, `CoroutineStart.UNDISPATCHED`) and fake `Backend`/`Tunnel`, no Robolectric or Android Main dispatcher. Fake `setState(UP)` on the backend dispatcher signals entry and waits on a bounded latch; start the competing coroutine undispatched and assert no effects before releasing UP in `finally`. Test one `TunnelOperations` instance, not separate locks.

  ```kotlin
  // saveDuringSlowUpReadsActualStateAndAppliesNewConfig
  assertEquals(listOf(UP to originalConfig, UP to editedConfig), backendCommands)
  assertEquals(UP, backendState); assertEquals(editedConfig, persistedConfig)
  // saveWhileDownPersistsWithoutAStateCommand
  assertEquals(emptyList<Any>(), backendCommands); assertEquals(editedConfig, persistedConfig)
  // explicitDownQueuedBehindUpIsNotDroppedByOldUiState
  assertEquals(listOf(UP, DOWN), backendStates); assertEquals(DOWN, backendState)
  // rotatingNetworkChangeOnlyResetsIncludingNetworkLost
  assertEquals(listOf(rotating, rotating), resetCalls); assertTrue(restartCalls.isEmpty())
  // ordinaryNetworkChangeRestartsOnlyOnAvailableNetwork
  assertEquals(listOf(ordinary), restartCalls); assertTrue(resetCalls.isEmpty())
  // networkEventQueuedBehindDownDoesNotResurrectTunnel
  assertEquals(DOWN, backendState); assertTrue(restartCalls.isEmpty()); assertTrue(resetCalls.isEmpty())
  ```

- [ ] **Step 2: Verify red.** SDK runner: `./gradlew :ui:testDebugUnitTest --tests '*TunnelOperationsTest'` → missing operations class/contract (or the fake trace shows the former save/restart behavior). The tunnel Java harness does not run this suite; use CI for Kotlin execution.
- [ ] **Step 3: Implement the serialized operations.** Put a single coroutine `Mutex` in the manager-owned `TunnelOperations`. Every user intent enters once on Main, then keeps the lock over config selection, backend call, notifications and persistence even through IO dispatch. Save reads actual `backend.getState(tunnel)` inside the lock, reapplies `UP` only if actually UP, then persists in either case. Explicit state requests must always reach the manager; remove the pre-lock `ObservableTunnel` state skip, and move any name/config equality checks inside the lock or remove them. Use private locked helpers for config reads, state persistence/refresh and state transitions; no locked helper calls a public lock-taking entry point. Keep rename/delete rollback behavior; select their original state from backend under the lock. Serialize create/load/restore and boot/Always-on restore with the same mutex (snapshot the restore list after lock acquisition, then execute it in order, without `async`/`SupervisorJob` competing operations). Avoid waiting for `getTunnels()` completion while holding the lock that initial restore needs. `VpnService.onDestroy` stays outside this lock by design.
- [ ] **Step 4: Route network intents and guard result delivery.** `Application.onNetworkChange` forwards the `NONE` bit to the manager; it no longer snapshots or restarts tunnels. Inside the lock, select actual UP tunnels/configs; rotating Go tunnels only reset the captured session on any event including `NONE`, with no fallback restart on a stale reset result. For ordinary tunnels preserve the old DOWN → 500 ms delay → UP behavior and skip it on `NONE`. Reuse locked state transitions for both legs; preserve per-tunnel error handling and let cancellation propagate. On Main, do not publish or cache `Statistics` whose `isCurrent()` fails; Task 9 also rechecks after the fragment's suspension.
- [ ] **Step 5: Verify green in CI.** Add `:ui:testDebugUnitTest` to the existing Android command, do not create another build job. Upload both `tunnel/build/reports/tests/` and `ui/build/reports/tests/` paths even on failure. Run `:ui:testDebugUnitTest :tunnel:testDebugUnitTest :ui:assembleDebug` and verify a nonzero UI test count with the six cases above. For feature-branch CI, obtain the matching run with `gh run list --repo garuda-tunnel/amneziawg-android-internal --branch feat/endpoint-rotation --limit 1 --json databaseId,headSha`, compare `headSha`, then `gh run watch <id> --repo garuda-tunnel/amneziawg-android-internal --exit-status --interval 30`. Verify both test and build tasks ran on that SHA.
- [ ] **Step 6: Commit** the listed files as `fix(ui): serialize tunnel operations and preserve rotating connections`.

### Task 9: Editor, details, old flag removal and rollout evidence

**Files:**
- Modify: `ui/src/main/java/org/amnezia/awg/viewmodel/{PeerProxy,InterfaceProxy}.kt`, `ui/src/main/java/org/amnezia/awg/fragment/TunnelDetailFragment.kt`, `ui/src/main/java/org/amnezia/awg/util/ErrorMessages.kt`.
- Modify: `ui/src/main/res/layout/{tunnel_editor_peer,tunnel_detail_peer,tunnel_editor_fragment,tunnel_detail_fragment}.xml`, `ui/src/main/res/values/strings.xml`, `README.md`.
- Modify: `tunnel/src/main/java/org/amnezia/awg/config/{Interface,Config,BadConfigException}.java`, `tunnel/src/main/java/org/amnezia/awg/backend/AwgQuickBackend.java`.
- Test: `tunnel/src/test/java/org/amnezia/awg/config/EndpointRotationConfigTest.java`; retain ordinary serialization and parser regression fixtures.

**Interfaces:**
- Consumes: `Peer.getEndpointRotationProbe()`, `Peer.Builder.parseEndpointRotationProbe(String)`, `Config.hasEndpointRotationProbe()` (Task 1); `Statistics.isCurrent()`, `PeerStats.appliedEndpoint()` and `endpointCandidates()` (Task 7).
- Produces: `@get:Bindable var PeerProxy.endpointRotationProbe: String`, empty means off; existing configured `Endpoint` display remains. Detail view IDs: `active_endpoint_label`, `active_endpoint_text`, `endpoint_candidates_label`, `endpoint_candidates_text`, using the existing per-second status refresh.

- [ ] **Step 1: Write the final config regressions and record the UI red checklist.**

  ```java
  // obsoleteInterfaceFlagIsUnknown
  assertReason(legacyInterfaceFlag, Section.INTERFACE, Location.TOP_LEVEL, Reason.UNKNOWN_ATTRIBUTE);
  // rotatingPeerWithKeepaliveOffStillParses
  assertTrue(parse(rotatingPeerWithKeepaliveOff).hasEndpointRotationProbe());
  assertFalse(uapi(parse(rotatingPeerWithKeepaliveOff)).contains("persistent_keepalive_interval="));
  ```

  Keep Task 1's no-flag golden and the new probe/validation tests. List manual red scenarios for a build from before this task: opening a probe config provides no editable probe field; details cannot show an endpoint and candidates after a switch. A physical device or emulator is required for actual widget/parcel assertions.
- [ ] **Step 2: Verify red.** `JVM EndpointRotationConfigTest` → legacy `[Interface] EndpointRotation` still parses. On the available Android build record the two missing UI behaviors (or mark baseline UI verification not run; do not substitute an APK build for behavior).
- [ ] **Step 3: Implement editor and detail behavior.** Bind `PeerProxy.endpointRotationProbe` two-way to an empty-by-default editor row after `Endpoint` (“Endpoint rotation probe”, helper “IPv4 address; leave blank to disable rotation”). Fill from `Peer`, preserve it in matched read/write Parcel order, and call `parseEndpointRotationProbe` only for nonblank trimmed editor input; invalid text uses normal config error handling. In details, show “Active endpoint” for every peer while UP (use a localized unavailable value such as “Not available” if no endpoint is reported); show “Candidates” only for a probe peer while UP; list its numeric candidates in latest order. Add rows after configured `Endpoint`, wire focus/`labelFor` and update barriers/chains. Reuse the one-second refresh; use a view-lifecycle-scoped job, recheck binding/tunnel/state and `Statistics.isCurrent()` after suspension, and clear rows on DOWN/failure or a stale selection instead of painting old values.
- [ ] **Step 4: Remove leftovers and rewrite README.** Delete `Interface.endpointRotation` parser/builder/accessor/equality/hash/serialization, `Location.ENDPOINT_ROTATION`, the old `Config.Builder.build()` keepalive branch, AwgQuick's temporary flag condition and all old flag/keepalive-specific tests. Remove matching `InterfaceProxy` parcel field and interface editor/detail widgets, now-unused resources/focus references, and the stale keepalive error explanation; retain ordinary keepalive input and `ENDPOINT_ROTATION_UNSUPPORTED` copy. README documents the peer key, literal/DNS setup, IPv4 source/ownership rules, ICMP timing/backoff and failure modes (including shared egress failure), userspace/stock-client limits, no keepalive prerequisite, the symmetric DNAT/SNAT requirement, in-place network behavior and status rows; link the new design. No migration alias for the never-released flag.
- [ ] **Step 5: Verify green and audit removals.** `JVM EndpointRotationConfigTest BadConfigExceptionTest ConfigTest InetEndpointTest GoBackendSessionTest GoBackendStatisticsTest` with Task 7 allowlist → `OK`; host Go gate from Global Constraints → `ok`. `git diff --check` clean. Use `git grep` in sources/resources/README to confirm no legacy monitor/policy, JNI setter, old interface property/keys/docs, gate test, `@Ignore` in `BadConfigExceptionTest`, or default-values option; intended historical spec/plan references and the negative old-key test are not leftovers.
- [ ] **Step 6: Commit** the listed product/test/docs files as `feat(ui): show peer probe configuration and applied endpoints`.
- [ ] **Step 7: Verify the final SHA and record manual evidence on PR #1.** Watch the CI build as in Task 8; both jobs must pass on the exact committed SHA. Use that APK, a disposable Android client, test peer(s) and accounts and two public path aliases configured with the documented DNAT/SNAT symmetry. Record the exact build SHA, Android/API/backend, setup, observed active endpoints, VPN identity and TCP flow captures, and pass/fail per scenario:
  - Import/edit/parcel-restore/save with two peers; clear one probe target to disable it; invalid peer data gets `BadConfigException`. Check UP/DOWN rows, candidates on only the opted-in peer, a numeric endpoint on an ordinary peer, and a kernel UP refusal before any transition.
  - An idle tunnel without keepalive stays on its current endpoint through several healthy cycles; internal and external IPv4 probe targets both succeed. Confirm live JNI polling/updates and the app-private `cache/amneziawg` socket (debug app UID via `run-as`).
  - Block the active alias client→server and server→client separately. After three misses the applied endpoint changes to a distinct reachable alias; an established TCP connection survives without a VPN interface flap or a change of source port.
  - Block all aliases, observe capped cycling with the UI still connected; restore one alias and verify recovery. Use a hostname case with changed A records; verify candidates refresh, and that an empty re-resolution retains the old list.
  - Switch Wi-Fi↔LTE with TCP in progress (and check Wi-Fi→another Wi-Fi where available). Verify the rotating tunnel does not restart, the next probe/reset restores traffic, and an ordinary tunnel still takes the existing restart path.
  - During failover verify ordinary VPN-covered traffic does not leak on the underlay. With split/per-app VPN and the intended encrypted path blocked but underlay/another peer able to reach the probe target, verify no false success. This is separate from host cryptokey-routing evidence.
  - Save a config during a delayed UP and verify final UP with the new config; explicitly turn OFF during a pending lookup or probe, bring UP again, and verify no stale status or candidates.

  Do not claim manual passes from CI or host results. If hardware/topology is unavailable, leave the corresponding PR gate explicitly open.

## Self-review

- **Spec coverage:** Constraints/configuration → 1, 5, 6, 7, 9; probe behavior → 2–5; native lifecycle → 3–6; DNS, logging, stats and Java ownership → 4, 6–7; manager/network lifecycle → 7–8; removal/UI/manual review findings → 5, 7, 9. The only device-only guarantees are explicitly gated, not inferred.
- **Steps:** Every task has a red/green target, named checks and a scoped commit. Build-sensitive old-flag removals are grouped in Task 9.
- **Types:** Probe ticket/time → wrapper → `ProbeFunc` → engine; request ID `int64`/JNI `long` → Java session; applied/candidate stats → detail refresh. The same manager-owned mutex and behavior methods are used in JVM tests.
- **Review Focus:** Equal masked prefixes, mixed batches, sequence wrap, late timed-out DNS and queued network change each have targeted regression cases.
- **Proportion:** This plan specifies interfaces, non-obvious algorithms and assertions; it does not provide implementation bodies or reopen the approved design.

# Endpoint Rotation Diagnostics Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make endpoint rotation explain itself: distinguish switch reasons, log under the tunnel's own identity, report rounds and DNS outcomes, mark each candidate in the details screen, and remember the last address that passed a probe so the next UP tries it first.

**Architecture:** The Go engine (`tunnel/tools/libwg-go/rotation`) gains per-candidate states, a per-peer "probe passed" event and a handshake-time seam for switch reasons. Java reads events on the existing 1 s rotation poll (typed rows through `GoBackendWire`), so persistence does not depend on the UI. Java reads states through a new status export on the existing statistics path. `GoBackend` owns a file-backed last-good store under `context.filesDir`, reached through `GoBackend.Platform`, and applies it only at UP, after the shuffle.

**Tech Stack:** Go 1.25 (`GOTOOLCHAIN=go1.25.14`), amneziawg-go `v3.1.20260814` (pinned, unmodified), cgo/JNI, Java 17 (minSdk 24, so `java.io`, not `java.nio.file`), Kotlin UI, JUnit 4.

**Spec:** `docs/superpowers/specs/2026-12-25-endpoint-rotation-diagnostics-design.md`, amending `docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md` (the base spec). Read both before any task.

## Mechanism decisions (made here; the spec left them to the builder)

1. **Go → Java events: typed rows on the existing request poll.** `Control.Poll` (JNI `awgPollRotationRequests`, polled every 1 s by `GoBackendSession.pollRotation` from publication until retirement) now returns `request` and `pass` rows. `GoBackendWire.poll` decodes them. The poll runs whether or not the details screen is open, which meets the anti-goal "Writing the record must not depend on the details screen being open." The JNI name stays as it is to avoid churn; its Javadoc changes.
2. **Handshake since the trial: an IpcGet read of `last_handshake_time_sec`/`_nsec` at the verdict, compared with the trial start.** The read happens once per address that fails its third probe, on that peer's own worker, just before the switch's `IpcSet`. `IpcGet` takes amneziawg-go's `ipcMutex` read lock and `IpcSet` takes its write lock (`device/uapi.go:52,235`), so the read waits only where the next `IpcSet` would wait anyway. That keeps it inside the base spec's accepted limit ("an `IpcSet` takes amneziawg-go's device-wide lock and can wait behind a stalled native send"). It adds no lock use per probe and none on another peer's worker. A per-trial marker was rejected: unmodified amneziawg-go has no handshake hook, and AmneziaWG's junk packets and custom headers make bind-level packet classification unreliable. A marker would therefore still need an `IpcGet` per probe, which means more lock use, not less. Accepted limit: `last_handshake_time` is wall-clock (`device/timers.go:187`), so a wall-clock step during a trial can mislabel one switch reason. Only log text is affected.
3. **Candidate markers: Go owns the list and the states.** Go returns each rotating peer's committed list with one state per candidate (`untried|trying|active|dead`) through a new export `awgGetRotationStatus`. `GoBackendWire.status` decodes it into `List<Statistics.Candidate>`, which `GoBackendStatistics.parse` puts into `PeerStats.endpointCandidates`. The Java mirror of the list (`RotatingPeer.candidates`, `GoBackendSession.candidates()`) is deleted, so there is one record and no parallel lists.
4. **Last-good file:** the name is the lowercase hex SHA-256 of `<key hex>|<host>:<port>`. A raw name could exceed ext4's 255-byte limit, because a hostname can be up to 253 characters. The content is the dotted IPv4 plus `\n`. It is written to a temp file in the same directory and `File.renameTo` replaces the target atomically (POSIX `rename(2)`). The directory is `new File(context.getFilesDir(), "rotation-last-good")`.

## Global Constraints

- amneziawg-go stays unmodified at `v3.1.20260814`. "Handshake information comes from what it already exposes, such as `last_handshake_time_sec` in `IpcGet`."
- "The base spec's guarantees stay: session ownership, the stale-session rules ("a delayed result from an old tunnel session touches nothing newer"), bounded teardown, and no per-probe logging."
- "Only strings that the code produces are added. No new per-probe log lines."
- Non-goal, kept: "Changing any timing, the 3-miss rule or the trial window." Healthy 30 s / 5 s, trial 10 s then 5 s, backoff 5, 10, 20, 40, 60 s (cap), `MaxCandidates` 16, request expiry 8 s.
- Non-goals, kept: "Applying last-good during re-resolution inside a running session. It only orders the list at UP." and "Last-good for a literal IPv4 `Endpoint`, which has one candidate."
- Anti-goals: "The last-good record must never make the client connect to an address that current DNS no longer returns." / "Writing the record must not depend on the details screen being open." / "No second copy of tunnel or session state in the manager."
- Log tag `AmneziaWG/<name>`, where `<name>` is the tunnel name that Java passes to `awgTurnOn`. The peer is printed as `peer(XXXX…YYYY)`, exactly as amneziawg-go's `Peer.String` does it: base64 chars `[0:4]`, then `…` (U+2026), then chars `[39:43]`. Not the last four, because char 43 is the `=` pad. Test vector: key hex `000102…1f` (bytes 0..31) gives `peer(AAEC…dHh8)`.
- Every rotation line, Go and Java, starts with `<peer> - Rotation` (Go) or `<peer> - Rotation DNS` (Java re-resolution), matching amneziawg-go's `peer(…) - …` style.
- Marker text is in English, comes from string resources and is rendered as `(ACTIVE)`, `(TRYING)` and `(DEAD)`. An untried candidate has no marker.
- English everywhere. Follow the gfn-code, gfn-testing and gfn-architecture skills (CAPR). Test docstrings say why the behaviour matters.
- Commits: `git -c user.email=25821291+AlexMKX@users.noreply.github.com commit`, conventional type, no amend, no force-push, no push unless the owner says so. Stage explicit paths only; never `git add -A`.
- Scratch logs (RED/GREEN output) go to `docs/artifacts/`, which is untracked and never committed. Every behavioural step shows RED before GREEN.
- Go gates, run from `tunnel/tools/libwg-go` with `export GOTOOLCHAIN=go1.25.14`:
  `gofmt -l .` (empty) · `go vet ./rotation/... && go vet lifecycle.go lifecycle_test.go` · `go test -race ./rotation/...` · `go test -race -ldflags='-X github.com/amnezia-vpn/amneziawg-go/v3/ipc.socketDirectory=' lifecycle.go lifecycle_test.go`, then both again with `-count=20`.
- JVM gates (local copies made in Task 1): `bash .superpowers/sdd/2026-12-19-endpoint-rotation/jvm-test.sh [TestClass…]` → `OK (N tests)`; `bash .superpowers/sdd/2026-12-22-endpoint-rotation-icmp/pr-ui-test.sh` → `OK (N tests)`.
- `api-android.go`, `jni.c` and the fragment compile only in CI (Android NDK/AGP). Say so in each commit body that touches them.

## Review Focus

Inputs the spec implies but no spec test names, most likely first. Each has a test in its owning task.

1. **The configured port changes but the host stays the same.** The old record must not be applied, because the key includes `host:port`. Task 8, `recordIsKeyedByHostAndPort`.
2. **The record file is corrupt** (non-IPv4 text, empty, truncated). It counts as absent and is deleted, and UP proceeds with the shuffled list. Task 8, `unreadableRecordIsDeletedAndIgnored`.
3. **A probe pass for a literal-endpoint peer.** It writes nothing (non-goal), even though Go emits the event. Task 8, `literalPeerPassWritesNothing`.
4. **A status read races DOWN** (the UI refresh hits a retired handle). Native returns null, the candidates list comes back empty and nothing throws. Task 6, `statusOfRetiredHandleIsEmpty`.
5. **An unknown or malformed poll or status row** (for example a future row type). It is reported once with its text, and every other row is still processed. Task 6, `pollSkipsUnknownRowTypeAndKeepsOthers`.

---

## File map

| File | Responsibility | Tasks |
|---|---|---|
| `docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md` | base spec amendments | 1 |
| `docs/superpowers/specs/2026-12-25-endpoint-rotation-diagnostics-design.md` | status line only | 1 |
| `tunnel/tools/libwg-go/rotation/peer.go` | peer worker: names, reasons, marks, pass events, round streak | 2–5 |
| `tunnel/tools/libwg-go/rotation/session.go` | `Start` signature, `HandshakeTime`, `CandidateStatus`, `PollProbePasses`, expiry line | 3–5 |
| `tunnel/tools/libwg-go/rotation/rotation.go` | `LastHandshake(dev, key)` UAPI reader | 3 |
| `tunnel/tools/libwg-go/rotation/control.go` | `NewControl` signature, typed `Poll` rows, `Status` rows | 3, 6 |
| `tunnel/tools/libwg-go/api-android.go`, `jni.c` | tunnel tag for rotation lines; `awgGetRotationStatus` | 2, 6 |
| `tunnel/src/main/java/org/amnezia/awg/GoBackend.java` | native declaration `awgGetRotationStatus` | 6 |
| `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendWire.java` | `Poll`, `ProbePass`, `poll`, `status` | 6 |
| `tunnel/src/main/java/org/amnezia/awg/backend/Statistics.java` | `Candidate`, `CandidateState`, `PeerStats` type change | 6 |
| `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendStatistics.java` | typed candidates into `PeerStats` | 6 |
| `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendSession.java` | `candidateStatus()`, mirror removal, Java log lines, pass handling | 6–8 |
| `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendLog.java` (new) | `RotationLog`, `tag`, `peer` | 7 |
| `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendLastGood.java` (new) | last-good file store | 8 |
| `tunnel/src/main/java/org/amnezia/awg/backend/GoBackend.java` | Platform `lastGoodDirectory()`, store ownership, startup ordering, statistics source | 6, 8 |
| `ui/src/main/java/org/amnezia/awg/fragment/PeerStatsRows.kt`, `TunnelDetailFragment.kt`, `ui/src/main/res/values/strings.xml` | markers | 9 |
| `README.md` ("Endpoint rotation") | user-facing text for logs, last-good and markers | 7–9 |

---

### Task 1: Amend the base spec and prepare the local harnesses

**Files:**
- Modify: `docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md` (lines 22, 86, 94–98, 110, 124, 140)
- Modify: `docs/superpowers/specs/2026-12-25-endpoint-rotation-diagnostics-design.md:3`
- Local only (not committed): `.superpowers/sdd/` copies

**Interfaces:** none (documentation).

- [ ] **Step 1: Verify the worktree is clean and has no stray `ex` line**

Run: `git status --short && sed -n 6p docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md | od -c | head -1 && grep -nx 'ex' docs/superpowers/specs/*.md; echo rc=$?`
Expected: no status lines, line 6 is `\n` only, `rc=1` (no `ex` line).

- [ ] **Step 2: Copy the JVM harnesses (read-only from the PR #1 checkout)**

```bash
mkdir -p .superpowers/sdd
cp -r ../amneziawg-android-internal/.superpowers/sdd/2026-12-19-endpoint-rotation ../amneziawg-android-internal/.superpowers/sdd/2026-12-22-endpoint-rotation-icmp .superpowers/sdd/
```
In both copied scripts, add `GoBackendLastGood` and `GoBackendLog` to the backend file lists: the `for f in …` list in `jvm-test.sh`, and the `"$B"/{…}.java` brace list in `pr-ui-test.sh`. The `[ -f ]` guard in `jvm-test.sh` tolerates files that do not exist yet. In `pr-ui-test.sh`, add them only once Task 7 or 8 creates them. Then run both scripts. Expected: `OK (105 tests)` and `OK (27 tests)` (the HEAD baseline). `git status --short` stays empty, because `.superpowers/` is excluded.

- [ ] **Step 3: Edit the base spec**

- Line 22, Non-goals: delete "a probe status display" and "remembering good addresses across restarts". New text: `- Probe timing settings in the UI, notifications and per-address statistics.`
- Line 86, Java UP bullet: after "no IPv4 address fails UP.", insert:
```markdown
If the last-good record for the peer's key and configured `host:port` names an address in this resolution, that address moves to the front and the rest keep their shuffled order; otherwise the record is deleted. A literal endpoint never consults it (see the 2026-12-25 diagnostics design).
```
- Line 94, Display: replace "For rotating peers it also gains the session's latest candidate list." with `For rotating peers it also gains the engine's committed candidate list, each candidate with its state: active (applied, last probe answered), trying (applied, in a trial or confirming), dead (failed in the current round) or untried.` Replace `"candidates" whenever the live statistics carry a nonempty list` with `"candidates" with a (ACTIVE), (TRYING) or (DEAD) marker per candidate whenever the live statistics carry a nonempty list`.
- Lines 95–98, Logging: replace the whole bullet with:
```markdown
- **Logging** under the tunnel's own tag (`AmneziaWG/<name>`), with the peer printed as amneziawg-go prints it (`peer(Oh/z…51WQ)`):
  - INFO per switch: peer, old and new address, and the reason: no handshake since the trial began, handshake completed but probes missed, or endpoint update failure.
  - WARN when a full round fails, with its number in the current failure streak and the backoff before the next round.
  - One line per re-resolution: the delivered list, or "kept previous list" with the cause (empty, timeout, skipped or failed). A request that Go saw expire unanswered is logged by Go.
  - Nothing per probe.
```
- Line 110, Session ownership: delete the list item `- the candidate lists.` and end the previous item with a period.
- Line 124, Architecture row "Java session unit": replace "candidate lists for display" with "probe-pass events for the last-good store".
- Line 140: append ` Amended on 2026-12-25: the details screen shows per-candidate status markers.`

- [ ] **Step 4: Set the diagnostics design status**

Line 3: replace `Status: draft for owner approval.` with `Status: approved.`

Then align the design with the rulings this plan made, so the two specs agree:
- Goal 1: after the three reasons, add `If the handshake time cannot be read at the verdict, the line says so ("probes missed, handshake time unreadable") instead of guessing.`
- Goal 3: change the cause list "(empty, timeout or skipped)" to "(empty, timeout, skipped or failed)".
- Goal 4: change "During backoff after a failed round, every candidate shows DEAD." to "During backoff after a failed round, every candidate tried in that round shows DEAD; an address added by a fresh list and not yet tried shows no marker."

- [ ] **Step 5: Verify and commit**

Run: `git diff --stat && git diff --check`
Expected: two spec files changed, no whitespace errors.
```bash
git add docs/superpowers/specs/2026-12-22-endpoint-rotation-design.md docs/superpowers/specs/2026-12-25-endpoint-rotation-diagnostics-design.md
git -c user.email=25821291+AlexMKX@users.noreply.github.com commit -m "docs(spec): amend endpoint rotation for diagnostics, markers and last-good"
```

---

### Task 2: One identity in Go rotation logs

**Files:**
- Modify: `tunnel/tools/libwg-go/rotation/peer.go` (`rotationPeer` gets `name string`; every `s.log.*f` call)
- Modify: `tunnel/tools/libwg-go/rotation/session.go:104-107` (set `name` in `Start`), `:241` (expiry line wording comes in Task 4)
- Modify: `tunnel/tools/libwg-go/api-android.go:141-150`
- Test: `tunnel/tools/libwg-go/rotation/rotation_test.go`, `session_test.go`

**Interfaces:**
- Produces: `func peerName(publicKeyHex string) string` (package-private). It returns `peer(XXXX…YYYY)` for a valid 64-hex key, or the input unchanged if the input is not valid hex; `Start` has already validated the key. Log line prefix: `"%s - Rotation: "` with `p.name`.

- [ ] **Step 1: Write the failing tests**

In `rotation_test.go` (real amneziawg-go devices):
```go
// TestPeerNameMatchesDevicePeerString pins the log identity to the one the
// device itself prints, so rotation and device lines of a peer correlate.
func TestPeerNameMatchesDevicePeerString(t *testing.T) {
	p := genTestPair(t) // the file's existing pair constructor (rotation_test.go:169)
	var key device.NoisePublicKey
	if err := key.FromHex(p.responder.key); err != nil { t.Fatal(err) }
	if got, want := peerName(p.responder.key), p.client.dev.LookupPeer(key).String(); got != want {
		t.Fatalf("peerName = %q, device prints %q", got, want)
	}
	if got := peerName("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"); got != "peer(AAEC…dHh8)" {
		t.Fatalf("vector: %q", got)
	}
}
```
In `session_test.go`, replace every `p.PublicKeyHex` argument of `expectLog` with `peerName(p.PublicKeyHex)` and add `" - Rotation: "` as a further expected part in each of them.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test -race -run 'TestPeerNameMatchesDevicePeerString|TestThreeMisses' ./rotation/` → FAIL (`undefined: peerName`). Save the output to `docs/artifacts/diag-t2-red.log`.

- [ ] **Step 3: Implement**

Implement `peerName` in `peer.go` with `encoding/hex` and `encoding/base64.StdEncoding` (`b64[0:4] + "…" + b64[39:43]`). In `Start`, compute `name` once per peer. Prefix every rotation log format in `peer.go` and `session.go` with `"%s - Rotation: "` and `p.name`, dropping the old `"rotation peer %s "` text. In `api-android.go`, build the rotation `info`/`warn` loggers with the device's `tag` (`AmneziaWG/<interfaceName>`) instead of `rotationTag`, and pass the formatted text through unchanged, without the `"tunnel %d: "` prefix. Delete the now-unused `rotationTag`.

- [ ] **Step 4: Run the tests to verify they pass**

Run the full Go gates. Expected: all `ok`, `gofmt -l .` empty. Save to `docs/artifacts/diag-t2-green.log`.

- [ ] **Step 5: Commit**

```bash
git add tunnel/tools/libwg-go/rotation/peer.go tunnel/tools/libwg-go/rotation/session.go tunnel/tools/libwg-go/rotation/rotation_test.go tunnel/tools/libwg-go/rotation/session_test.go tunnel/tools/libwg-go/api-android.go
git -c user.email=25821291+AlexMKX@users.noreply.github.com commit -m "feat(rotation): log under the tunnel tag with the device's peer name" -m "api-android.go compiles only in CI."
```

---

### Task 3: Switch reasons from the handshake time at the verdict

**Files:**
- Modify: `tunnel/tools/libwg-go/rotation/session.go` (`HandshakeTime` type, `Start` parameter, `Session.handshake` field)
- Modify: `tunnel/tools/libwg-go/rotation/peer.go:60-173` (`switchReason`, trial start, verdict)
- Modify: `tunnel/tools/libwg-go/rotation/rotation.go` (`LastHandshake`)
- Modify: `tunnel/tools/libwg-go/rotation/control.go:34-36,65` (`NewControl` parameter, pass-through)
- Modify: `tunnel/tools/libwg-go/api-android.go:145` (pass `func(key string) (time.Time, error) { return rotation.LastHandshake(dev, key) }`)
- Test: `session_test.go`, `rotation_test.go`, `control_test.go`, `lifecycle_test.go` (signature updates)

**Interfaces:**
- Consumes: `peerName` from Task 2.
- Produces:
  - `type HandshakeTime func(publicKeyHex string) (time.Time, error)`. A zero `time.Time` means no handshake yet. Calls for different peers may run concurrently.
  - `func Start(clock Clock, source netip.Addr, peers []PeerConfig, probe ProbeFunc, apply ApplyEndpoint, handshake HandshakeTime, log Log) (*Session, error)`. A nil `handshake` is rejected like a nil `apply`.
  - `func NewControl(clock Clock, probe ProbeFunc, stopPump func() error, apply ApplyEndpoint, handshake HandshakeTime, log Log) *Control`.
  - `func LastHandshake(dev *device.Device, publicKeyHex string) (time.Time, error)`. It parses `dev.IpcGet()`, reads `last_handshake_time_sec` and `last_handshake_time_nsec` of the block whose `public_key=` matches, and returns `time.Unix(sec, nsec)`. Both values 0 gives the zero time. A missing peer returns `ErrUnknownPeer`.
  - Reason strings, exact:
    - `"no handshake since the trial began"`
    - `"handshake completed but probes missed"`
    - `"endpoint update failed"`
    - `"probes missed, handshake time unreadable"`: when `handshake` returns an error. This is a fourth case that the spec does not name; see self-review.

The verdict rule, in `probeAddress`: record `trialStart := s.clock.Now()` on entry. Each `probeAddress` call is one trial: after start, after a switch, and for a retried applied address after a reset. When it returns `scanFailed`, call `s.handshake(p.key)` once. An error gives the "unreadable" reason; `t.After(trialStart)` gives "handshake completed but probes missed"; anything else gives "no handshake since the trial began". Store the reason in `p.failureReason` (now of type `switchReason`, with a `String()` method). Delete the two `p.failureReason = "probe failure"` assignments in `scan` and `round`, and the initial one in `run`.

- [ ] **Step 1: Write the failing tests**

Harness (`session_test.go`): add `handshakes sync.Map` to `engineHarness`. The value is a `time.Time` or an `error`. Pass this stub to `Start`: it returns `(t, nil)`, `(time.Time{}, err)`, or `(time.Time{}, nil)` when the key is absent. Add the helper `func (h *engineHarness) handshakeAt(p PeerConfig, offset time.Duration)`, which stores `engineEpoch.Add(offset)`. Replace `"probe failure"` in the existing `expectLog` calls with `"no handshake since the trial began"` (no handshake is stored in those tests). Replace `"update failure"` with `"endpoint update failed"`.

```go
// TestSwitchReasonSeparatesNoHandshakeFromMissedProbes: an address that never
// handshook must not be reported like one whose ICMP was lost.
func TestSwitchReasonSeparatesNoHandshakeFromMissedProbes(t *testing.T) {
	// subtests "none": no handshake stored -> "no handshake since the trial began"
	//          "after trial start": h.handshakeAt(p, 3*time.Second) before the 10 s deadline
	//              -> "handshake completed but probes missed"
	//          "before trial start": h.handshakeAt(p, -time.Second) -> "no handshake since the trial began"
	//          "unreadable": h.handshakes.Store(p.PublicKeyHex, errors.New("ipc")) -> "probes missed, handshake time unreadable"
	// each: p := enginePeer(1, engineA, engineB); h.missThree(p, engineA, 0); h.at(20*time.Second)
	//       h.update(p, engineB); h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), engineA.String(), engineB.String(), <reason>)
}

// TestRetriedAppliedAddressCountsOnlyHandshakesSinceItsRetry: after a reset the
// applied address gets a fresh trial; a handshake from the earlier trial must not count.
func TestRetriedAppliedAddressCountsOnlyHandshakesSinceItsRetry(t *testing.T) {
	// p := enginePeer(1, engineA, engineB); h.takeProbe(p, engineA, 0) without a reply; h.handshakeAt(p, 2*time.Second)
	// h.at(4*time.Second); h.session.Reset(); synctest.Wait()  -> retry trial of engineA starts at 4 s
	// h.missThree(p, engineA, 4*time.Second); h.at(24*time.Second); h.update(p, engineB)
	// h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), "no handshake since the trial began")
}
```
In `rotation_test.go`:
```go
// TestLastHandshakeReadsTheDevice pins the UAPI fields the switch reason relies on.
func TestLastHandshakeReadsTheDevice(t *testing.T) {
	// before any traffic: LastHandshake(client.dev, responder.key) == time.Time{}, nil
	// after p.handshake(t) (existing helper): result is non-zero and not before the test's start time
	// unknown key ("00"*32): errors.Is(err, ErrUnknownPeer)
}
```
Update every other `Start`/`NewControl` call (`rotation_test.go:276`, `control_test.go:54,107,165`, `lifecycle_test.go:47`, `session_test.go:132` (in `startEngineWithProbeError`, the harness behind `startEngine`), `session_test.go:357`) to pass a stub that returns `(time.Time{}, nil)`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test -race -run 'TestSwitchReason|TestRetriedApplied|TestLastHandshake' ./rotation/` → build failure first. After adding the signature only (the verdict not yet implemented), the reason assertions FAIL. Save to `docs/artifacts/diag-t3-red.log`.

- [ ] **Step 3: Implement** per the Interfaces block.

- [ ] **Step 4: Run the Go gates.** Expected: all `ok`, also with `-count=20`. Save to `docs/artifacts/diag-t3-green.log`.

- [ ] **Step 5: Mutation REDs** (restore the file after each):
  - compare against the session start instead of `trialStart` → `TestRetriedApplied…` FAILS;
  - always return "handshake completed but probes missed" → the `none` subtest FAILS.

  Log both to `docs/artifacts/diag-t3-red-*.log`.

- [ ] **Step 6: Commit** the files listed above with `feat(rotation): tell no-handshake, missed probes and update failure apart`. The body says `api-android.go compiles only in CI`.

---

### Task 4: Round streak, backoff and unanswered-resolution lines

**Files:**
- Modify: `tunnel/tools/libwg-go/rotation/peer.go:100-110` (`round`), `:167` (streak reset)
- Modify: `tunnel/tools/libwg-go/rotation/session.go:219-243` (`awaitResolution`)
- Test: `tunnel/tools/libwg-go/rotation/session_test.go`

**Interfaces:**
- Consumes: the log prefix from Task 2.
- Produces:
  - Field `failedRounds int`, owned by the worker. It is incremented when a round fails every candidate, and reset to 0 where `p.backoff = 0` is set today (a probe reply).
  - WARN, exact: `"%s - Rotation: candidate round %d failed; backoff %v before the next round"` (`p.name`, `failedRounds`, `next`). `next := min(maxBackoff, max(initialBackoff, 2*p.backoff))` is computed for the log line. `p.backoff = next` is still assigned only after `awaitResolution` succeeds, as today, so an interrupted round does not change timing.
  - WARN only when the request timer expired without `r.done`: `"%s - Rotation: resolution request got no answer; kept previous list"`. An acknowledged empty answer logs nothing in Go, because Java logs it (Task 7). Delete `"received no fresh IPv4 candidates"`.

- [ ] **Step 1: Write the failing tests / update the existing ones**

- `TestResolutionWithNoFreshCandidatesRestartsAtFirstAddress`: the round WARN now expects `"candidate round 1 failed", "backoff 5s before the next round"`. Subtest `empty`: replace the "no fresh" `expectLog` with `h.noLogs()`. Subtest `expired`: expect `"resolution request got no answer; kept previous list"`.
- New test:
```go
// TestFailedRoundLogsStreakNumberAndBackoff: the log must show how long the
// client has been failing and when it will try again.
func TestFailedRoundLogsStreakNumberAndBackoff(t *testing.T) {
	// literal peer: p := enginePeer(1, engineA) (Resolve false). Each failed round = h.missThree(p, engineA, start); h.at(start+20s)
	//   start 0:  WARN "candidate round 1 failed", "backoff 5s";  next round probes at 25 s
	//   start 25: WARN "candidate round 2 failed", "backoff 10s"; next round probes at 55 s
	//   at 55 s: h.reply(h.takeProbe(p, engineA, 55*time.Second)) -> streak and backoff reset; next probe at 85 s
	//   start 85: WARN "candidate round 1 failed", "backoff 5s"
}
```

- [ ] **Step 2: Run** `go test -race -run 'TestFailedRound|TestResolutionWithNoFresh' ./rotation/` → FAIL. Save to `docs/artifacts/diag-t4-red.log`.

- [ ] **Step 3: Implement** per the Interfaces block.

- [ ] **Step 4: Run the Go gates.** Expected: all `ok`, and `TestResolutionBackoffAndCap` unchanged and passing, which proves no timing change. Save to `docs/artifacts/diag-t4-green.log`.

- [ ] **Step 5: Mutation RED:** do not reset `failedRounds` on a reply → `TestFailedRound…` FAILS at the last WARN. Log it.

- [ ] **Step 6: Commit** `peer.go session.go session_test.go` with `feat(rotation): log the failed-round streak, backoff and unanswered resolutions`.

---

### Task 5: Candidate states and probe-pass events in the engine

**Files:**
- Modify: `tunnel/tools/libwg-go/rotation/peer.go` (marks, pass bookkeeping)
- Modify: `tunnel/tools/libwg-go/rotation/session.go` (types, `Start` init, `CandidateStatus`, `PollProbePasses`; extend the `requestMu` comment)
- Test: `tunnel/tools/libwg-go/rotation/session_test.go`

**Interfaces:**
- Produces (exported, used by Task 6):
```go
type CandidateState uint8
const (
	Untried CandidateState = iota
	Trying
	Active
	Dead
)
func (s CandidateState) String() string // "untried", "trying", "active", "dead"

type CandidateStatus struct {
	Endpoint netip.AddrPort
	State    CandidateState
}

type ProbePass struct {
	PublicKeyHex string
	Endpoint     netip.AddrPort
}

// CandidateStatus returns, per peer key, the committed candidates in order with their states. Never waits on peer I/O.
func (s *Session) CandidateStatus() map[string][]CandidateStatus
// PollProbePasses claims each peer's pending pass, at most one per peer (the latest). Returns nil after Stop.
func (s *Session) PollProbePasses() []ProbePass
```
- State rules. The worker writes them under `requestMu` into `marks map[netip.AddrPort]CandidateState`; an absent key means `Untried`.
  - `Start`: `marks = {Candidates[0]: Trying}`.
  - `round` entry: `marks` cleared. This precedes the round's first apply and first probe, so an update-failure DEAD in the new round survives. It never clears on list arrival.
  - `probeAddress` entry: `marks[applied] = Trying`.
  - A miss: `marks[applied] = Trying`.
  - A reply: `marks[applied] = Active`. If `applied != lastPassed`, then `lastPassed = applied` and `passPending = true`.
  - A `scanFailed` verdict: `marks[applied] = Dead`.
  - A failed apply of a candidate: `marks[candidate] = Dead`.
- `lastPassed` starts as the zero value in every session, so a new session's first pass always emits.

- [ ] **Step 1: Write the failing tests**

```go
func statusOf(h *engineHarness, p PeerConfig) []CandidateStatus { return h.session.CandidateStatus()[p.PublicKeyHex] }

// TestNewSessionMarksOnlyTheAppliedCandidate: nothing carries over between sessions.
func TestNewSessionMarksOnlyTheAppliedCandidate(t *testing.T) {
	// p := enginePeer(1, engineA, engineB, engineC); right after startEngine:
	// statusOf == []CandidateStatus{{engineA, Trying}, {engineB, Untried}, {engineC, Untried}}
}

// TestCandidateMarksFollowTrialVerdictAndNextRound pins TRYING->ACTIVE,
// ACTIVE->TRYING on a miss, TRYING->DEAD, all-DEAD during backoff, and the clear at the next round.
func TestCandidateMarksFollowTrialVerdictAndNextRound(t *testing.T) {
	// p := enginePeer(1, engineA, engineB) with Resolve=false (no request wait)
	// reply at 0  -> {A Active, B Untried}
	// miss at 30 (h.at(35s) after takeProbe at 30) -> {A Trying, B Untried}
	// misses at 35, 40 -> at 45: switch to B -> {A Dead, B Trying}
	// three misses of B from 45 -> at 65: {A Dead, B Dead} (backoff 5 s)
	// h.at(70s): next round switches to A -> {A Trying, B Untried}
}

// TestFailedApplyIsDeadInItsRound: an address whose update failed is shown as failed, not untried.
func TestFailedApplyIsDeadInItsRound(t *testing.T) {
	// reuse the TestApplyFailureDoesNotProbeFailedCandidate setup; after h.update(p, engineC) at 20 s:
	// statusOf == {{engineA, Dead}, {engineB, Dead}, {engineC, Trying}}
}

// TestProbePassIsEmittedOncePerAddressPass: last-good must be written when an
// address first passes, not on every healthy probe.
func TestProbePassIsEmittedOncePerAddressPass(t *testing.T) {
	// p := enginePeer(1, engineA, engineB)
	// reply at 0 -> PollProbePasses() == []ProbePass{{p.PublicKeyHex, engineA}}; again -> empty
	// reply at 30 (still healthy) -> empty
	// miss at 60, reply to the 65 s confirmation -> empty (same address recovered)
	// next healthy probe at 95: three misses from 95 -> switch to B at 115; reply -> []ProbePass{{p.PublicKeyHex, engineB}}
	// h.session.Stop(); PollProbePasses() == nil
}
```

- [ ] **Step 2: Run** `go test -race -run 'TestNewSessionMarks|TestCandidateMarks|TestFailedApplyIsDead|TestProbePass' ./rotation/` → build FAIL, then assertion FAIL with stub methods. Save to `docs/artifacts/diag-t5-red.log`.

- [ ] **Step 3: Implement** per the Interfaces block. `CandidateStatus` reads `p.candidates` and `p.marks` under `requestMu` and returns fresh slices.

- [ ] **Step 4: Run the Go gates** (`-count=20` included). Save to `docs/artifacts/diag-t5-green.log`.

- [ ] **Step 5: Mutation REDs:** clear marks on `SubmitResolution` instead of at `round` entry → `TestCandidateMarks…` FAILS (the all-DEAD backoff state); emit a pass on every reply → `TestProbePass…` FAILS. Log both.

- [ ] **Step 6: Commit** `peer.go session.go session_test.go` with `feat(rotation): track candidate states and emit one probe-pass event per address pass`.

---

### Task 6: Wire status and events to Java; Go owns the displayed list

**Files:**
- Modify: `tunnel/tools/libwg-go/rotation/control.go` (`Poll` grammar, new `Status`)
- Modify: `tunnel/tools/libwg-go/api-android.go` (export `awgGetRotationStatus`), `tunnel/tools/libwg-go/jni.c` (JNI wrapper, same pattern as `awgPollRotationRequests`)
- Modify: `tunnel/src/main/java/org/amnezia/awg/GoBackend.java` (native declaration, Javadoc for poll)
- Modify: `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendWire.java`, `GoBackendSession.java`, `Statistics.java`, `GoBackendStatistics.java`, `GoBackend.java` (`getStatistics`, `NativeCalls`)
- Modify (interim, type change only): `ui/src/main/java/org/amnezia/awg/fragment/PeerStatsRows.kt`, `ui/src/test/java/org/amnezia/awg/fragment/PeerStatsRowsTest.kt`
- Test: `rotation/control_test.go`, `GoBackendWireTest.java`, `GoBackendStatisticsTest.java`, `GoBackendSessionTest.java`

**Interfaces:**
- Consumes: `CandidateStatus`, `ProbePass`, `PollResolutionRequests`, `PollProbePasses` (Task 5).
- Produces:
  - Go `Control.Poll` rows (ASCII, TAB-separated, each ending in LF; "" when idle; null over JNI when not live):
    - `request\t<64 lowercase hex key>\t<positive decimal ID>\n`
    - `pass\t<64 lowercase hex key>\t<IPv4>:<port>\n`
  - Go `func (c *Control) Status() (rows string, live bool)`, rows `<key>\t<IPv4>:<port>=<state>[,<IPv4>:<port>=<state>…]\n`, with `<state>` from `CandidateState.String()`. JNI `awgGetRotationStatus(int handle)` returns null for a missing handle or one that is not live, and "" for an ordinary live device (no control), as `awgPollRotationRequests` does.
  - Java `Statistics`:
```java
public enum CandidateState { UNTRIED, TRYING, ACTIVE, DEAD }
public record Candidate(String endpoint, CandidateState state) { }
public record PeerStats(long rxBytes, long txBytes, long latestHandshakeEpochMillis,
                        @Nullable String appliedEndpoint, List<Candidate> endpointCandidates)
```
  - Java `GoBackendSession.Native`: add `@Nullable String rotationStatus(int handle);`.
  - Java `GoBackendWire`:
```java
record ProbePass(Key key, Inet4Address address) { }
record Poll(List<Request> requests, List<ProbePass> passes) { }
@Nullable Poll poll(int handle);                                        // replaces pollRequests
@Nullable Map<Key, List<Statistics.Candidate>> status(int handle);      // null when not live
```
    Each malformed row (unknown type, wrong field count, bad key, bad ID, a `pass` address that is not IPv4, an unknown state) is reported once through `warn` with its text (`"Ignoring malformed native rotation row: " + row`) and skipped.
  - Java `GoBackendSession`: `Map<Key, List<Statistics.Candidate>> candidateStatus()`. It returns `Map.of()` without a native call when the session has no rotating peers, and `Map.of()` when `wire.status` returns null. `RotatingPeer.candidates`, `candidates()` and the candidate update in `finishResolution` are deleted. `pollRotation` uses `wire.poll`; its passes are ignored until Task 8.
  - Java `GoBackend.getStatistics` passes `session.candidateStatus()` to `GoBackendStatistics.parse(String, Map<Key, List<Statistics.Candidate>>, LongSupplier, BooleanSupplier)`.

- [ ] **Step 1: Write the failing tests**

Go `control_test.go`: update `TestControlPollClaimsAndSubmitAcknowledgesOnlyLiveToken` to expect `request\t…` rows. Add:
```go
// TestControlStatusListsEveryCandidateWithItsState: the UI depends on order and on one state per candidate.
func TestControlStatusListsEveryCandidateWithItsState(t *testing.T) {
	// start controlSpec (existing fixture); before any probe: Status() == key+"\t"+<first>+"=trying,"+<second>+"=untried\n", true
	// after Stop(): Status() == "", false
}
// TestControlPollCarriesProbePassRows: a pass must reach Java on the same poll as requests.
func TestControlPollCarriesProbePassRows(t *testing.T) {
	// answer the first probe; Poll() == "pass\t"+key+"\t"+<first>+"\n", true; next Poll() == "", true
}
```
Java `GoBackendWireTest`:
```java
/** Both row types decode; a malformed row is reported with its text and the others still count. */
@Test public void pollSkipsUnknownRowTypeAndKeepsOthers()
// rows = "request\t"+A.toHex()+"\t7\n" + "future\t"+A.toHex()+"\tx\n" + "pass\t"+B.toHex()+"\t192.0.2.9:51820\n" + "pass\t"+B.toHex()+"\t[2001:db8::1]:51820\n"
// assertEquals(List.of(new Request(A, 7)), poll.requests());
// assertEquals(List.of(new ProbePass(B, (Inet4Address) InetAddress.getByName("192.0.2.9"))), poll.passes());
// assertEquals(2, warnings.size()); each warning contains its row text

/** Status keeps engine order and maps each state word. */
@Test public void statusDecodesOrderedCandidatesWithStates()
// rows = A.toHex()+"\t192.0.2.2:51820=active,192.0.2.1:51820=dead,192.0.2.3:51820=untried\n"
// assertEquals(List.of(new Candidate("192.0.2.2:51820", ACTIVE), new Candidate("192.0.2.1:51820", DEAD),
//              new Candidate("192.0.2.3:51820", UNTRIED)), wire.status(1).get(A));

/** Review Focus 4: a retired handle yields null, which the session turns into no candidates. */
@Test public void statusOfRetiredHandleIsEmpty()
// native returns null -> assertNull(wire.status(1)); in GoBackendSessionTest the same via session.candidateStatus() == Map.of()
```
Update `pollDecodesRowsAndReportsEveryMalformedOne` and `pollDistinguishesIdleFromRetired` to the new grammar and `poll`. In `RecordingNative` and `FakeNative`, implement `rotationStatus` (a settable `String`, defaulting to `""`). `FakeNative.pollRotationRequests` prefixes `"request\t"` and also emits queued `pass` rows (`void pass(Key key, String endpoint)`). `GoBackendStatisticsTest.parsesAppliedEndpointPerPeerWithoutInheritingPreviousBlock` uses `List<Candidate>` values.

`GoBackendSessionTest`, where removing the mirror changes the assertions:
- `startupUapiAppliesTheFirstNativeCandidate`: delete the `owner.current().candidates()` assertion. The display now reads Go's list, which is the native list by construction.
- `literalRotatingEndpointStartsWithoutDnsAdmission`, `pollingReportsFailuresAndContinues`, `warnsWhenNativeRejectsTheResolutionFormat`, `newerTokenCancelsOlderQueuedWork`, and the test that fills `currentCandidates` (around line 734): delete each `candidates()` assertion and keep the submission assertions, which pin what Go receives. Go's `SubmitResolution` tests pin that only live tokens commit.
- `onlyAcceptedNonemptyResultsReplaceImmutableCandidates`: rename it to `resolutionSubmitsTheCappedDistinctAnswer`. Assert `new HashSet<>(List.of(f.nativeCalls.submissions.get(0).endpoints().split(","))) == firstSixteen` with 16 entries. Keep the token 2 (STALE) and token 3 (empty, submits `""`) submission assertions.
- New: `statisticsCandidatesComeFromNativeStatus`. Set `f.nativeCalls.rotationStatus` to one row for `peerA`, then `session.candidateStatus().get(f.peerA)` equals the decoded list.

- [ ] **Step 2: Run** the Go `control_test` run and `jvm-test.sh GoBackendWireTest GoBackendStatisticsTest GoBackendSessionTest` → FAIL. Save to `docs/artifacts/diag-t6-red.log`.

- [ ] **Step 3: Implement** per the Interfaces block. In `jni.c`, add `Java_org_amnezia_awg_GoBackend_awgGetRotationStatus` returning `take_string(env, awgGetRotationStatus(handle))`. Update the `awgPollRotationRequests` Javadoc to name both row types and point to `rotation.Control.Poll`.

- [ ] **Step 4: Run** the Go gates, `jvm-test.sh` (all) and `pr-ui-test.sh`. The UI harness fails to compile `PeerStatsRows.kt` until Task 9, so in this task `PeerStatsRows.kt` maps `it.endpoint()` only (`stats?.endpointCandidates?.takeIf { it.isNotEmpty() }?.joinToString(", ") { it.endpoint }`), and `PeerStatsRowsTest` builds `Candidate(…, UNTRIED)` values. Expected: all green. Save to `docs/artifacts/diag-t6-green.log`.

- [ ] **Step 5: Commit** every file listed with `feat(vpn): read candidate states and probe-pass events from native rotation`. The body says `api-android.go and jni.c compile only in CI`.

---

### Task 7: Java re-resolution lines under the tunnel tag

**Files:**
- Create: `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendLog.java`
- Modify: `GoBackendSession.java` (`Owner` constructor, `finishResolution`), `GoBackend.java:120-127` (production log)
- Modify: `README.md` ("Endpoint rotation": add a `- **Logs:**` bullet after "Failure modes")
- Test: `GoBackendSessionTest.java`, new `GoBackendLogTest.java`

**Interfaces:**
- Produces:
```java
@NonNullForAll
final class GoBackendLog {
    /** Rotation lines under a tunnel's own tag; production writes android.util.Log. */
    interface RotationLog {
        void info(String tag, String message);
        void warn(String tag, String message, @Nullable Throwable cause);
    }
    static String tag(String tunnelName);   // "AmneziaWG/" + tunnelName
    static String peer(Key key);            // "peer(" + b64[0:4] + "…" + b64[39:43] + ")"
}
```
  - `Owner` gains the last constructor parameter `GoBackendLog.RotationLog rotationLog`. Production: `(tag, m) -> Log.i(tag, m)` and `(tag, m, c) -> Log.w(tag, m, c)`.
  - Lines, exact, all with `tag(tunnel.getName())`, where `P = peer(key)`:
    - INFO `P + " - Rotation DNS: delivered " + String.join(", ", endpoints)` on `ACCEPTED` with a nonempty list
    - INFO `P + " - Rotation DNS: answer discarded, request no longer live"` on `STALE` with a nonempty list
    - WARN `P + " - Rotation DNS: kept previous list: empty"` (no failure, no timeout, admitted)
    - WARN `P + " - Rotation DNS: kept previous list: timeout"`
    - WARN `P + " - Rotation DNS: kept previous list: skipped (slot busy or pool saturated)"`
    - WARN `P + " - Rotation DNS: kept previous list: failed"` with the resolver's throwable. This replaces `"Rotation DNS failed for peer …"`.
    - WARN `P + " - Rotation DNS: native rotation rejected the list as malformed"` on `REJECTED`
  - The `Warning` lines that are not about one peer's re-resolution (`reportFailures`, wire parse warnings, startup DNS) are unchanged.

- [ ] **Step 1: Write the failing tests**

`GoBackendLogTest`:
```java
/** The Java peer name must equal amneziawg-go's, or Java and Go lines for one peer cannot be correlated. */
@Test public void peerMatchesTheDeviceFormat()
// assertEquals("peer(AAEC…dHh8)", GoBackendLog.peer(Key.fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")));
// assertEquals("AmneziaWG/vrt", GoBackendLog.tag("vrt"));
```
`GoBackendSessionTest`: `Fixture` records `rotationLines` as `level + " " + tag + " " + message` (`I`/`W`). `TestTunnel` must have a name; use `getName()` as it already returns (check `TestTunnel` and use its value in expectations). Retarget these assertions from `f.warnings` to `f.rotationLines`: the two `"Rotation DNS for peer … lookup skipped"` checks, the `f.warnings.size()` checks in the timeout test (around line 763) and the REJECTED test, and add:
```java
/** Each re-resolution says what it delivered or why the old list stays, under the tunnel's tag. */
@Test public void reResolutionLogsItsOutcomeUnderTheTunnelTag()
// resolver -> [198.51.100.1]; f.resolve(peerA, 1) -> rotationLines.get(0) == "I AmneziaWG/<name> peer(AQEB…BAQE) - Rotation DNS: delivered 198.51.100.1:51820"
// resolver -> []; f.resolve(peerA, 2) -> last line "W AmneziaWG/<name> peer(AQEB…BAQE) - Rotation DNS: kept previous list: empty"
// f.nativeCalls.result = 1; resolver -> [198.51.100.2]; f.resolve(peerA, 3) -> last line ends with "answer discarded, request no longer live"
```

- [ ] **Step 2: Run** `jvm-test.sh GoBackendLogTest GoBackendSessionTest` → FAIL. Save to `docs/artifacts/diag-t7-red.log`.

- [ ] **Step 3: Implement**, then add `GoBackendLog` to `pr-ui-test.sh`'s list. README bullet: one sentence naming the tag, the peer format, and the switch, round and DNS lines.

- [ ] **Step 4: Run** `jvm-test.sh` (all) and `pr-ui-test.sh`. Save to `docs/artifacts/diag-t7-green.log`.

- [ ] **Step 5: Mutation RED:** `b64.substring(40, 44)` → `peerMatchesTheDeviceFormat` FAILS. Log it.

- [ ] **Step 6: Commit** `GoBackendLog.java GoBackendSession.java GoBackend.java README.md GoBackendLogTest.java GoBackendSessionTest.java` with `feat(vpn): log re-resolution outcomes under the tunnel tag`.

---

### Task 8: Last-good endpoint store

**Files:**
- Create: `tunnel/src/main/java/org/amnezia/awg/backend/GoBackendLastGood.java`
- Modify: `GoBackend.java`:
  - add `File lastGoodDirectory()` to `Platform`; `AndroidPlatform` returns `new File(context.getFilesDir(), "rotation-last-good")`;
  - add a field `private final GoBackendLastGood lastGood`, built in both constructors from `platform.lastGoodDirectory()`;
  - in `startRegistered`, insert after `resolveInitialCandidates`: `if (!endpoint.isResolved()) candidates = lastGood.orderAtStartup(peer.getPublicKey(), endpoint, candidates);`;
  - pass `lastGood` to `enableRotation`.
- Modify: `GoBackendSession.java`:
  - change the signature to `void enableRotation(Inet4Address source, Map<Key, PeerPlan> plans, GoBackendLastGood lastGood)`;
  - handle passes in `pollRotation`;
  - add the field `boolean lastGoodWarned`, touched only by the rotation poll task.
- Modify: `README.md` (line 26: the first address is the last-good one when DNS still returns it)
- Test: new `GoBackendLastGoodTest.java`; `GoBackendSessionTest.java` (`Fixture`, which becomes a non-static inner class so it can use the `TemporaryFolder` rule, plus new tests)

**Interfaces:**
- Consumes: `GoBackendWire.ProbePass` (Task 6), `GoBackendLog` (Task 7).
- Produces:
```java
@NonNullForAll
final class GoBackendLastGood {
    GoBackendLastGood(File directory);
    /** sha256Hex(key.toHex() + "|" + endpoint.getHost() + ":" + endpoint.getPort()). */
    static String fileName(Key key, InetEndpoint endpoint);
    /**
     * Returns shuffled with the remembered address first if shuffled contains it (others keep order);
     * otherwise deletes any record and returns shuffled unchanged. I/O errors and unreadable content count
     * as no record (an unreadable file is also deleted). Never throws.
     */
    synchronized List<Inet4Address> orderAtStartup(Key key, InetEndpoint endpoint, List<Inet4Address> shuffled);
    /** Writes address unless it equals what this store last read or wrote for that record. Atomic replace. */
    synchronized void remember(Key key, InetEndpoint endpoint, Inet4Address address) throws IOException;
}
```
  - In-memory `Map<String, Inet4Address> known` (file name → address): set by a successful read in `orderAtStartup` and by a successful `remember`, and cleared when the record is deleted. `remember` runs `mkdirs()`, then `File.createTempFile(name, ".tmp", directory)`, writes `address.getHostAddress() + "\n"`, calls `getFD().sync()` and `renameTo(target)`. If `renameTo` returns false, it deletes the temp file and throws `IOException`.
  - The content is parsed with `org.amnezia.awg.config.InetAddresses.parse`, and only an `Inet4Address` counts.
  - Pass handling in `pollRotation`, for each `ProbePass`: under `owner.lock`, look up the `RotatingPeer` and continue only if `owner.active == this`, the peer exists and `!peer.endpoint.isResolved()`. Outside the lock, call `lastGood.remember(key, peer.endpoint, pass.address())`. On `IOException`, the first one per session logs through `rotationLog.warn(tag, peer(key) + " - Rotation: could not save the last good endpoint", e)`. The tunnel state is never touched.

- [ ] **Step 1: Write the failing tests**

`GoBackendLastGoodTest` (`@Rule TemporaryFolder tmp`):
```java
/** Spec: last-good goes first when DNS still returns it; the rest keep their shuffled order. */
@Test public void rememberedAddressMovesFrontWhenResolutionStillHasIt()
// remember(K, E, .3); orderAtStartup(K, E, [.1, .3, .2]) == [.3, .1, .2]
/** Anti-goal: never connect to an address current DNS no longer returns; the record is forgotten. */
@Test public void recordIsDeletedWhenResolutionDropsIt()
// remember(K, E, .9); orderAtStartup(K, E, [.1, .2]) == [.1, .2]; file for fileName(K,E) no longer exists
/** Spec: a pass of the stored address is not rewritten. */
@Test public void unchangedAddressIsNotRewritten()
// remember(K, E, .3); overwrite the file with "192.0.2.99\n"; remember(K, E, .3); file content still "192.0.2.99\n"
/** Review Focus 1: a port change is a different record. */
@Test public void recordIsKeyedByHostAndPort()
// remember(K, E(…:51820), .3); orderAtStartup(K, E(…:51821), [.1, .3]) == [.1, .3]
/** Review Focus 2: corrupt content counts as no record and is removed. */
@Test public void unreadableRecordIsDeletedAndIgnored()
// write "not-an-ip\n" to the record file; orderAtStartup(K, E, [.1, .2]) == [.1, .2]; file gone
/** A first write creates the directory and leaves no temp file behind. */
@Test public void writeCreatesTheDirectoryAtomically()
// store on tmp.getRoot()/"d"; remember(...); directory lists exactly fileName(K,E), content ".3\n" as dotted quad
```
`GoBackendSessionTest`: the backend tests use a `Platform` whose `lastGoodDirectory()` returns `f.lastGoodDir` (default `new File(tmp.getRoot(), "last-good")`); `f.rotating(...)` passes `new GoBackendLastGood(f.lastGoodDir)`. Every other direct `enableRotation(...)` call (around lines 420, 521, 1007 and in `Fixture.rotating`) gains that third argument.
```java
/** At the second UP the address that passed first becomes the starting UAPI endpoint. */
@Test public void secondUpStartsOnTheLastGoodAddress()
// 16-address startupDns as in startupUapiAppliesTheFirstNativeCandidate; pre-write the record for 192.0.2.7 via a GoBackendLastGood on f.lastGoodDir
// UP -> UAPI endpoint= "192.0.2.7:51820" and native spec row[3] starts with "192.0.2.7:51820,"
/** A probe pass is written; a retired session's pass writes nothing. */
@Test public void probePassIsSavedOnlyForTheCurrentSession()
// session = f.rotating(OLD_HANDLE) with planA (hostname a.example.com); f.nativeCalls.pass(peerA, "192.0.2.5:51820"); f.scheduler.advance(1000)
//   -> new GoBackendLastGood(f.lastGoodDir).orderAtStartup(peerA, planA.endpoint(), [192.0.2.1, 192.0.2.5]) starts with 192.0.2.5
// second session: f.nativeCalls.onPoll = () -> f.down(session2); pass(peerA, "192.0.2.6:51820"); advance(1000)
//   -> record still names 192.0.2.5
/** Review Focus 3: a literal endpoint never uses last-good. */
@Test public void literalPeerPassWritesNothing()
// plan with InetEndpoint.parse("192.0.2.1:51820"); pass(...) ; advance(1000); f.lastGoodDir has no files
/** A failed write warns once per session and never affects the tunnel. */
@Test public void saveFailureWarnsOnceAndKeepsTheTunnelUp()
// f.lastGoodDir = a regular file (tmp.newFile()); startupDns answers 192.0.2.1-3; build the owner on newDnsExecutor() exactly as
// startupUapiAppliesTheFirstNativeCandidate does, with f's RotationLog recorder; UP with hostnameRotatingConfig returns UP;
// f.nativeCalls.pass(peerA, "192.0.2.1:51820"), advance(1000), pass(peerA, "192.0.2.2:51820"), advance(1000)
// -> exactly one rotationLines entry containing "could not save the last good endpoint"; backend.getState(tunnel) == UP
```

- [ ] **Step 2: Run** `jvm-test.sh GoBackendLastGoodTest GoBackendSessionTest` → FAIL. Save to `docs/artifacts/diag-t8-red.log`.

- [ ] **Step 3: Implement** per the Interfaces block. Add `GoBackendLastGood` to `pr-ui-test.sh`'s list. README line 26: append `If the last address that passed a probe for this peer and host is in the fresh resolution, it goes first; otherwise that record is forgotten.`

- [ ] **Step 4: Run** `jvm-test.sh` (all) and `pr-ui-test.sh`. Save to `docs/artifacts/diag-t8-green.log`.

- [ ] **Step 5: Mutation REDs** (restore after each):
  - skip the delete in `orderAtStartup` → `recordIsDeletedWhenResolutionDropsIt` FAILS;
  - drop the `owner.active == this` check → `probePassIsSavedOnlyForTheCurrentSession` FAILS;
  - drop the `isResolved()` check → `literalPeerPassWritesNothing` FAILS.

  Log each.

- [ ] **Step 6: Commit** `GoBackendLastGood.java GoBackend.java GoBackendSession.java README.md GoBackendLastGoodTest.java GoBackendSessionTest.java` with `feat(vpn): remember the last endpoint that passed a probe and try it first at UP`.

---

### Task 9: Candidate markers in the details screen

**Files:**
- Modify: `ui/src/main/java/org/amnezia/awg/fragment/PeerStatsRows.kt`
- Modify: `ui/src/main/java/org/amnezia/awg/fragment/TunnelDetailFragment.kt:138`
- Modify: `ui/src/main/res/values/strings.xml` (next to `endpoint_candidates`)
- Modify: `README.md:41` (Status rows)
- Test: `ui/src/test/java/org/amnezia/awg/fragment/PeerStatsRowsTest.kt`

**Interfaces:**
- Consumes: `Statistics.Candidate`, `Statistics.CandidateState` (Task 6).
- Produces:
  - `internal fun endpointCandidatesText(stats: Statistics.PeerStats?, marker: (Statistics.CandidateState) -> String?): String?`. It returns null when the list is null or empty. Otherwise each candidate is `endpoint` or `endpoint + " " + marker`, joined with `", "` in engine order. `marker` returns null for `UNTRIED`.
  - Strings: `endpoint_candidate_active` = `(ACTIVE)`, `endpoint_candidate_trying` = `(TRYING)`, `endpoint_candidate_dead` = `(DEAD)`. They are English only; `MissingTranslation` is a lint warning in this module.
  - The fragment passes a `when` over the state: `ACTIVE`, `TRYING` and `DEAD` map to `getString(R.string.…)`, and `UNTRIED` maps to `null`.

- [ ] **Step 1: Write the failing test**

```kotlin
/** Each candidate carries its marker in engine order; an untried one has none. */
@Test
fun candidatesCarryTheirStatusMarkers() {
    val live = PeerStats(0, 0, 0, "192.0.2.2:51820", listOf(
        Candidate("192.0.2.2:51820", CandidateState.ACTIVE), Candidate("192.0.2.1:51820", CandidateState.DEAD),
        Candidate("192.0.2.3:51820", CandidateState.UNTRIED), Candidate("192.0.2.4:51820", CandidateState.TRYING)))
    val marker = { s: CandidateState -> mapOf(CandidateState.ACTIVE to "(A)", CandidateState.TRYING to "(T)", CandidateState.DEAD to "(D)")[s] }
    assertEquals("192.0.2.2:51820 (A), 192.0.2.1:51820 (D), 192.0.2.3:51820, 192.0.2.4:51820 (T)", endpointCandidatesText(live, marker))
}
```
Update the two existing tests to pass a marker, keeping their assertions.

- [ ] **Step 2: Run** `pr-ui-test.sh` → FAIL (compile). Save to `docs/artifacts/diag-t9-red.log`.

- [ ] **Step 3: Implement** per the Interfaces block. Update the KDoc to say that the markers come from the live engine state. README line 41: after "the **Candidates** of the latest resolution", add `, each marked (ACTIVE), (TRYING) or (DEAD); an unmarked address was not tried in the current round, and during backoff after a failed round every tried address shows (DEAD)`.

- [ ] **Step 4: Run** `pr-ui-test.sh` → `OK`, and `jvm-test.sh` → `OK`. Save to `docs/artifacts/diag-t9-green.log`.

- [ ] **Step 5: Commit** the four files and the test with `feat(ui): show a status marker per endpoint candidate`. The body says `the fragment compiles only in CI`.

---

### Task 10: Final gates and emulator e2e re-run

**Files:** none committed. The harness at `/home/alex/Projects/garuda/docs/artifacts/endpoint-rotation-e2e/` is edited in place and stays outside the repository.

**Interfaces:**
- Consumes: the Go log format from Tasks 2–4, the Java format from Task 7, the markers from Task 9 and the last-good behaviour from Task 8.

- [ ] **Step 1: Full local gates**

Run all the Go gates (with `-count=20`), `jvm-test.sh`, `pr-ui-test.sh` and `git diff master...HEAD --check` (use the merge base with `feat/endpoint-rotation` if `master` lacks PR #1). Expected: all green, no whitespace errors. Save to `docs/artifacts/diag-final-gates.log`.

- [ ] **Step 2: Adapt the harness to the new log and UI formats** (read its README first)

- `lib.py`, `rotation()`: select lines whose tag is `AmneziaWG/<tunnel name>` (not `GoBackend`). Replace `ROT_RE` with `r"(peer\(\S+…\S+\)) - Rotation: (switched from (\S+) to (\S+): (.*)|candidate round (\d+) failed; backoff (\S+) before the next round|.*)"`. Keep the event kinds `switch` and `round-failed`, and add the reason, streak and backoff to the tuple's tail.
- `items.py`, `cands_now()`: strip ` (ACTIVE)`, ` (TRYING)` and ` (DEAD)` before comparisons, so 4.3 and 4.4 keep working. Add `cands_marked()`, which returns `[(endpoint, marker_or_None)]`. In 4.4, also match the Java line `Rotation DNS: kept previous list: empty`.

- [ ] **Step 3: Add the items** (new `@item`s in `items_b.py`)

- `D.1` "Last-good at second UP": DNS answers the three candidates, two of them blocked in the relay. The first UP rotates until the good one passes. Then DOWN and UP. PASS if the second UP's first `Active endpoint` (and the first native candidate) is the good address, with no switch line before its first probe pass. Evidence: both UPs' logs and the details dumps.
- `D.2` "Forgetting when DNS drops it": after D.1, DNS stops answering the good address, then DOWN and UP. PASS if the first `Active endpoint` is not the dropped address and `run-as`/root `ls` of `files/rotation-last-good/` shows that the record was removed (or rewritten later by a pass of another address).
- `D.3` "Markers versus log": block everything, wait for one failed round. PASS if the uiautomator dump shows `(DEAD)` on every candidate during backoff and the log has `candidate round 1 failed; backoff 5s`. After unblocking one address, PASS if the dump shows `(ACTIVE)` on exactly the address named by the last `switched … to <addr>` line, or the starting address when there was no switch.
- `D.4` "Switch-reason lines": block one candidate `both` from the start, so it never handshakes, and expect `no handshake since the trial began`. Start healthy on a candidate, then block `s2c` on it after a handshake, and expect `handshake completed but probes missed`. PASS if both lines appear with the right `from` address under the tunnel tag and with `peer(…)` matching the device's own lines for that peer.

- [ ] **Step 4: Run** `./run.py --apk <CI debug APK of HEAD, or a local build if one exists> --label <HEAD short sha>` for the full suite. On a re-run use `--only D.1,D.2,D.3,D.4,3.1,4.1,4.3,4.4`. Expected: the new items PASS, the earlier items keep their previous verdicts, and the secret scan is clean. Record the `RESULTS-<sha>.md` path and verdicts in the PR body draft. The harness and evidence are not committed.

- [ ] **Step 5: Report** the commit list, gate logs, REDs and e2e verdicts to the orchestrator. Do not push; CI runs when the owner allows the branch to be pushed.

---

## Self-review notes (gaps flagged for the owner)

- **Spec gap, DEAD during backoff.** The spec says "During backoff after a failed round, every candidate shows DEAD." A fresh list accepted before the backoff may add addresses that the failed round never tried. Under the spec's own rule ("no marker: not tried in the current round"), those show no marker. The plan follows the per-address rule, and the README wording says "every tried address".
- **Spec gap, unreadable handshake time.** The spec names three switch reasons. An `IpcGet` error at the verdict is a fourth case, logged as `probes missed, handshake time unreadable` rather than mislabelled as one of the three.
- **Spec gap, re-resolution causes.** The spec lists "empty, timeout or skipped". A resolver exception is a fourth cause, `failed`. An answer to a token that is no longer live is logged as `answer discarded`.
- **Base spec beyond the named bullets.** Lines 86, 110, 124 and 140 also contradicted the new design. Task 1 amends them too.
- **Diagnostics design status** said "draft for owner approval" although the design is approved. Task 1 sets it to approved.
- **Wording.** "the backoff before the next resolution" is implemented as the backoff before the next round, which ends in the next resolution.
- **Not covered by automated tests:**
  - `api-android.go`, `jni.c` and the fragment (CI compile only, e2e D.3/D.4);
  - Android's `File.renameTo` atomicity (POSIX `rename(2)`, the JVM test runs on Linux);
  - startup DNS lines keep the backend tag and hex key (out of scope: the spec names re-resolution lines).

# Endpoint rotation: diagnostics, candidate status and last-good endpoint

Status: approved. Amends `2026-12-22-endpoint-rotation-design.md` (the base spec). Lands as a separate PR stacked on `feat/endpoint-rotation`; it is retargeted to `master` after PR #1 is squash-merged.

## Why

An owner report ("example keeps hammering and never connects") took an emulator session to diagnose. The client behaved as designed; the three `example` addresses were unreachable from the test network. Neither the log nor the UI could say so:

- rotation logs use the backend tag, a handle number and a 64-hex key, while the device log of the same peer uses the tunnel tag and `peer(AAEC…dHh8)`, so the two cannot be correlated;
- a successful re-resolution is silent, and a failed round does not say which round it was or how long the backoff is;
- the details screen shows "Connecting…" and an unannotated candidate list for minutes.

Separately, every start shuffles the candidates, so a host with one good address out of three needs up to 40 s to connect even when the previous connection already found it.

## Goals

1. **Switch reason.** The INFO switch line names one of two reasons: `probes missed` (three consecutive probes missed) or `endpoint update failed`. The reason is the last failure before the switch: if the address that was left missed its probes and the update to a skipped candidate then failed, the line says `endpoint update failed`.
2. **One identity in logs.** Rotation lines, including the Java re-resolution lines, use the tunnel's own log tag (`AmneziaWG/<name>`) and the peer format amneziawg-go uses (`peer(AAEC…dHh8)`).
3. **Round and DNS lines.** A failed round logs its number within the current failure streak and the backoff before the next round. Each re-resolution logs its outcome: the address list it delivered, or "kept previous list" with the cause (empty, timeout, skipped or failed). A request that Go saw expire unanswered is logged by Go.
4. **Candidate status in the details screen.** Each candidate of a rotating peer carries one marker:
   - `(ACTIVE)`: the applied address, and its last probe was answered;
   - `(TRYING)`: the applied address while it is in a trial or confirming after a miss;
   - `(DEAD)`: failed in the current round;
   - no marker: not tried in the current round.

   DEAD markers clear when the next round marks its first address (its first probe starts or its first endpoint update fails), in the same step as that mark, not when a list arrives and not while that round's first endpoint update is still waiting. During backoff after a failed round, every candidate tried in that round shows DEAD; an address added by a fresh list and not yet tried shows no marker. When every listed candidate was tried, that is the "all candidates are dead, waiting" state the screen is meant to reveal. A new session starts with no markers except TRYING on the applied address; nothing carries over from a previous session.
5. **Last-good endpoint.** The last address that passed a probe is remembered in a file in the app's private storage. At the next UP, if the address is among the up to 16 addresses kept from a fresh resolution for that peer, it becomes the first candidate and the starting UAPI endpoint. The rest of the list stays shuffled. If the resolution does not return it, the record is deleted and startup proceeds as today.

## Non-goals

- Icons, notifications, per-address statistics or history, and probe timing settings.
- Applying last-good during re-resolution inside a running session. It only orders the list at UP.
- Changing any timing, the 3-miss rule or the trial window.
- Last-good for a literal IPv4 `Endpoint`, which has one candidate.

## Anti-goals

- The last-good record must never make the client connect to an address that current DNS no longer returns.
- Writing the record must not depend on the details screen being open.
- No second copy of tunnel or session state in the manager. The previous review removed one.

## Constraints

- amneziawg-go stays unmodified.
- The base spec's guarantees stay: session ownership, the stale-session rules ("a delayed result from an old tunnel session touches nothing newer"), bounded teardown, and no per-probe logging.
- Only strings that the code produces are added. No new per-probe log lines.

## Approaches considered (storage of last-good)

1. **File in the app's private storage.** Chosen by the owner.
2. **DataStore keyed by tunnel name and peer.** Rejected: rename and delete would need separate cleanup in the manager, which is a second record of tunnel identity.
3. **Memory only.** Rejected: Android kills the process often, so "next connect" would often start cold.

## Decided

- **Base spec amendments:**
  - remove "a probe status display" and "remembering good addresses across restarts" from Non-goals;
  - update the Logging and Display bullets to match the goals above.
- **Last-good key (author's call, flag for owner).** The record is keyed by peer public key plus the configured endpoint `host:port`, not by tunnel name. The GoBackend owns it in a dedicated directory under `context.filesDir`, with no manager involvement. Rename needs no handling, and two tunnels to the same server share what they learned, which is correct. A deleted tunnel leaves at most one tiny orphan file per peer and host. It is never used unless DNS still returns the address, so it is harmless.
- **Last-good write.** A record is written when an address passes a probe and it differs from the stored one. A probe pass already implies a completed handshake, because the Echo travels inside the tunnel. The rotation poll only queues the pass: a dedicated writer thread writes the latest queued pass per record, so file I/O never delays DNS request pickup for any peer. One writer thread serializes all writes; only reads are independent per record: each record has its own lock, so a slow write of one record never delays another record's startup read. A startup read prefers the record's queued pass to the file and writes nothing itself. Each write replaces the file atomically. A failed write logs one WARN per session and never affects the tunnel. Close claims the session's passes once more before it retires the native handle, so a pass Go observed before DOWN is saved even if no poll ran since; no pass Go reports after the handle is retired is saved. A pass claimed by a poll that races the close can still be queued after the newer UP read or deleted the record; only the hint is affected, because every UP checks the record against the fresh resolution.
- **Marker text** is in English, in the existing candidates row, from string resources.
- The PR is a separate branch, `feat/endpoint-rotation-diagnostics`.

## Mechanism

- **Go to Java events.** The existing 1 s request poll (`awgPollRotationRequests`, read by the Java session from publication until retirement) returns typed `request` and `pass` rows. The poll runs whether or not the details screen is open, so last-good writes do not depend on the UI.
- **Candidate list and states.** Go owns each rotating peer's committed list and one state per candidate (`untried`, `trying`, `active`, `dead`); Java reads them through `awgGetRotationStatus`, together with the applied endpoint from the same snapshot, which the details screen shows as a rotating peer's "Active endpoint". Java keeps no copy of the list.
- **Last-good file.** Under `filesDir/rotation-last-good`, named by the lowercase hex SHA-256 of `<key hex>|<host>:<port>` (a raw name could exceed the 255-byte file-name limit). The content is the dotted IPv4 and a newline, written to a temp file in the same directory, fsynced, then renamed over the target.

## Accepted limits

- After a network reset during backoff, the applied address can be outside the latest list. Then no candidate is marked and "Active endpoint" still shows it.
- A pass claimed by a poll that races a session's close can be written after the newer UP read the record (see "Last-good write" above).
- A record whose address is not among the 16 kept from a fresh resolution is forgotten.
- A deleted tunnel leaves orphan records, at most one per peer and host.

## Testing

- Go host tests:
  - each switch reason;
  - the round counter and backoff in the log;
  - candidate state transitions (TRYING → ACTIVE, TRYING → DEAD, cleared on a new round);
  - a probe-pass event emitted once per address pass, with no repeat while it stays healthy.
- Java JVM tests:
  - last-good is put first when DNS returns it;
  - it is deleted when DNS does not return it;
  - it is written on a probe pass and not rewritten unchanged;
  - a write failure does not fail UP;
  - a pass observed before DOWN is saved at close, and no pass Go reports after the handle is retired is saved;
  - a blocked write delays neither the poll nor another record's startup read.
- Emulator e2e, extending the local Step 7 harness. The harness stays outside the repository, by the owner's decision. It runs on the stand host and the PR records only its results: a host with one good and two dead addresses connects on the first candidate at the second UP. With the good address removed from DNS, the next UP forgets it. The markers in a uiautomator dump match the rotation log.

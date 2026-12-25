# Workarounds

## Android TUN nonblocking pre-check

[`awgTurnOn`](../tunnel/tools/libwg-go/api-android.go) calls `SetNonblock` before
passing the detached fd to `CreateUnmonitoredTUNFromFD`. In the pinned
amneziawg-go `v3.1.20260814` (`tun/tun_linux.go`), the constructor first sets
nonblocking mode, then adopts the fd into an `os.File`. Errors before adoption
leave the fd with the caller; errors while getting the TUN name or initializing
its flags return no device and do not close the adopted file.

The pre-check lets the caller close the fd on a nonblocking setup failure before
handoff. Once the constructor can have adopted it, the caller must not raw-close
it: the hidden `os.File` owns cleanup and could otherwise close a reused fd.

Remove the pre-check once the pinned constructor specifies one ownership rule for
every failure path and implements it, for example by consuming the fd and
closing it on every error. Follow that contract in the caller's error path.

## Revoked VPNs are not restored on boot

Unlike upstream, the tunnel manager re-saves the running set after any
backend-originated DOWN, including revocation, service destruction, and
native device self-close. The write queues behind any active operation and
takes a fresh snapshot. A revoked tunnel must be explicitly brought up again;
an earlier saved UP must not restart it on boot.

## Android VPN service handoff

Closing the TUN can remove Android's VPN binding. An immediate `stopSelf()`
also clears the started state, allowing Android to destroy the service while
the next UP is registered but has not yet called `establish()`.
Explicit DOWN and native self-close defer the idle stop for **2 seconds**:
enough for the next queued rename, rollback, or UP to register before DNS and
builder work, and the same bound already used to await service creation.
A registration cancels the pending stop; the timer still checks idleness
under the service monitor. Failed startup re-arms the stop if it still
owns the session. There is no automatic startup retry: calling `prepare()`
again could reclaim the VPN slot after the user disconnected or switched VPNs.
An UP about 2 seconds after DOWN or a failed UP can still race the deferred stop and fail
visibly if Android destroys the captured service before startup publishes UP.

Revisit the grace period only if service startup and teardown can be handed
off without Android destroying a newly registered, not-yet-bound session.

## Android socket protection lifetime

`protectableBind` covers the Android startup JNI protection callback. Pinned
amneziawg-go's `PeekLookAtSocketFd` returns a bare fd after `RawConn.Control`
returns. The wrapper excludes bind `Open` and `Close` through the callback.
The getters also dereference UDP connections that `StdNetBind.Close` sets to
nil, so the wrapper tracks whether the bind is open and reports no descriptors
otherwise. An open bind can still lack one family (`EAFNOSUPPORT`), and the bind
API cannot say which, so the wrapper nil-checks `StdNetBind`'s unexported `ipv4`
and `ipv6` fields through reflection and calls a getter only for an open family.
A test pins that layout; if it is missing at run time, protection reports no
sockets and logs one warning.
Remove it when the dependency provides a protection hook or holds the sockets
live through the caller's full protection callback.

## Accepted UAPI connection teardown

`uapiServer` owns connections handed off by the Android native tunnel listener.
In the pin, listener `Close` does not close handed-off connections, so an idle
handler can stay blocked. The pinned listener's inotify and accept workers each
send one terminal error into a one-slot channel, and the accept worker first
queues accepted connections into another one-slot channel. A consumer that stops
at the first error can leave the accept worker blocked on that queue, so the
server keeps calling `Accept` until it has consumed both errors, and closes any
connection handed off after `Close`. After both errors, at most one connection
can remain in the pinned one-slot queue; it is never handed off, and Go's
`netFD` finalizer closes it at GC. Pinned listener `Close` closes the inotify
descriptor before writing to its cancel pipe, so the inotify worker can close
that pipe first; the server drops the resulting `os.ErrClosed`. Remove the wrapper when the dependency
closes accepted connections on handle teardown or otherwise unblocks all their
handlers. Remove the error drain when listener `Close` stops its workers without
a consumer, and the `os.ErrClosed` filter when it cancels before closing the
inotify descriptor.

## `android.util.Log` test double in JVM unit tests

`tunnel` and `ui` each have a test-source
[`android/util/Log.java`](../tunnel/src/test/java/android/util/Log.java) that
discards messages. Production code on JVM-tested paths logs directly, and in
AGP's mockable `android.jar` every unmocked method throws. The unit-test
classpath puts test classes before that jar, so the double replaces only `Log`.
Other unmocked methods still throw, unlike with
`testOptions.unitTests.isReturnDefaultValues`, which makes them return defaults.
The mockable jar does not make everything throw: it empties static
initializers (except in enum classes), so static fields read as JVM defaults,
and it keeps constructors, which return normally. On tested paths this means
`Build.VERSION.SDK_INT` reads 0, so `InetAddresses` (config, probe and
endpoint parsing) takes its pre-Q fallback and its API 29+ branch runs only on
devices. Scope: unit tests only; production never sees the class. Remove both
copies once JVM-tested code logs through an injected logger.

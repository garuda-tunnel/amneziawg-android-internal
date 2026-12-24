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

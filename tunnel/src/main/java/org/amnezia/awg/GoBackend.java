package org.amnezia.awg;

import androidx.annotation.Nullable;

public class GoBackend {
    @Nullable
    public static native String awgGetConfig(int handle);

    public static native int awgGetSocketV4(int handle);

    public static native int awgGetSocketV6(int handle);

    public static native void awgTurnOff(int handle);

    /**
     * Takes ownership of the detached TUN descriptor. If {@code rotating} is
     * true, the handle can later start a rotation session.
     *
     * @return the native handle, or -1 if activation failed
     */
    public static native int awgTurnOn(String ifName, int tunFd, String settings, boolean rotating);

    /**
     * Starts rotation for a wrapped handle using an ASCII spec with source and
     * timeout in its header and one key, target, DNS flag and candidate list per peer.
     *
     * @return 0 on success, -1 if the handle has no control, -2 for rejected settings
     */
    public static native int awgStartRotation(int handle, String spec);

    /**
     * Claims pending requests as ASCII {@code key<TAB>id<LF>} rows.
     *
     * @return the claimed rows, empty if idle, or null if rotation is not live
     */
    @Nullable
    public static native String awgPollRotationRequests(int handle);

    /**
     * Resolves a request with comma-separated numeric IPv4 endpoints, or keeps
     * the old list if {@code endpoints} is empty.
     *
     * @return 0 if accepted, 1 if stale, -1 if rotation is not live, -2 if malformed
     */
    public static native int awgSubmitRotationResolution(int handle, String publicKeyHex, long id, String endpoints);

    /**
     * Retires unresolved tokens and restarts probes of the applied endpoints.
     *
     * @return 0 on success, -1 if rotation is not live
     */
    public static native int awgResetRotation(int handle);

    /**
     * Applies a new endpoint to a configured peer, keeping the peer's keys
     * and session, without requesting a handshake. Success does not imply
     * reachability (see {@code rotation.SetEndpoint} in libwg-go).
     *
     * @param handle      the tunnel handle returned by {@link #awgTurnOn}
     * @param publicKeyHex the peer's public key in hex
     * @param endpoint    the new endpoint as a resolved {@code IP:port}; names are
     *                    not resolved
     * @return 0 on success, -1 for an unknown handle, -2 for any other error
     *         (logged on the Go side)
     */
    public static native int awgSetEndpoint(int handle, String publicKeyHex, String endpoint);

    public static native String awgVersion();
}

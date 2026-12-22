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
     * Starts rotation for a wrapped handle. The ASCII spec's exact grammar is
     * documented in {@code rotation.Control.Start} in libwg-go.
     *
     * @return 0 on success, -1 if the control is missing or stopped, -2 if start was rejected
     */
    public static native int awgStartRotation(int handle, String spec);

    /**
     * Claims pending requests as ASCII rows. See {@code rotation.Control.Poll}
     * in libwg-go for the wire grammar.
     *
     * @return the claimed rows, empty if idle, or null if rotation is not live
     */
    @Nullable
    public static native String awgPollRotationRequests(int handle);

    /**
     * Acknowledges a request from {@link #awgPollRotationRequests(int)}. Pass
     * an empty {@code endpoints} string to keep the old list. See
     * {@code rotation.Control.Submit} in libwg-go for the wire grammar.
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

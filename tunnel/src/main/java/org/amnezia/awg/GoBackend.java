package org.amnezia.awg;

import androidx.annotation.Nullable;

public class GoBackend {
    @Nullable
    public static native String awgGetConfig(int handle);

    /** Runs the service's protection callback while the native bind keeps its sockets open. */
    public static native void awgProtectSockets(int handle, org.amnezia.awg.backend.GoBackend.VpnService service);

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
     * Claims pending resolution requests ({@code request} rows) and probe passes ({@code pass}
     * rows) as ASCII; the exact grammar is documented in {@code rotation.Control.Poll} in
     * libwg-go. An ordinary live device returns an empty string; a retired handle returns null.
     *
     * @return the claimed rows, empty if idle, or null if rotation is not live
     */
    @Nullable
    public static native String awgPollRotationRequests(int handle);

    /**
     * Reads each rotating peer's applied endpoint and candidates with their states as ASCII rows,
     * one native snapshot per peer; the exact grammar is documented in
     * {@code rotation.Control.Status} in libwg-go. An ordinary live device returns an empty string;
     * a retired handle returns null.
     *
     * @return the status rows, empty for an ordinary device, or null if rotation is not live
     */
    @Nullable
    public static native String awgGetRotationStatus(int handle);

    /**
     * Acknowledges a request from {@link #awgPollRotationRequests(int)}. Pass
     * an empty {@code endpoints} string to keep the old list. See
     * {@code rotation.Control.Submit} in libwg-go for the wire grammar.
     *
     * @return 0 if accepted, 1 if stale, -1 if rotation is not live, -2 if malformed
     */
    public static native int awgSubmitRotationResolution(int handle, String publicKeyHex, long id, String endpoints);

    /**
     * Retires unresolved tokens and restarts probes of the applied endpoints. Does nothing if
     * rotation is not live.
     */
    public static native void awgResetRotation(int handle);

    public static native String awgVersion();
}

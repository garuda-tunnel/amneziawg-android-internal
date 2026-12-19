package org.amnezia.awg;

import androidx.annotation.Nullable;

public class GoBackend {
    @Nullable
    public static native String awgGetConfig(int handle);

    public static native int awgGetSocketV4(int handle);

    public static native int awgGetSocketV6(int handle);

    public static native void awgTurnOff(int handle);

    public static native int awgTurnOn(String ifName, int tunFd, String settings);

    /**
     * Applies a new endpoint to a configured peer, keeping the peer's keys and
     * session, and requests a handshake initiation with the new address. The
     * request is best-effort: amneziawg-go skips it under the
     * {@code RekeyTimeout} rate limit, and neither a retry nor the delivery of
     * any packet is guaranteed (see {@code rotation.SetEndpoint} in libwg-go).
     * If the initiation cannot be sent, the endpoint stays applied and the
     * error is returned as -2 (and logged on the Go side).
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
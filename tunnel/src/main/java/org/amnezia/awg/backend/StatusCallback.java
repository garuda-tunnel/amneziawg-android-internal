package org.amnezia.awg.backend;

/**
 * Callback for status changes detected by the status polling job.
 */
public interface StatusCallback {
    /**
     * Called on the main executor when connection status is determined for a live tunnel.
     *
     * @param tunnel the tunnel whose status was observed
     * @param connected true if handshake was successful (connected), false if disconnected
     */
    void onStatusChanged(Tunnel tunnel, boolean connected);
}


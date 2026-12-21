/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import android.util.Log;

import org.amnezia.awg.backend.EndpointRotationPolicy.Decision;
import org.amnezia.awg.backend.EndpointRotationPolicy.Kind;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.LongSupplier;

import androidx.annotation.Nullable;

/**
 * Drives endpoint rotation for the running tunnel: polls the peers' statistics once per second, feeds
 * each sample to the peer's {@link EndpointRotationPolicy} and applies the decision, i.e. sets the
 * peer's endpoint or re-resolves the host. The backend itself is behind two functions injected by the
 * owner, so the dispatch is testable without a backend: {@code setEndpoint} applies
 * {@code ip:port} to the peer and answers whether it succeeded; {@code resolve} answers the IPv4
 * addresses of a host, an empty list on failure.
 * <p>
 * Thread-safety: {@link #start()} applies every peer's current address on the calling thread, then
 * runs {@link #tick()} every second on a dedicated thread until {@link #stop()}. {@code stop()}
 * marks the monitor stopped, interrupts that thread and joins it (bounded,
 * {@value #STOP_TIMEOUT_MILLIS} ms). The owner must call it before turning the tunnel handle off,
 * which the Go side does not synchronize with concurrent calls. After {@code stop()} the monitor
 * makes no further backend call: {@link #tick()} checks the stopped flag before every such call,
 * which covers a tick that outlives the join (a resolve can block in native DNS past the
 * interrupt). The monitor takes no lock the stopping thread can hold, so a stop from the main
 * thread cannot deadlock. {@code tick()} is package-private and single-threaded: the loop thread
 * or a test, never both. Not restartable: one instance per tunnel UP.
 * <p>
 * Clock: every {@code nowMillis} handed to a policy is read from the injected {@code clock}, a
 * monotonic clock ({@code SystemClock.elapsedRealtime()} in production). The handshake timestamp
 * of a sample is passed through untouched; the policy never compares it with {@code nowMillis}.
 * <p>
 * Logging: INFO per switch (peer, old and new address, reason), WARN per rejected endpoint and
 * per failed full round (with the number of freshly resolved addresses); nothing per poll.
 * Specification: {@code docs/superpowers/specs/2026-12-19-endpoint-rotation-design.md}.
 */
@NonNullForAll
final class EndpointRotationMonitor {
    /** Poll period of the monitor loop. */
    private static final long POLL_MILLIS = TimeUnit.SECONDS.toMillis(1);
    /** Upper bound on the wait for a tick to finish when the monitor is stopped. */
    private static final long STOP_TIMEOUT_MILLIS = TimeUnit.SECONDS.toMillis(2);
    private static final String TAG = "AmneziaWG/GoBackend";

    /** The endpoint to rotate and the policy that decides, of one peer. */
    record PeerRotation(InetEndpoint endpoint, EndpointRotationPolicy policy) { }

    private final String tunnelName;
    private final Map<Key, PeerRotation> peers;
    private final Function<Key, Statistics.PeerStats> stats;
    private final BiFunction<Key, InetSocketAddress, Boolean> setEndpoint;
    private final Function<InetEndpoint, List<Inet4Address>> resolve;
    private final LongSupplier clock;
    /** Set by {@link #stop()}; a tick that already started must not reach the backend after it. */
    private volatile boolean stopped;
    @Nullable private Thread thread;

    /**
     * @param tunnelName  name of the tunnel, for log lines
     * @param peers       the peers to rotate, keyed by public key; each policy is built on the address
     *                    {@link #start()} applies
     * @param stats       the current counters of a peer, {@code null} when the device does not know
     *                    it (the peer is skipped for that poll)
     * @param setEndpoint applies {@code ip:port} as the peer's endpoint; answers {@code false} when
     *                    the backend rejected it
     * @param resolve     the IPv4 addresses of the endpoint's host, an empty list on failure
     * @param clock       the monotonic clock the policies measure time on
     */
    EndpointRotationMonitor(final String tunnelName, final Map<Key, PeerRotation> peers,
                            final Function<Key, Statistics.PeerStats> stats,
                            final BiFunction<Key, InetSocketAddress, Boolean> setEndpoint,
                            final Function<InetEndpoint, List<Inet4Address>> resolve,
                            final LongSupplier clock) {
        this.tunnelName = tunnelName;
        this.peers = Map.copyOf(peers);
        this.stats = stats;
        this.setEndpoint = setEndpoint;
        this.resolve = resolve;
        this.clock = clock;
    }

    /**
     * Applies every peer's current address ({@link EndpointRotationPolicy#current()}) to the backend
     * on the calling thread, then polls once per second on a dedicated thread until {@link #stop()}.
     * Must be called once, after the tunnel handle is up and before anything can turn it off.
     */
    void start() {
        for (final Map.Entry<Key, PeerRotation> entry : peers.entrySet())
            apply(entry.getValue(), entry.getKey(), entry.getValue().policy().current());
        final Thread t = new Thread(this::run, "EndpointRotation");
        thread = t;
        t.start();
    }

    /**
     * Stops the monitor: marks it stopped, interrupts the loop thread and waits (bounded) for a
     * running tick to end. Idempotent and safe to call when the monitor was never started. Gives up
     * waiting after {@value #STOP_TIMEOUT_MILLIS} ms; a tick still running then will not reach the
     * backend again (see the class comment).
     */
    void stop() {
        stopped = true;
        final Thread t = thread;
        thread = null;
        if (t == null)
            return;
        t.interrupt();
        try {
            t.join(TimeUnit.MILLISECONDS.toNanos(STOP_TIMEOUT_MILLIS), 0);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void run() {
        while (!Thread.currentThread().isInterrupted()) {
            try {
                Thread.sleep(POLL_MILLIS);
            } catch (final InterruptedException e) {
                break;
            }
            tick();
        }
    }

    /**
     * One poll: samples every peer and applies what its policy decides. A peer without statistics is
     * skipped; a rejected endpoint or a failed resolution is logged and does not stop the loop.
     * {@link #stopped} is checked before every backend call, not only per poll: a resolve can block
     * in native DNS past the interrupt, so a tick can outlive the bounded join of {@link #stop()}
     * and must not reach the backend after its handle was turned off.
     */
    void tick() {
        final long now = clock.getAsLong();
        for (final Map.Entry<Key, PeerRotation> entry : peers.entrySet()) {
            final Key key = entry.getKey();
            final PeerRotation peer = entry.getValue();
            final Statistics.PeerStats sample = stats.apply(key);
            if (sample == null)
                continue;
            final EndpointRotationPolicy policy = peer.policy();
            final InetAddress previous = policy.current();
            final Decision decision = policy.onSample(sample.rxBytes(), sample.latestHandshakeEpochMillis(), now);
            switch (decision.kind()) {
                case SWITCH -> {
                    if (stopped)
                        return;
                    apply(peer, key, decision.address());
                    Log.i(TAG, "rotation " + tunnelName + " peer=" + key.toBase64() + ' ' + previous
                            + " -> " + decision.address() + " reason=" + policy.lastReason().name().toLowerCase());
                }
                case RESOLVE -> {
                    if (stopped)
                        return;
                    final List<Inet4Address> addresses = resolve.apply(peer.endpoint());
                    policy.onResolved(addresses, clock.getAsLong());
                    Log.w(TAG, "rotation " + tunnelName + " peer=" + key.toBase64() + " full round failed ("
                            + policy.lastReason().name().toLowerCase() + "), resolved " + addresses.size()
                            + " addresses");
                }
                case WAIT -> { }
            }
        }
    }

    private void apply(final PeerRotation peer, final Key key, final InetAddress address) {
        final InetSocketAddress socketAddress = new InetSocketAddress(address, peer.endpoint().getPort());
        if (!setEndpoint.apply(key, socketAddress))
            Log.w(TAG, "rotation " + tunnelName + " peer=" + key.toBase64() + " setting endpoint "
                    + socketAddress + " failed, reason=" + peer.policy().lastReason().name().toLowerCase());
    }
}

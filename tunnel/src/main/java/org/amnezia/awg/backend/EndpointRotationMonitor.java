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
import java.util.ArrayList;
import java.util.List;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

import androidx.annotation.Nullable;

/**
 * Drives endpoint rotation for the running tunnel: polls the peers' statistics once per second, feeds
 * each sample to the peer's {@link EndpointRotationPolicy} and applies the decision, i.e. sets the
 * peer's endpoint or re-resolves the host. The backend itself is behind two functions injected by the
 * owner, so the dispatch is testable without a backend: {@code setEndpoint} applies
 * {@code ip:port} to the peer and answers whether it succeeded; {@code resolve} answers the IPv4
 * addresses of a host, an empty list on failure.
 * <p>
 * Thread-safety: start applies initial addresses on its calling thread and starts one worker;
 * stop is concurrent-safe and bounded. The owner supplies the current-session predicate and the Go
 * handle table synchronizes calls against close and allocates successive handles, preventing a late
 * call from reaching a replacement session until the counter wraps. DNS on the worker may delay
 * other peers. Tick is single-threaded; this monitor is not restartable.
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
    record PeerRotation(InetEndpoint endpoint, Supplier<EndpointRotationPolicy> policyFactory) {
        PeerRotation(final InetEndpoint endpoint, final EndpointRotationPolicy policy) {
            this(endpoint, () -> policy);
        }
    }

    private final String tunnelName;
    private final Map<Key, PeerRotation> peers;
    private final Supplier<Function<Key, Statistics.PeerStats>> stats;
    private final BiFunction<Key, InetSocketAddress, Boolean> setEndpoint;
    private final Function<InetEndpoint, List<Inet4Address>> resolve;
    private final LongSupplier clock;
    private final BooleanSupplier sessionAlive;
    private final Map<Key, EndpointRotationPolicy> policies = new HashMap<>();
    /** Set by {@link #stop()}; a tick that already started must not reach the backend after it. */
    private volatile boolean stopped;
    @Nullable private Thread thread;

    /**
     * @param tunnelName  name of the tunnel, for log lines
     * @param peers       peers and policy factories, keyed by public key
     * @param stats       one snapshot per tick, supplying {@code null} for unknown peers
     * @param setEndpoint applies {@code ip:port} as the peer's endpoint; answers {@code false} when
     *                    the backend rejected it
     * @param resolve     the IPv4 addresses of the endpoint's host, an empty list on failure
     * @param clock       the monotonic clock the policies measure time on
     * @param sessionAlive whether the captured tunnel session remains current
     */
    EndpointRotationMonitor(final String tunnelName, final Map<Key, PeerRotation> peers,
                            final Supplier<Function<Key, Statistics.PeerStats>> stats,
                            final BiFunction<Key, InetSocketAddress, Boolean> setEndpoint,
                            final Function<InetEndpoint, List<Inet4Address>> resolve,
                            final LongSupplier clock, final BooleanSupplier sessionAlive) {
        this.tunnelName = tunnelName;
        this.peers = Map.copyOf(peers);
        this.stats = stats;
        this.setEndpoint = setEndpoint;
        this.resolve = resolve;
        this.clock = clock;
        this.sessionAlive = sessionAlive;
    }

    /**
     * Applies every peer's current address ({@link EndpointRotationPolicy#current()}) to the backend
     * on the calling thread, then polls once per second on a dedicated thread until {@link #stop()}.
     * Must be called once after the handle is up. A concurrent stop or ended session cancels startup.
     */
    void start() {
        for (final Map.Entry<Key, PeerRotation> entry : peers.entrySet()) {
            if (!active())
                return;
            final EndpointRotationPolicy policy = policy(entry.getKey(), entry.getValue());
            if (!active())
                return;
            apply(entry.getValue(), entry.getKey(), policy.current(), policy);
        }
        synchronized (this) {
            if (!active())
                return;
            thread = new Thread(this::run, "EndpointRotation");
            thread.start();
        }
    }

    /**
     * Stops the monitor: marks it stopped, interrupts the loop thread and waits (bounded) for a
     * running tick to end. Idempotent and safe to call when the monitor was never started. Gives up
     * waiting after {@value #STOP_TIMEOUT_MILLIS} ms. A backend call already in flight may complete.
     */
    void stop() {
        final Thread t;
        synchronized (this) {
            stopped = true;
            t = thread;
        }
        if (t == null)
            return;
        t.interrupt();
        try {
            if (t != Thread.currentThread())
                t.join(STOP_TIMEOUT_MILLIS);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void run() {
        while (active() && !Thread.currentThread().isInterrupted()) {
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
     * The stopped and session flags are checked before each backend call, including after DNS.
     */
    void tick() {
        if (!active())
            return;
        final Function<Key, Statistics.PeerStats> snapshot = stats.get();
        final long now = clock.getAsLong();
        final List<Map.Entry<Key, PeerRotation>> pendingResolutions = new ArrayList<>();
        for (final Map.Entry<Key, PeerRotation> entry : peers.entrySet()) {
            if (!active())
                return;
            final Key key = entry.getKey();
            final PeerRotation peer = entry.getValue();
            final Statistics.PeerStats sample = snapshot.apply(key);
            if (sample == null)
                continue;
            final EndpointRotationPolicy policy = policy(key, peer);
            final InetAddress previous = policy.current();
            final boolean wasBackingOff = policy.backoffPending();
            final Decision decision = policy.onSample(sample.rxBytes(), sample.latestHandshakeEpochMillis(), now);
            if (!wasBackingOff && policy.backoffPending())
                Log.w(TAG, "rotation " + tunnelName + " peer=" + key.toBase64() + " full round failed; backing off");
            switch (decision.kind()) {
                case SWITCH -> {
                    if (!active())
                        return;
                    if (apply(peer, key, decision.address(), policy))
                        Log.i(TAG, "rotation " + tunnelName + " peer=" + key.toBase64() + ' ' + previous
                                + " -> " + decision.address() + " reason=" + reason(policy));
                }
                case RESOLVE -> pendingResolutions.add(entry);
                case WAIT -> { }
            }
        }
        for (final Map.Entry<Key, PeerRotation> entry : pendingResolutions) {
            if (!active())
                return;
            final EndpointRotationPolicy policy = policy(entry.getKey(), entry.getValue());
            final List<Inet4Address> addresses = resolve.apply(entry.getValue().endpoint());
            policy.onResolved(addresses, clock.getAsLong());
            Log.w(TAG, "rotation " + tunnelName + " peer=" + entry.getKey().toBase64() + " full round failed ("
                    + reason(policy) + "), resolved " + addresses.size() + " addresses");
        }
    }

    private boolean active() {
        return !stopped && sessionAlive.getAsBoolean();
    }

    private EndpointRotationPolicy policy(final Key key, final PeerRotation peer) {
        return policies.computeIfAbsent(key, ignored -> peer.policyFactory().get());
    }

    private static String reason(final EndpointRotationPolicy policy) {
        return policy.lastReason().name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    private boolean apply(final PeerRotation peer, final Key key, final InetAddress address,
                          final EndpointRotationPolicy policy) {
        final InetSocketAddress socketAddress = new InetSocketAddress(address, peer.endpoint().getPort());
        if (!setEndpoint.apply(key, socketAddress))
            Log.w(TAG, "rotation " + tunnelName + " peer=" + key.toBase64() + " setting endpoint "
                    + socketAddress + " failed, reason=" + reason(policy));
        else
            return true;
        return false;
    }
}

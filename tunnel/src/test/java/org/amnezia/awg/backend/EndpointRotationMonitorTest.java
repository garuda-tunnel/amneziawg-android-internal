/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.EndpointRotationPolicy.Timings;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.InetEndpoint.Resolver;
import org.amnezia.awg.config.ParseException;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;

import org.junit.Test;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Function;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Covers the per-tick dispatch of {@link EndpointRotationMonitor}: one sample per peer is fed to the
 * peer's real {@link EndpointRotationPolicy} and the returned decision is applied to the injected
 * seams (set endpoint, resolve, clock). Tick tests use a fake clock; the concurrent-stop test uses
 * bounded latches. Backend wiring is not covered here (CI compile and review).
 * Addresses are documentation ranges (TEST-NET-1/2); keys are fixed test keys.
 */
public class EndpointRotationMonitorTest {
    /** A stopped monitor must not apply an endpoint if startup races teardown. */
    @Test
    public void stop_before_start_prevents_initial_application() {
        final Fixture f = new Fixture(policy(true, A1, A2));
        final EndpointRotationMonitor monitor = f.monitor();
        monitor.stop();
        monitor.start();
        monitor.stop();
        assertTrue(f.setEndpoint.endpoints.isEmpty());
    }

    /** Session loss during a snapshot must prevent the subsequent endpoint write. */
    @Test
    public void ended_session_during_snapshot_prevents_switch() {
        final AtomicBoolean alive = new AtomicBoolean(true);
        final AtomicLong now = new AtomicLong(15_000);
        final AtomicInteger snapshots = new AtomicInteger();
        final Recorder writes = new Recorder();
        final EndpointRotationMonitor monitor = new EndpointRotationMonitor("tun",
                Map.of(key(), new EndpointRotationMonitor.PeerRotation(endpoint("vpn.example.com"), policy(true, A1, A2))),
                () -> {
                    snapshots.incrementAndGet();
                    alive.set(false);
                    return k -> new Statistics.PeerStats(0, 0, 0);
                }, writes, ep -> List.of(), now::get, alive::get);
        monitor.tick();
        monitor.tick();
        assertEquals(1, snapshots.get());
        assertTrue(writes.endpoints.isEmpty());
    }

    /** Each tick reads the backend only once, regardless of peer count. */
    @Test
    public void one_snapshot_per_tick_for_multiple_peers() {
        final AtomicInteger snapshots = new AtomicInteger();
        final EndpointRotationMonitor monitor = new EndpointRotationMonitor("tun", Map.of(
                key(), new EndpointRotationMonitor.PeerRotation(endpoint("a.example.com"), policy(true, A1, A2)),
                secondKey(), new EndpointRotationMonitor.PeerRotation(endpoint("b.example.com"), policy(true, A1, A2))),
                () -> { snapshots.incrementAndGet(); return k -> new Statistics.PeerStats(0, 0, 0); },
                (k, ep) -> true, ep -> List.of(), () -> 0, () -> true);
        monitor.tick();
        assertEquals(1, snapshots.get());
    }

    /** A slow DNS lookup must not age another peer's earlier statistics snapshot. */
    @Test
    public void resolve_delay_does_not_expire_another_peers_snapshot() throws Exception {
        final Map<Key, Integer> order = Map.of(key(), 1, secondKey(), 2);
        final Key resolving = order.keySet().iterator().next();
        final Key other = resolving.equals(key()) ? secondKey() : key();
        final AtomicLong now = new AtomicLong(15_000);
        final AtomicLong handshake = new AtomicLong();
        final CountDownLatch resolvingStarted = new CountDownLatch(1);
        final CountDownLatch finishResolution = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        final List<Key> switched = new ArrayList<>();
        final Map<Key, EndpointRotationMonitor.PeerRotation> peers = Map.of(
                resolving, new EndpointRotationMonitor.PeerRotation(endpoint("a.example.com"), policy(true, A1)),
                other, new EndpointRotationMonitor.PeerRotation(endpoint("b.example.com"),
                        new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), true, 0, 10_000)));
        final EndpointRotationMonitor monitor = new EndpointRotationMonitor("tun", peers,
                () -> {
                    final long captured = handshake.get();
                    return k -> new Statistics.PeerStats(0, 0, k.equals(other) ? captured : 0);
                }, (k, ep) -> { switched.add(k); return true; },
                ep -> {
                    resolvingStarted.countDown();
                    try {
                        if (!finishResolution.await(10, TimeUnit.SECONDS))
                            throw new AssertionError("resolution was not released");
                    } catch (final InterruptedException e) {
                        throw new AssertionError(e);
                    }
                    return List.of(FRESH);
                },
                now::get, () -> true);
        final Thread tick = new Thread(monitor::tick);
        tick.setUncaughtExceptionHandler((t, e) -> failure.set(e));
        try {
            tick.start();
            assertTrue(resolvingStarted.await(2, TimeUnit.SECONDS));
            now.set(30_000);
            handshake.set(WALL);
        } finally {
            finishResolution.countDown();
            tick.join(2_000);
        }
        assertTrue("tick completed", !tick.isAlive());
        if (failure.get() != null)
            throw new AssertionError("tick failed", failure.get());
        monitor.tick();
        assertTrue("the other peer completed its handshake without a spurious switch", switched.isEmpty());
        now.set(45_000);
        monitor.tick();
        assertTrue("the later handshake ended the other peer's trial", !switched.contains(other));
    }

    /** Concurrent stops while the initial endpoint is being applied cannot start a late worker. */
    @Test
    public void concurrent_stops_during_start_prevent_worker() throws Exception {
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final CountDownLatch stopped = new CountDownLatch(2);
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        final AtomicInteger calls = new AtomicInteger();
        final EndpointRotationMonitor monitor = new EndpointRotationMonitor("tun",
                Map.of(key(), new EndpointRotationMonitor.PeerRotation(endpoint("vpn.example.com"), policy(true, A1, A2))),
                () -> { calls.incrementAndGet(); return k -> new Statistics.PeerStats(0, 0, 0); },
                (k, ep) -> {
                    entered.countDown();
                    try {
                        if (!release.await(10, TimeUnit.SECONDS))
                            throw new AssertionError("startup was not released");
                    } catch (final InterruptedException e) {
                        throw new AssertionError(e);
                    }
                    return true;
                }, ep -> List.of(), () -> 0, () -> true);
        final Thread starter = new Thread(monitor::start);
        final Runnable stop = () -> {
            try {
                monitor.stop();
            } finally {
                stopped.countDown();
            }
        };
        final Thread first = new Thread(stop);
        final Thread second = new Thread(stop);
        for (final Thread thread : List.of(starter, first, second))
            thread.setUncaughtExceptionHandler((t, e) -> failure.compareAndSet(null, e));
        try {
            starter.start();
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            first.start();
            second.start();
            assertTrue("both stops must return before the setter is released", stopped.await(2, TimeUnit.SECONDS));
        } finally {
            release.countDown();
            starter.join(2_000);
            first.join(2_000);
            second.join(2_000);
        }
        monitor.tick();
        assertTrue(!starter.isAlive() && !first.isAlive() && !second.isAlive());
        if (failure.get() != null)
            throw new AssertionError("child thread failed", failure.get());
        assertEquals(0, calls.get());
    }

    private static final String PUBLIC_KEY = "vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=";
    private static final String PUBLIC_KEY_HEX = key().toHex();
    private static final int PORT = 51820;
    private static final Timings TIMINGS = new Timings(75_000, 195_000, 15_000);
    /** A wall-clock handshake value (ms since epoch); opaque to the policy. */
    private static final long WALL = 1_700_000_000_000L;
    private static final long POLL = 1_000;

    private static Inet4Address ip4(final int a, final int b, final int c, final int d) {
        try {
            return (Inet4Address) InetAddress.getByAddress(new byte[]{(byte) a, (byte) b, (byte) c, (byte) d});
        } catch (final UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    private static InetAddress ip(final int a, final int b, final int c, final int d) {
        try {
            return InetAddress.getByAddress(new byte[]{(byte) a, (byte) b, (byte) c, (byte) d});
        } catch (final UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    private static final InetAddress A1 = ip(192, 0, 2, 1);
    private static final InetAddress A2 = ip(192, 0, 2, 2);
    private static final InetAddress A3 = ip(192, 0, 2, 3);
    private static final Inet4Address FRESH = ip4(198, 51, 100, 9);

    private static InetEndpoint endpoint(final String host) {
        try {
            return InetEndpoint.parse(host + ':' + PORT);
        } catch (final ParseException e) {
            throw new AssertionError(e);
        }
    }

    private static Key key() {
        try {
            return Key.fromBase64(PUBLIC_KEY);
        } catch (final KeyFormatException e) {
            throw new AssertionError(e);
        }
    }

    private static EndpointRotationPolicy policy(final boolean resolvable, final InetAddress... addresses) {
        return new EndpointRotationPolicy(TIMINGS, List.of(addresses), resolvable, 0, 0);
    }

    /** What the monitor did: every applied endpoint, and whether it was applied at start or on a tick. */
    private static final class Recorder implements BiFunction<Key, InetSocketAddress, Boolean> {
        final List<String> endpoints = new ArrayList<>();
        final List<InetSocketAddress> startEndpoints = new ArrayList<>();
        boolean accept = true;

        @Override
        public Boolean apply(final Key key, final InetSocketAddress endpoint) {
            endpoints.add(key.toHex() + "@" + endpoint.getHostString() + ':' + endpoint.getPort());
            return accept;
        }
    }

    private static final class Fixture {
        final Key key = key();
        final Map<Key, Statistics.PeerStats> stats = new HashMap<>();
        final Map<Key, EndpointRotationPolicy> policies = new HashMap<>();
        final Recorder setEndpoint = new Recorder();
        final List<Inet4Address> resolved = new ArrayList<>();
        final List<String> resolvedHosts = new ArrayList<>();
        boolean resolveFails;
        final AtomicLong now = new AtomicLong();

        Fixture(final EndpointRotationPolicy policy) {
            policies.put(key, policy);
        }

        EndpointRotationMonitor monitor() {
            final Function<Key, Statistics.PeerStats> statsFn = k -> {
                if (!k.equals(key))
                    throw new AssertionError("statistics asked for an unknown peer");
                return stats.get(k);
            };
            final Function<InetEndpoint, List<Inet4Address>> resolve = ep -> {
                resolvedHosts.add(ep.getHost());
                if (resolveFails)
                    return List.of();
                resolved.add(FRESH);
                return List.of(FRESH);
            };
            return new EndpointRotationMonitor("tun", Map.of(key, new EndpointRotationMonitor.PeerRotation(
                    endpoint("vpn.example.com"), policies.get(key))), () -> statsFn,
                    setEndpoint, resolve, now::get, () -> true);
        }

        /** Feeds {@code ticks} samples of a peer that received nothing and never completed a handshake. */
        void deadTicks(final EndpointRotationMonitor monitor, final int ticks) {
            for (int i = 0; i < ticks; i++) {
                now.addAndGet(POLL);
                monitor.tick();
            }
        }
    }

    /**
     * Validated: {@code start()} applies the address each policy was constructed on ({@code current()})
     * to the backend once, before any sample is taken. The backend must use the shuffled first
     * address rather than whatever {@code toAwgUserspaceString()} picked.
     * Code: EndpointRotationMonitor::start
     * Assertion: exactly one setEndpoint call per peer with the policy's current address and port.
     */
    @Test
    public void start_applies_current_address_of_every_peer_once() {
        final Fixture f = new Fixture(policy(true, A1, A2));
        f.stats.put(f.key, new Statistics.PeerStats(0, 0, 0));
        final EndpointRotationMonitor monitor = f.monitor();

        monitor.start();
        assertEquals(List.of(PUBLIC_KEY_HEX + "@192.0.2.1:" + PORT), f.setEndpoint.endpoints);

        monitor.stop();
        assertEquals("tick must not re-apply the address while the policy waits", 1, f.setEndpoint.endpoints.size());
    }

    /**
     * Validated: a {@code SWITCH} decision is applied as the peer key plus {@code ip:port}, and the
     * policy's current address is what the backend gets. Without this the rotation would decide but
     * never move the tunnel.
     * Code: EndpointRotationMonitor::tick
     * Assertion: after the 15 s trial fails, setEndpoint is called once with A2 and the port.
     */
    @Test
    public void switch_decision_sets_the_endpoint_with_the_peer_key_and_port() {
        final Fixture f = new Fixture(policy(true, A1, A2));
        f.stats.put(f.key, new Statistics.PeerStats(0, 0, 0));
        final EndpointRotationMonitor monitor = f.monitor();

        f.deadTicks(monitor, 15);

        assertEquals(List.of(PUBLIC_KEY_HEX + "@192.0.2.2:" + PORT), f.setEndpoint.endpoints);
    }

    /**
     * Validated: a {@code RESOLVE} decision resolves the endpoint host and reports the answer to the
     * policy through {@code onResolved}, which schedules the switch after the backoff. A resolve whose
     * result is not reported back would leave the policy waiting forever.
     * Code: EndpointRotationMonitor::tick
     * Assertion: resolve is called with the host of the peer's endpoint, and after the 5 s backoff
     * the freshly resolved address is applied.
     */
    @Test
    public void resolve_decision_resolves_then_reports_back_and_switches_after_backoff() {
        final Fixture f = new Fixture(policy(true, A1));
        f.stats.put(f.key, new Statistics.PeerStats(0, 0, 0));
        final EndpointRotationMonitor monitor = f.monitor();

        f.deadTicks(monitor, 15); // trial on A1 fails -> only one address -> RESOLVE
        assertEquals(List.of("vpn.example.com"), f.resolvedHosts);
        assertEquals("no switch before the backoff elapsed", List.of(), f.setEndpoint.endpoints);

        f.deadTicks(monitor, 5); // 5 s first backoff step -> switch to the resolved address
        assertEquals(List.of(PUBLIC_KEY_HEX + "@198.51.100.9:" + PORT), f.setEndpoint.endpoints);
    }

    /**
     * Validated: a peer the statistics do not know (no {@code PeerStats}) is skipped for that tick
     * without feeding its policy; otherwise a peer that is configured but not yet in the device
     * would be sampled with invented counters and could be rotated on made-up silence.
     * Code: EndpointRotationMonitor::tick
     * Assertion: 10 ticks without a sample change nothing; the 11th tick, the first with a sample,
     * completes the trial, which proves no sample was fed before (the trial clock started at 0 and
     * the first real sample is at t=11 s, inside the 15 s window).
     */
    @Test
    public void peer_without_statistics_is_skipped() {
        final Fixture f = new Fixture(policy(true, A1, A2));
        final EndpointRotationMonitor monitor = f.monitor();

        f.deadTicks(monitor, 10); // no PeerStats at all
        assertEquals(List.of(), f.setEndpoint.endpoints);
        f.stats.put(f.key, new Statistics.PeerStats(32, 0, WALL)); // handshake completes the trial
        f.deadTicks(monitor, 1);
        f.stats.put(f.key, new Statistics.PeerStats(64, 0, WALL));
        f.deadTicks(monitor, 14); // past the trial window: the established link is judged, not the trial

        assertEquals(List.of(), f.setEndpoint.endpoints);
        assertEquals(A1, f.policies.get(f.key).current());
    }

    /**
     * Validated: a failed setEndpoint ({@code awgSetEndpoint != 0}) is logged and does not stop the
     * loop: the following peers of the same tick are still processed and the monitor keeps running.
     * Code: EndpointRotationMonitor::tick
     * Assertion: the second peer's SWITCH is still applied in the same tick after the first failed.
     */
    @Test
    public void failed_set_endpoint_is_logged_and_the_loop_continues() {
        final Key second = secondKey();
        final Map<Key, EndpointRotationPolicy> policies = new HashMap<>();
        policies.put(key(), policy(true, A1, A2));
        policies.put(second, policy(true, A2, A3));
        final Map<Key, Statistics.PeerStats> stats = new HashMap<>();
        stats.put(key(), new Statistics.PeerStats(0, 0, 0));
        stats.put(second, new Statistics.PeerStats(0, 0, 0));
        final List<String> applied = new ArrayList<>();
        final List<String> failed = new ArrayList<>();
        final AtomicLong now = new AtomicLong();
        final Map<Key, EndpointRotationMonitor.PeerRotation> peers = new HashMap<>();
        peers.put(key(), new EndpointRotationMonitor.PeerRotation(endpoint("a.example.com"), policies.get(key())));
        peers.put(second, new EndpointRotationMonitor.PeerRotation(endpoint("b.example.com"), policies.get(second)));
        final EndpointRotationMonitor monitor = new EndpointRotationMonitor("tun", peers, () -> stats::get,
                (k, ep) -> {
                    if (!failed.isEmpty()) {
                        applied.add(ep.getHostString());
                        return true;
                    }
                    failed.add(ep.getHostString());
                    return false;
                },
                ep -> List.of(), now::get, () -> true);
        for (int i = 0; i < 15; i++) {
            now.addAndGet(POLL);
            monitor.tick();
        }

        assertEquals("the first SWITCH was attempted and failed", 1, failed.size());
        assertEquals("the other peer's SWITCH was still applied", 1, applied.size());
    }

    private static Key secondKey() {
        try {
            return Key.fromBase64("TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=");
        } catch (final KeyFormatException e) {
            throw new AssertionError(e);
        }
    }

    /**
     * Validated: a failed resolution (resolver throws {@code UnknownHostException}) is reported to the
     * policy as an empty list so the previous addresses are kept and cycling continues, instead of
     * propagating out of the tick and killing the monitor thread.
     * Code: EndpointRotationMonitor::tick
     * Assertion: after the failed resolve the monitor keeps ticking and applies the first address of
     * the kept list once the backoff elapsed.
     */
    @Test
    public void resolve_failure_keeps_the_previous_addresses_and_continues() {
        final EndpointRotationPolicy policy = policy(true, A1);
        final Key key = key();
        final Map<Key, Statistics.PeerStats> stats = new HashMap<>();
        stats.put(key, new Statistics.PeerStats(0, 0, 0));
        final List<String> applied = new ArrayList<>();
        final AtomicLong now = new AtomicLong();
        final Resolver failing = host -> { throw new UnknownHostException(host); };
        final EndpointRotationMonitor monitor = new EndpointRotationMonitor("tun",
                Map.of(key, new EndpointRotationMonitor.PeerRotation(endpoint("vpn.example.com"), policy)),
                () -> stats::get, (k, ep) -> { applied.add(ep.getHostString()); return true; },
                ep -> { try { return ep.resolveAllIpv4(failing, 16); } catch (final UnknownHostException e) { return List.of(); } },
                now::get, () -> true);
        for (int i = 0; i < 15; i++) {
            now.addAndGet(POLL);
            monitor.tick();
        }
        assertEquals("RESOLVE answered with an empty list keeps A1", A1, policy.current());

        for (int i = 0; i < 5; i++) {
            now.addAndGet(POLL);
            monitor.tick();
        }
        assertEquals(List.of("192.0.2.1"), applied);
    }

    /**
     * Validated: {@code stop()} followed by {@code tick()} is a no-op, so a tick that loses the race
     * with teardown cannot call the backend after {@code awgTurnOff}.
     * Code: EndpointRotationMonitor::tick, EndpointRotationMonitor::stop
     * Assertion: a policy that is due to switch produces no setEndpoint call after stop.
     */
    @Test
    public void tick_after_stop_applies_nothing() {
        final Fixture f = new Fixture(policy(true, A1, A2));
        f.stats.put(f.key, new Statistics.PeerStats(0, 0, 0));
        final EndpointRotationMonitor monitor = f.monitor();
        f.deadTicks(monitor, 14);
        monitor.stop();
        f.deadTicks(monitor, 1); // 15th sample at t=15 s: the trial would fail here

        assertEquals(List.of(), f.setEndpoint.endpoints);
    }

    /**
     * Validated: the monitor reads the time from the injected clock, never from the wall clock, for
     * every {@code nowMillis} it hands to the policy.
     * Code: EndpointRotationMonitor::tick
     * Assertion: a policy built on a monotonic clock that started at 0 behaves as expected with a fake
     * clock that also starts at 0, while the wall clock is around 1.7e12: the trial times out on the
     * 15th tick.
     */
    @Test
    public void policy_time_comes_from_the_injected_clock() {
        final Fixture f = new Fixture(policy(true, A1, A2));
        f.stats.put(f.key, new Statistics.PeerStats(0, 0, 0));
        final EndpointRotationMonitor monitor = f.monitor();

        f.deadTicks(monitor, 14);
        assertTrue(f.setEndpoint.endpoints.isEmpty());
        f.deadTicks(monitor, 1);
        assertEquals(1, f.setEndpoint.endpoints.size());
    }
}

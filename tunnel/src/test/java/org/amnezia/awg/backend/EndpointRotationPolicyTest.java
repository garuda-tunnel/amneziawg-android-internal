/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.EndpointRotationPolicy.Decision;
import org.amnezia.awg.backend.EndpointRotationPolicy.Kind;
import org.amnezia.awg.backend.EndpointRotationPolicy.Reason;
import org.amnezia.awg.backend.EndpointRotationPolicy.Timings;
import org.amnezia.awg.config.BadConfigException;
import org.amnezia.awg.config.Interface;
import org.amnezia.awg.config.Peer;

import org.junit.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

/**
 * Covers the rotation state machine over simulated time (1 s polls, default timings, K = 25 s:
 * dead 75 s, trial 15 s, handshake max age 195 s). Does not cover the backend wiring.
 */
public class EndpointRotationPolicyTest {
    private static final String PRIVATE_KEY = "TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=";
    private static final String PUBLIC_KEY = "vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=";
    private static final Timings TIMINGS = new Timings(75_000, 195_000, 15_000);
    private static final InetAddress A1 = ip(192, 0, 2, 1);
    private static final InetAddress A2 = ip(192, 0, 2, 2);
    private static final InetAddress RESOLVED = ip(198, 51, 100, 7);
    private static final Decision WAIT = new Decision(Kind.WAIT, null);
    private static final Decision RESOLVE = new Decision(Kind.RESOLVE, null);
    private static final long POLL = 1_000;

    private static InetAddress ip(final int a, final int b, final int c, final int d) {
        try {
            return InetAddress.getByAddress(new byte[]{(byte) a, (byte) b, (byte) c, (byte) d});
        } catch (final UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    private static Decision switchTo(final InetAddress address) {
        return new Decision(Kind.SWITCH, address);
    }

    private static Timings timings(final String keepalive, final String rekeyTimeout, final String rekeyAfterTime)
            throws BadConfigException {
        final Interface.Builder iface = new Interface.Builder().parsePrivateKey(PRIVATE_KEY);
        if (rekeyTimeout != null)
            iface.setRekeyTimeout(rekeyTimeout);
        if (rekeyAfterTime != null)
            iface.setRekeyAfterTime(rekeyAfterTime);
        final Peer peer = new Peer.Builder().parsePublicKey(PUBLIC_KEY).setPersistentKeepalive(keepalive).build();
        return Timings.from(iface.build(), peer);
    }

    private static EndpointRotationPolicy policy(final boolean resolvable, final InetAddress... addresses) {
        return new EndpointRotationPolicy(TIMINGS, List.of(addresses), resolvable, 0, 0);
    }

    /** Time of the first non-WAIT answer to constant-counter, no-handshake samples taken every second from {@code fromMillis}. */
    private static long decisionTime(final EndpointRotationPolicy policy, final long rx, final long fromMillis) {
        for (long t = fromMillis; t < fromMillis + 1_000_000; t += POLL) {
            if (policy.onSample(rx, 0, t).kind() != Kind.WAIT)
                return t;
        }
        throw new AssertionError("no decision within 1000 s");
    }

    @Test
    public void timings_from_single_keepalive() throws BadConfigException {
        assertEquals(new Timings(75_000, 195_000, 15_000), timings("25", null, null));
    }

    @Test
    public void timings_from_keepalive_range_and_overrides() throws BadConfigException {
        assertEquals(new Timings(75_000, 175_000, 12_000), timings("15-25", "3-4", "100"));
    }

    @Test
    public void timings_without_keepalive_are_rejected() throws BadConfigException {
        final Peer peer = new Peer.Builder().parsePublicKey(PUBLIC_KEY).build();
        final Interface iface = new Interface.Builder().parsePrivateKey(PRIVATE_KEY).build();
        assertThrows(IllegalArgumentException.class, () -> Timings.from(iface, peer));
    }

    @Test
    public void constructor_rejects_empty_address_list() {
        assertThrows(IllegalArgumentException.class,
                () -> new EndpointRotationPolicy(TIMINGS, List.<InetAddress>of(), true, 0, 0));
    }

    @Test
    public void healthy_flow_never_switches() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        long rx = 0;
        long handshake = 0;
        for (long t = POLL; t <= 600_000; t += POLL) {
            if (t == 1_000 || (t - 1_000) % 25_000 == 0)
                rx += 32; // handshake response at 1 s, then keepalives
            if (t == 1_000 || (t - 1_000) % 120_000 == 0)
                handshake = t;
            assertEquals("at t=" + t, WAIT, policy.onSample(rx, handshake, t));
        }
        assertEquals(A1, policy.current());
    }

    @Test
    public void rx_silence_switches_after_3k() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onSample(32, 1_000, 1_000)); // trial succeeds
        for (long t = 2_000; t < 76_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(32, 1_000, t));
        assertEquals(switchTo(A2), policy.onSample(32, 1_000, 76_000));
        assertEquals(A2, policy.current());
        assertEquals(Reason.RX_SILENCE, policy.lastReason());
    }

    @Test
    public void stale_handshake_switches_while_rx_grows() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        long rx = 0;
        for (long t = POLL; t < 196_000; t += POLL) {
            if (t == 1_000 || (t - 1_000) % 25_000 == 0)
                rx += 32;
            assertEquals("at t=" + t, WAIT, policy.onSample(rx, 1_000, t));
        }
        assertEquals(switchTo(A2), policy.onSample(rx, 1_000, 196_000));
        assertEquals(Reason.HANDSHAKE_AGE, policy.lastReason());
    }

    @Test
    public void failed_trial_moves_on_after_trial_window() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        for (long t = POLL; t < 15_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(0, 0, t));
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(Reason.TRIAL, policy.lastReason());
    }

    @Test
    public void second_trial_window_runs_from_the_switch() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(WAIT, policy.onSample(0, 0, 29_999));
        assertEquals(RESOLVE, policy.onSample(0, 0, 30_000));
    }

    @Test
    public void rx_growth_on_the_sample_that_ends_the_trial_window_keeps_the_address() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onSample(32, 15_000, 15_000));
        assertEquals(A1, policy.current());
    }

    @Test
    public void trial_succeeds_only_after_new_handshake() {
        final long start = 100_000;
        final long oldHandshake = 50_000;
        final EndpointRotationPolicy policy = new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), true, 0, start);
        long rx = 0;
        for (long t = start + POLL; t <= start + 60_000; t += POLL) {
            if (t == start + 1_000 || (t - start - 1_000) % 25_000 == 0)
                rx += 32;
            // The handshake completes at start + 2 s; the address stays through and beyond the trial window.
            assertEquals("at t=" + t, WAIT, policy.onSample(rx, t >= start + 2_000 ? start + 2_000 : oldHandshake, t));
        }
        assertEquals(A1, policy.current());
    }

    @Test
    public void trial_fails_when_rx_grows_but_handshake_stays_old() {
        final long start = 100_000;
        final EndpointRotationPolicy policy = new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), true, 0, start);
        long rx = 0;
        for (long t = start + POLL; t < start + 15_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(rx += 32, 50_000, t));
        assertEquals(switchTo(A2), policy.onSample(rx += 32, 50_000, start + 15_000));
        assertEquals(Reason.TRIAL, policy.lastReason());
    }

    @Test
    public void one_way_block_does_not_cycle_fast() {
        // Server initiations move rx every second, but no handshake ever completes (old one from before the trial).
        final long start = 100_000;
        final long oldHandshake = 50_000;
        final EndpointRotationPolicy policy = new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), true, 0, start);
        long rx = 0;
        final List<Long> nonWaitTimes = new ArrayList<>();
        final List<Decision> nonWait = new ArrayList<>();
        for (long t = start + POLL; t <= start + 76_000; t += POLL) {
            Decision decision = policy.onSample(rx += 32, oldHandshake, t);
            if (decision.kind() == Kind.RESOLVE) {
                nonWaitTimes.add(t - start);
                nonWait.add(decision);
                decision = policy.onResolved(List.of(), t); // failed resolve keeps the list; always WAIT
            }
            if (decision.kind() != Kind.WAIT) {
                nonWaitTimes.add(t - start);
                nonWait.add(decision);
            }
        }
        // Round 1: A2 at 15 s, RESOLVE at 30 s, backoff 5 s, A1 at 35 s; round 2: A2 at 50 s, RESOLVE at 65 s,
        // backoff 10 s (not reset by rx growth), A1 at 75 s.
        assertEquals(List.of(15_000L, 30_000L, 35_000L, 50_000L, 65_000L, 75_000L), nonWaitTimes);
        assertEquals(List.of(switchTo(A2), RESOLVE, switchTo(A1), switchTo(A2), RESOLVE, switchTo(A1)), nonWait);
    }

    @Test
    public void full_round_requests_resolve_for_hostname() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(30_000, decisionTime(policy, 0, 16_000));
        for (long t = 31_000; t <= 200_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(0, 0, t));
    }

    @Test
    public void resolved_list_replaces_addresses_after_backoff() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(RESOLVE, policy.onSample(0, 0, 30_000));
        assertEquals(WAIT, policy.onResolved(List.of(RESOLVED), 30_000));
        for (long t = 31_000; t < 35_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(0, 0, t));
        assertEquals(switchTo(RESOLVED), policy.onSample(0, 0, 35_000));
        assertEquals(RESOLVED, policy.current());
        assertEquals(Reason.BACKOFF, policy.lastReason());
    }

    @Test
    public void failed_resolve_keeps_previous_list() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(RESOLVE, policy.onSample(0, 0, 30_000));
        assertEquals(WAIT, policy.onResolved(List.of(), 30_000));
        assertEquals(WAIT, policy.onSample(0, 0, 34_999));
        assertEquals(switchTo(A1), policy.onSample(0, 0, 35_000));
    }

    @Test
    public void samples_before_a_pending_switch_is_due_do_not_cancel_it() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(RESOLVE, policy.onSample(0, 0, 30_000));
        policy.onResolved(List.of(RESOLVED), 30_000);
        assertEquals(WAIT, policy.onSample(64, 31_000, 31_000)); // growth while backing off changes nothing
        assertEquals(WAIT, policy.onSample(64, 31_000, 34_999));
        assertEquals(switchTo(RESOLVED), policy.onSample(64, 31_000, 35_000));
        // The due sample's counter is the baseline: the trial runs the full window from here.
        assertEquals(WAIT, policy.onSample(64, 31_000, 49_999));
        assertEquals(RESOLVE, policy.onSample(64, 31_000, 50_000));
    }

    @Test
    public void unsolicited_resolution_result_is_ignored() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onResolved(List.of(RESOLVED), 1_000));
        assertEquals(A1, policy.current());
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
    }

    @Test
    public void backoff_doubles_up_to_60s_cap() {
        // One literal address: each round is one 15 s trial, then the backoff wait.
        final EndpointRotationPolicy policy = policy(false, A1);
        final List<Long> switchTimes = new ArrayList<>();
        long from = POLL;
        for (int round = 0; round < 6; round++) {
            final long t = decisionTime(policy, 0, from);
            switchTimes.add(t);
            from = t + POLL;
        }
        // trial fails at 15 s, +5 s; next trial fails at 35 s, +10 s; 60 s, +20 s; 95 s, +40 s; 150 s, +60 s; 225 s, +60 s
        assertEquals(List.of(20_000L, 45_000L, 80_000L, 135_000L, 210_000L, 285_000L), switchTimes);
    }

    @Test
    public void trial_success_resets_backoff() {
        final EndpointRotationPolicy policy = policy(false, A1);
        assertEquals(20_000, decisionTime(policy, 0, POLL));     // round 1 failed, waited 5 s
        assertEquals(45_000, decisionTime(policy, 0, 21_000));   // round 2 failed, waited 10 s
        assertEquals(WAIT, policy.onSample(32, 46_000, 46_000)); // trial succeeds, counter then freezes
        // Silence ends the link at 46 s + 75 s = 121 s; with the backoff reset the wait is 5 s (not 20 s).
        assertEquals(126_000, decisionTime(policy, 32, 47_000));
    }

    @Test
    public void literal_address_never_requests_resolve() {
        final EndpointRotationPolicy policy = policy(false, A1);
        for (long t = POLL; t <= 3_600_000; t += POLL) {
            final Decision decision = policy.onSample(0, 0, t);
            if (decision.kind() != Kind.WAIT)
                assertEquals("at t=" + t, switchTo(A1), decision);
        }
    }
}

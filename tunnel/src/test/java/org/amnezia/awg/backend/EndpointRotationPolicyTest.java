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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Covers the rotation state machine over simulated time (1 s polls, fixed test timings, K = 25 s:
 * dead 75 s, trial 15 s, handshake max age 195 s). Time is simulated: {@code nowMillis} is the
 * monotonic clock (starts at 0 unless stated), {@code latestHandshakeEpochMillis} is the opaque
 * wall-clock value amneziawg-go reports (chosen freely per scenario). Does not cover the backend wiring.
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
    /** A wall-clock handshake value (ms since epoch) when the scenario does not care about the wall clock. */
    private static final long WALL = 1_700_000_000_000L;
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

    /**
     * Time of the first non-WAIT answer to constant-counter, handshake-less samples taken every second
     * from {@code fromMillis}.
     */
    private static long decisionTime(final EndpointRotationPolicy policy, final long rx, final long fromMillis) {
        for (long t = fromMillis; t < fromMillis + 1_000_000; t += POLL) {
            if (policy.onSample(rx, 0, t).kind() != Kind.WAIT)
                return t;
        }
        throw new AssertionError("no decision within 1000 s");
    }

    @Test
    public void timings_from_single_keepalive() throws BadConfigException {
        assertEquals(new Timings(75_000, 255_000, 15_000), timings("25", null, null));
    }

    @Test
    public void timings_from_keepalive_range_and_overrides() throws BadConfigException {
        assertEquals(new Timings(75_000, 255_000, 12_000), timings("15-25", "3-4", "100"));
    }

    /**
     * amneziawg-go treats an all-zero {@code RekeyTimeout} / {@code RekeyAfterTime} as unset; the policy
     * must agree, or it would poll in a tight loop (0 ms trials).
     */
    @Test
    public void timings_zero_override_means_default() throws BadConfigException {
        assertEquals(new Timings(75_000, 255_000, 15_000), timings("25", "0", "0"));
        assertEquals(new Timings(75_000, 255_000, 15_000), timings("25", "0-0", "0-0"));
        assertEquals(new Timings(75_000, 255_000, 12_000), timings("25", "4", "0"));
        assertEquals(new Timings(75_000, 255_000, 15_000), timings("25", "0", "4"));
    }

    /** The largest reject timeout bounds a healthy idle initiator's handshake age. */
    @Test
    public void timings_use_reject_after_time_upper_bound() throws BadConfigException {
        final Interface iface = new Interface.Builder().parsePrivateKey(PRIVATE_KEY)
                .setRekeyAfterTime("100").setRejectAfterTime("190-200").build();
        final Peer peer = new Peer.Builder().parsePublicKey(PUBLIC_KEY).setPersistentKeepalive("25").build();
        assertEquals(new Timings(75_000, 275_000, 15_000), Timings.from(iface, peer));
        final Interface zero = new Interface.Builder().parsePrivateKey(PRIVATE_KEY)
                .setRekeyAfterTime("200").setRejectAfterTime("0-0").build();
        assertEquals(new Timings(75_000, 275_000, 15_000), Timings.from(zero, peer));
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
                handshake = WALL + t; // re-handshake every 120 s: a new wall-clock value
            assertEquals("at t=" + t, WAIT, policy.onSample(rx, handshake, t));
        }
        assertEquals(A1, policy.current());
    }

    @Test
    public void rx_silence_switches_after_3k() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onSample(32, WALL, 1_000)); // trial succeeds
        for (long t = 2_000; t < 76_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(32, WALL, t));
        assertEquals(switchTo(A2), policy.onSample(32, WALL, 76_000));
        assertEquals(A2, policy.current());
        assertEquals(Reason.RX_SILENCE, policy.lastReason());
    }

    /**
     * A counter reset (device re-created) re-baselines rx but is not inbound traffic: the silence clock
     * keeps running from the last real growth (t=1 s).
     */
    @Test
    public void rx_decrease_rebaselines_but_is_not_inbound_traffic() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onSample(32, WALL, 1_000)); // trial succeeds
        assertEquals(WAIT, policy.onSample(32, WALL, 75_000));
        assertEquals(WAIT, policy.onSample(8, WALL, 76_000 - POLL)); // counter dropped at 75 s
        assertEquals(switchTo(A2), policy.onSample(8, WALL, 76_000));
        assertEquals(Reason.RX_SILENCE, policy.lastReason());
    }

    /**
     * One-way block that appeared after the address came up: rx keeps growing, but the handshake value
     * never changes again. The age is measured on the monotonic clock from the last observed change (t=1 s).
     */
    @Test
    public void stale_handshake_switches_while_rx_grows() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        long rx = 0;
        long handshake = 0;
        for (long t = POLL; t < 196_000; t += POLL) {
            if (t == 1_000 || (t - 1_000) % 25_000 == 0)
                rx += 32;
            if (t == 1_000)
                handshake = WALL; // wall-clock value, unrelated to the monotonic now
            assertEquals("at t=" + t, WAIT, policy.onSample(rx, handshake, t));
        }
        assertEquals(switchTo(A2), policy.onSample(rx, handshake, 196_000));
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

    /**
     * The trial window only bounds waiting. A handshake observed on a delayed poll (device doze) after
     * the deadline completed on a working address: it is a success, not a trial failure.
     */
    @Test
    public void delayed_poll_still_accepts_completed_handshake() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onSample(32, WALL, 16_000));
        assertEquals(A1, policy.current());
        // Backoff was reset by the success: the failed round that follows waits 5 s, not 10 s.
        assertEquals(switchTo(A2), policy.onSample(32, WALL, 91_000)); // rx silence at 16 + 75 s
        assertEquals(RESOLVE, policy.onSample(32, WALL, 106_000));
        assertEquals(WAIT, policy.onResolved(List.of(), 106_000));
        assertEquals(WAIT, policy.onSample(32, WALL, 110_999));
        assertEquals(switchTo(A1), policy.onSample(32, WALL, 111_000));
        assertEquals(Reason.BACKOFF, policy.lastReason());
    }

    @Test
    public void rx_growth_on_the_sample_that_ends_the_trial_window_keeps_the_address() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onSample(32, WALL, 15_000));
        assertEquals(A1, policy.current());
    }

    @Test
    public void trial_succeeds_only_after_new_handshake() {
        final long start = 100_000;
        final long oldHandshake = WALL;
        final EndpointRotationPolicy policy = new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), true, 0, start);
        long rx = 0;
        for (long t = start + POLL; t <= start + 60_000; t += POLL) {
            if (t == start + 1_000 || (t - start - 1_000) % 25_000 == 0)
                rx += 32;
            // The handshake value changes at start + 2 s; the address stays through and beyond the trial window.
            final long handshake = t >= start + 2_000 ? oldHandshake + 7_000 : oldHandshake;
            assertEquals("at t=" + t, WAIT, policy.onSample(rx, handshake, t));
        }
        assertEquals(A1, policy.current());
    }

    /**
     * One-way block from the start of A2's trial: rx grows every second (server initiations), but the
     * handshake value stays the one carried by the switching sample, so the trial fails at its deadline.
     */
    @Test
    public void trial_fails_when_rx_grows_but_handshake_stays_old() {
        final long start = 100_000;
        final EndpointRotationPolicy policy = new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), true, 0, start);
        long rx = 0;
        assertEquals(WAIT, policy.onSample(rx += 32, WALL, start + 1_000)); // A1 established
        for (long t = start + 2_000; t < start + 196_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(rx += 32, WALL, t));
        assertEquals(switchTo(A2), policy.onSample(rx += 32, WALL, start + 196_000)); // handshake age
        for (long t = start + 197_000; t < start + 211_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(rx += 32, WALL, t));
        assertEquals(RESOLVE, policy.onSample(rx += 32, WALL, start + 211_000));
        assertEquals(Reason.TRIAL, policy.lastReason());
    }

    /**
     * Regression: the handshake value is an opaque wall-clock timestamp, never compared with the
     * monotonic {@code now}. A pre-switch value must not complete the new address's trial even when
     * it is numerically greater than the trial start (on the old rule a wall clock ahead of the
     * monotonic one made every handshake "newer than trialStart"), and a wall-clock correction
     * between two handshakes (the newer handshake carrying the smaller timestamp) must not change
     * any decision: the handshake age runs on the monotonic clock from the observed change.
     */
    @Test
    public void handshake_value_is_opaque_to_the_monotonic_clock() {
        final long start = 100_000;
        final long future = WALL + 300_000_000_000L; // wall clock far ahead of the monotonic clock
        final EndpointRotationPolicy policy = new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), false, 0, start);
        long rx = 0;
        // 1. A1 established at +1 s with a timestamp far ahead of the monotonic clock; then the link goes one-way dead:
        //    rx grows, no new handshake. Dead at +196 s on the monotonic clock; the switching sample carries
        //    the old value.
        assertEquals(WAIT, policy.onSample(rx += 32, future, start + 1_000));
        for (long t = start + 2_000; t < start + 196_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(rx += 32, future, t));
        assertEquals(switchTo(A2), policy.onSample(rx += 32, future, start + 196_000));
        assertEquals(Reason.HANDSHAKE_AGE, policy.lastReason());
        // 2. That value, unchanged, is numerically greater than A2's trial start: the trial still fails at
        //    +211 s; the round wraps (not resolvable) with WAIT, the backoff is 5 s and lastReason is that
        //    of the last SWITCH.
        for (long t = start + 197_000; t < start + 211_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(rx += 32, future, t));
        assertEquals(WAIT, policy.onSample(rx += 32, future, start + 211_000));
        assertEquals(Reason.HANDSHAKE_AGE, policy.lastReason());
        assertEquals(switchTo(A1), policy.onSample(rx += 32, future, start + 216_000));
        assertEquals(Reason.BACKOFF, policy.lastReason());
        // 3. A handshake completes on A1 at +217 s with a timestamp from a corrected (behind) wall clock: smaller than
        //    the previous value, still just "the value changed".
        assertEquals(WAIT, policy.onSample(rx += 32, WALL, start + 217_000));
        // 4. Next handshake at +337 s with the large value again. The age restarts at +337 s on the monotonic clock.
        for (long t = start + 218_000; t <= start + 531_000; t += POLL) {
            final long handshake = t < start + 337_000 ? WALL : future;
            assertEquals("at t=" + t, WAIT, policy.onSample(rx += 32, handshake, t));
        }
        // 5. No further handshake: dead at +337 s + 195 s on the monotonic clock, whatever the wall clock says.
        assertEquals(switchTo(A2), policy.onSample(rx += 32, future, start + 532_000));
        assertEquals(Reason.HANDSHAKE_AGE, policy.lastReason());
    }

    /**
     * {@code 0} is "no handshake yet", never a handshake: after a real one, a device restart that
     * reports {@code 0} does not complete a trial.
     */
    @Test
    public void zero_handshake_value_never_completes_a_trial() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(WAIT, policy.onSample(32, WALL, 1_000)); // A1 established
        assertEquals(switchTo(A2), policy.onSample(32, WALL, 76_000)); // rx silence; baseline WALL
        assertEquals(WAIT, policy.onSample(0, 0, 77_000)); // device re-created: counters and handshake reset
        assertEquals(RESOLVE, policy.onSample(0, 0, 92_000)); // the trial on A2 ran its full window
        assertEquals(Reason.TRIAL, policy.lastReason());
    }

    /**
     * The backoff deadline is on the monotonic clock: a handshake value from any wall-clock instant
     * (before, after, or near the deadline) does not pull the pending switch forward or push it back.
     */
    @Test
    public void backoff_deadline_follows_monotonic_time() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(RESOLVE, policy.onSample(0, 0, 30_000));
        assertEquals(WAIT, policy.onResolved(List.of(RESOLVED), 30_000)); // due at 35 s on the monotonic clock
        assertEquals(WAIT, policy.onSample(0, WALL, 31_000)); // "future" wall-clock value
        assertEquals(WAIT, policy.onSample(0, WALL, 34_999));
        assertEquals(switchTo(RESOLVED), policy.onSample(0, WALL, 35_000));
        assertEquals(Reason.BACKOFF, policy.lastReason());
    }

    /**
     * One-way block (client to server): the link comes up, then only server initiations arrive. rx grows
     * every second, so only the handshake rules can act, and rx growth never resets the backoff.
     */
    @Test
    public void one_way_block_does_not_cycle_fast() {
        final long start = 100_000;
        final EndpointRotationPolicy policy = new EndpointRotationPolicy(TIMINGS, List.of(A1, A2), true, 0, start);
        long rx = 0;
        final List<Long> nonWaitTimes = new ArrayList<>();
        final List<Decision> nonWait = new ArrayList<>();
        for (long t = start + POLL; t <= start + 256_000; t += POLL) {
            // Handshake completes at +1 s; from then on rx grows every second and the handshake value never changes.
            Decision decision = policy.onSample(rx += 32, t >= start + 1_000 ? WALL : 0, t);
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
        // Established at +1 s, handshake age dead at +196 s -> A2; A2's trial fails at +211 s (rx growth is not a
        // success) -> RESOLVE; backoff 5 s -> A1 at +216 s; fails at +231 s -> A2; fails at +246 s -> RESOLVE;
        // backoff 10 s (not reset by the rx growth) -> A1 at +256 s.
        assertEquals(List.of(196_000L, 211_000L, 216_000L, 231_000L, 246_000L, 256_000L), nonWaitTimes);
        assertEquals(List.of(switchTo(A2), RESOLVE, switchTo(A1), switchTo(A2), RESOLVE, switchTo(A1)), nonWait);
    }

    @Test
    public void full_round_requests_resolve_for_hostname() {
        final EndpointRotationPolicy policy = policy(true, A1, A2);
        assertEquals(switchTo(A2), policy.onSample(0, 0, 15_000));
        assertEquals(WAIT, policy.onSample(0, 0, 29_999));
        assertEquals(RESOLVE, policy.onSample(0, 0, 30_000));
        assertEquals(Reason.TRIAL, policy.lastReason());
        for (long t = 31_000; t <= 200_000; t += POLL)
            assertEquals("at t=" + t, WAIT, policy.onSample(0, 0, t));
        assertEquals(Reason.TRIAL, policy.lastReason());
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
        assertEquals(WAIT, policy.onSample(64, WALL, 31_000)); // growth while backing off changes nothing
        assertEquals(WAIT, policy.onSample(64, WALL, 34_999));
        assertEquals(switchTo(RESOLVED), policy.onSample(64, WALL, 35_000));
        // The due sample's counter is the baseline: the trial runs the full window from here.
        assertEquals(WAIT, policy.onSample(64, WALL, 49_999));
        assertEquals(RESOLVE, policy.onSample(64, WALL, 50_000));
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
        assertEquals(WAIT, policy.onSample(32, WALL, 46_000)); // trial succeeds, counter then freezes
        // Silence ends the link at 46 s + 75 s = 121 s; with the backoff reset the wait is 5 s (not 20 s).
        assertEquals(126_000, decisionTime(policy, 32, 47_000));
    }

    /** A literal round signals backoff exactly while its next switch is pending. */
    @Test
    public void literal_backoff_is_observable_at_round_end() {
        final EndpointRotationPolicy policy = policy(false, A1);
        assertFalse(policy.backoffPending());
        assertEquals(WAIT, policy.onSample(0, 0, 15_000));
        assertTrue(policy.backoffPending());
        assertEquals(WAIT, policy.onSample(0, 0, 16_000));
        assertTrue(policy.backoffPending());
        assertEquals(switchTo(A1), policy.onSample(0, 0, 20_000));
        assertFalse(policy.backoffPending());
    }

    @Test
    public void literal_round_wrap_keeps_last_reason_until_the_switch() {
        final EndpointRotationPolicy policy = policy(false, A1);
        assertEquals(WAIT, policy.onSample(0, 0, 15_000)); // trial 1 fails: the wrap answers WAIT
        assertEquals(Reason.TRIAL, policy.lastReason()); // the constructor's initial value
        assertEquals(switchTo(A1), policy.onSample(0, 0, 20_000)); // 5 s backoff
        assertEquals(Reason.BACKOFF, policy.lastReason());
        assertEquals(WAIT, policy.onSample(0, 0, 35_000)); // trial 2 fails: the wrap answers WAIT
        assertEquals(Reason.BACKOFF, policy.lastReason()); // reason of the last SWITCH, not of the pending one
        assertEquals(switchTo(A1), policy.onSample(0, 0, 45_000)); // 10 s backoff
        assertEquals(Reason.BACKOFF, policy.lastReason());
    }

    @Test
    public void literal_address_never_requests_resolve() {
        // One address: each round is one failed 15 s trial, then the backoff wait 5, 10, 20 s; the same
        // address is switched to.
        final EndpointRotationPolicy policy = policy(false, A1);
        final List<Long> switchTimes = new ArrayList<>();
        final List<Decision> nonSwitch = new ArrayList<>();
        for (long t = POLL; t <= 225_000; t += POLL) {
            final Decision decision = policy.onSample(0, 0, t);
            if (decision.equals(WAIT))
                continue;
            if (decision.equals(switchTo(A1)))
                switchTimes.add(t);
            else
                nonSwitch.add(decision);
        }
        // Trial fails at 15 s (wrap, WAIT), +5 s -> 20; fails at 35, +10 -> 45; fails at 60, +20 -> 80;
        // fails at 95, +40 -> 135; fails at 150, +60 -> 210; fails at 225 (wrap).
        assertEquals(List.of(20_000L, 45_000L, 80_000L, 135_000L, 210_000L), switchTimes);
        assertEquals(List.of(), nonSwitch); // in particular never RESOLVE
        assertEquals(Reason.BACKOFF, policy.lastReason());
    }
}

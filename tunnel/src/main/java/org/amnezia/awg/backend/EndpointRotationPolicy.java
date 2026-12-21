/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.Attribute;
import org.amnezia.awg.config.Interface;
import org.amnezia.awg.config.Peer;
import org.amnezia.awg.util.NonNullForAll;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

import androidx.annotation.Nullable;

/**
 * Decision logic of endpoint rotation for one peer: given the peer's counters over time, it decides
 * when the peer must move to its next address. It is a pure state machine: no clock, no I/O, no
 * randomness, no Android types. The caller feeds it one sample per poll, applies the returned
 * {@link Decision} (sets the endpoint, re-resolves the host) and reports the resolution result back.
 * <p>
 * Thresholds ({@code K} = the peer's {@code PersistentKeepalive}, upper bound of a range;
 * {@code RekeyTimeout}, {@code RekeyAfterTime} and {@code RejectAfterTime} are the {@code [Interface]}
 * overrides, otherwise the amneziawg-go defaults of 5 s, 120 s and 180 s):
 * <ul>
 *   <li>{@link Timings#deadRxMillis()} = {@code 3 * K}: the server sends keepalives at least every
 *       {@code K} (a deployment requirement), so three missed intervals mean the inbound path is dead.</li>
 *   <li>{@link Timings#handshakeMaxAgeMillis()} = {@code max(RekeyAfterTime, RejectAfterTime) + 3 * K}:
 *       an idle initiator may re-handshake near {@code RejectAfterTime}; three keepalive intervals
 *       provide slack. Catches a one-way block (client to server) that appeared after the address came up:
 *       inbound server initiations still move {@code rx_bytes}, but no handshake completes. Measured
 *       on the monotonic clock from the later of the last observed handshake change and the start of
 *       the current address's trial.</li>
 *   <li>{@link Timings#trialMillis()} = {@code 3 * RekeyTimeout}: the time budget for a handshake to
 *       complete after a switch. Handshake initiations are best-effort and rate-limited by amneziawg-go
 *       to one per {@code RekeyTimeout}, so this is not a guarantee of three attempts; it bounds the
 *       waiting only: a handshake observed on a delayed poll after the deadline is still a success.</li>
 * </ul>
 * <p>
 * State model: the policy is in exactly one of four phases.
 * <ol>
 *   <li><b>trial</b>: a new address was just applied; waiting for the handshake value to change,
 *       which infers success: a late response to the previous address also counts (the endpoint
 *       stays on the new address; libwg-go disables roaming on Android). That ends the trial successfully and resets
 *       the backoff; {@code trialMillis} without it moves on. {@code rx_bytes} growth alone does not
 *       end a trial: under a one-way block the server's initiations still move it.</li>
 *   <li><b>established</b>: the address works; the two link-dead rules are evaluated.</li>
 *   <li><b>resolving</b>: the list is exhausted and the host is resolvable; waiting for
 *       {@link #onResolved}. Samples answer {@link Kind#WAIT}.</li>
 *   <li><b>backing off</b>: a switch to the first address is scheduled after the current backoff step
 *       (5, 10, 20, 40, 60, 60, ... s). Samples answer {@link Kind#WAIT} until it falls due.</li>
 * </ol>
 * <p>
 * Clocks: every {@code nowMillis} (constructor, {@link #onSample}, {@link #onResolved}) is a
 * monotonic clock such as {@code SystemClock.elapsedRealtime()}; all durations and deadlines (trial
 * window, rx silence, handshake age, backoff) are measured on it, so wall-clock corrections cannot
 * stall or fake a decision. {@code latestHandshakeEpochMillis} is the wall-clock handshake time
 * amneziawg-go reports; it is opaque to the policy: never subtracted from or compared with
 * {@code nowMillis}. The policy only detects that its value changed and timestamps that observation
 * on the monotonic clock. A value of {@code 0} (no handshake yet) is a baseline, not a handshake.
 * <p>
 * Specification: {@code docs/superpowers/specs/2026-12-19-endpoint-rotation-design.md}
 * (sections "Definitions" and "Behaviour").
 */
@NonNullForAll
public final class EndpointRotationPolicy {
    private static final long[] BACKOFF_MILLIS = {5_000, 10_000, 20_000, 40_000, 60_000};
    private static final long DEFAULT_REKEY_TIMEOUT_SECONDS = 5;
    private static final long DEFAULT_REKEY_AFTER_TIME_SECONDS = 120;
    private static final long DEFAULT_REJECT_AFTER_TIME_SECONDS = 180;
    private static final long KEEPALIVE_INTERVALS = 3;
    private static final long REKEY_ATTEMPTS = 3;

    /**
     * Link-liveness thresholds in milliseconds, derived once from the configuration.
     *
     * @param deadRxMillis          {@code rx_bytes} unchanged for this long means the link is dead
     * @param handshakeMaxAgeMillis no handshake completed for this long means the link is dead
     * @param trialMillis           time budget for a handshake to complete on a new address
     */
    public record Timings(long deadRxMillis, long handshakeMaxAgeMillis, long trialMillis) {
        /**
         * Derives the thresholds for one peer. The configuration must already be validated by
         * {@code Config.Builder.build()}; this method does not re-validate beyond what it needs.
         * A {@code RekeyTimeout}, {@code RekeyAfterTime} or {@code RejectAfterTime} override whose upper
         * bound is {@code 0}
         * ({@code "0"}, {@code "0-0"}) means "unset", as in amneziawg-go: the default applies.
         *
         * @param iface the interface section (source of the timing overrides)
         * @param peer  the peer (source of {@code PersistentKeepalive}, must be present and non-zero)
         * @return the thresholds
         * @throws IllegalArgumentException if the peer has no non-zero {@code PersistentKeepalive}
         */
        public static Timings from(final Interface iface, final Peer peer) {
            final long keepalive = peer.getPersistentKeepalive()
                    .map(Attribute::parseUintRangeUpperBound)
                    .orElse(0L);
            if (keepalive <= 0)
                throw new IllegalArgumentException("Endpoint rotation requires a non-zero PersistentKeepalive");
            final long rekeyTimeout = overrideOrDefault(iface.getRekeyTimeout(), DEFAULT_REKEY_TIMEOUT_SECONDS);
            final long rekeyAfterTime = overrideOrDefault(iface.getRekeyAfterTime(), DEFAULT_REKEY_AFTER_TIME_SECONDS);
            final long rejectAfterTime = overrideOrDefault(iface.getRejectAfterTime(), DEFAULT_REJECT_AFTER_TIME_SECONDS);
            return new Timings(
                    KEEPALIVE_INTERVALS * keepalive * 1000,
                    (Math.max(rekeyAfterTime, rejectAfterTime) + KEEPALIVE_INTERVALS * keepalive) * 1000,
                    REKEY_ATTEMPTS * rekeyTimeout * 1000);
        }

        private static long overrideOrDefault(final Optional<String> override, final long defaultSeconds) {
            final long seconds = override.map(Attribute::parseUintRangeUpperBound).orElse(0L);
            return seconds > 0 ? seconds : defaultSeconds;
        }
    }

    /** What the caller must do after a sample or a resolution result. */
    public enum Kind {
        /** Nothing. */
        WAIT,
        /** Apply {@link Decision#address()} as the peer's endpoint and send a handshake initiation. */
        SWITCH,
        /** Resolve the host again (underlying network) and report via {@link #onResolved}. */
        RESOLVE
    }

    /**
     * Why the last non-{@link Kind#WAIT} decision was made, for logging.
     */
    public enum Reason {
        /** No handshake completed on the previous address within the trial window. */
        TRIAL,
        /** {@code rx_bytes} stayed unchanged for {@link Timings#deadRxMillis()}. */
        RX_SILENCE,
        /** The latest handshake is older than {@link Timings#handshakeMaxAgeMillis()}. */
        HANDSHAKE_AGE,
        /** The backoff after a full round of addresses elapsed. */
        BACKOFF
    }

    /**
     * A decision for the caller.
     *
     * @param kind    the action
     * @param address the endpoint to apply for {@link Kind#SWITCH}; {@code null} for the other kinds
     */
    public record Decision(Kind kind, @Nullable InetAddress address) { }

    private static final Decision WAIT = new Decision(Kind.WAIT, null);
    private static final Decision RESOLVE = new Decision(Kind.RESOLVE, null);

    private final Timings timings;
    private final boolean resolvable;

    private List<InetAddress> addresses;
    /** Position in {@link #addresses} of the address in use, or of the next one to apply while backing off. */
    private int index;
    private InetAddress current;
    private Reason lastReason = Reason.TRIAL;

    private long lastRxBytes;
    private long lastRxGrowthMillis;

    private boolean trialRunning;
    /** Start of the current address's trial; kept after the trial ends (handshake-age baseline). */
    private long trialStartMillis;

    /** Last handshake value observed; during a trial a different non-zero value on a sample completes it. */
    private long lastHandshakeValue;
    /** Monotonic time of the sample on which the handshake value was last observed changing. */
    private long lastHandshakeChangeMillis;

    private boolean resolving;
    private boolean switchPending;
    private long switchNotBeforeMillis;
    /** Index into {@link #BACKOFF_MILLIS} of the next wait; reset by a successful trial. */
    private int backoffStep;

    /**
     * Starts on the first address with a trial running from {@code nowMillis}; the caller has applied
     * that address as the endpoint. The handshake value at this point is not known, so the first
     * trial completes on the first sample with any non-zero {@code latestHandshakeEpochMillis}.
     *
     * @param timings    thresholds, see {@link Timings#from}
     * @param addresses  the addresses to cycle through, already shuffled by the caller; never empty
     * @param resolvable whether the host can be resolved again (a hostname); {@code false} for a literal address
     * @param rxBytes    the peer's current {@code rx_bytes}, the baseline of the first trial
     * @param nowMillis  the current monotonic time
     * @throws IllegalArgumentException if {@code addresses} is empty
     */
    public EndpointRotationPolicy(final Timings timings, final List<? extends InetAddress> addresses,
                                  final boolean resolvable, final long rxBytes, final long nowMillis) {
        if (addresses.isEmpty())
            throw new IllegalArgumentException("Endpoint rotation needs at least one address");
        this.timings = timings;
        this.resolvable = resolvable;
        this.addresses = List.copyOf(addresses);
        this.index = 0;
        this.current = this.addresses.get(0);
        startTrial(rxBytes, nowMillis);
    }

    /**
     * @return the address the peer is currently using: the first one initially, afterwards the last
     *         address returned by a {@link Kind#SWITCH} decision
     */
    public InetAddress current() {
        return current;
    }

    /**
     * @return the reason of the most recent {@link Kind#SWITCH} or {@link Kind#RESOLVE} decision
     *         ({@link Reason#TRIAL} before any); {@link Kind#WAIT} answers do not change it
     */
    public Reason lastReason() {
        return lastReason;
    }

    /** Whether the next switch is waiting for its backoff deadline. */
    boolean backoffPending() {
        return switchPending;
    }

    /**
     * Feeds one poll of the peer's counters.
     *
     * @param rxBytes                    the peer's {@code rx_bytes}; growth counts as inbound traffic, a
     *                                   decrease only re-baselines (counter reset)
     * @param latestHandshakeEpochMillis the latest handshake time as amneziawg-go reports it (wall
     *                                   clock), {@code 0} if there was none yet; opaque here, only a
     *                                   change of the value is observed
     * @param nowMillis                  the current monotonic time, from the same clock as the
     *                                   constructor's {@code nowMillis}
     * @return {@link Kind#SWITCH} with the address to apply, {@link Kind#RESOLVE}, or {@link Kind#WAIT}
     */
    public Decision onSample(final long rxBytes, final long latestHandshakeEpochMillis, final long nowMillis) {
        if (resolving)
            return WAIT;
        if (switchPending) {
            if (nowMillis < switchNotBeforeMillis)
                return WAIT;
            switchPending = false;
            return switchToIndex(Reason.BACKOFF, rxBytes, latestHandshakeEpochMillis, nowMillis);
        }

        if (rxBytes != lastRxBytes) {
            if (rxBytes > lastRxBytes)
                lastRxGrowthMillis = nowMillis;
            lastRxBytes = rxBytes;
        }

        final boolean newHandshake =
                latestHandshakeEpochMillis != 0 && latestHandshakeEpochMillis != lastHandshakeValue;
        if (newHandshake) {
            lastHandshakeValue = latestHandshakeEpochMillis;
            lastHandshakeChangeMillis = nowMillis;
        }

        if (trialRunning) {
            if (newHandshake) {
                trialRunning = false;
                backoffStep = 0;
                return WAIT; // the sample that ends a trial is not also judged by the link-dead rules
            }
            return nowMillis - trialStartMillis >= timings.trialMillis()
                    ? advance(Reason.TRIAL, rxBytes, latestHandshakeEpochMillis, nowMillis) : WAIT;
        }
        if (nowMillis - lastRxGrowthMillis >= timings.deadRxMillis())
            return advance(Reason.RX_SILENCE, rxBytes, latestHandshakeEpochMillis, nowMillis);
        if (nowMillis - Math.max(lastHandshakeChangeMillis, trialStartMillis) >= timings.handshakeMaxAgeMillis())
            return advance(Reason.HANDSHAKE_AGE, rxBytes, latestHandshakeEpochMillis, nowMillis);
        return WAIT;
    }

    /**
     * Reports the result of a {@link Kind#RESOLVE} decision and schedules the switch to the first
     * address after the current backoff step. Ignored (answers {@link Kind#WAIT}) when no resolution
     * is pending.
     *
     * @param addresses the freshly resolved addresses, already shuffled by the caller; empty means
     *                  the resolution failed and the previous list is kept
     * @param nowMillis the current monotonic time
     * @return always {@link Kind#WAIT}; the switch follows from {@link #onSample}
     */
    public Decision onResolved(final List<? extends InetAddress> addresses, final long nowMillis) {
        if (!resolving)
            return WAIT;
        resolving = false;
        if (!addresses.isEmpty())
            this.addresses = List.copyOf(addresses);
        scheduleSwitchToFirst(nowMillis);
        return WAIT;
    }

    private Decision advance(final Reason reason, final long rxBytes, final long handshake, final long nowMillis) {
        trialRunning = false;
        if (index + 1 < addresses.size()) {
            index++;
            return switchToIndex(reason, rxBytes, handshake, nowMillis);
        }
        if (resolvable) {
            resolving = true;
            lastReason = reason;
            return RESOLVE;
        }
        scheduleSwitchToFirst(nowMillis);
        return WAIT;
    }

    private void scheduleSwitchToFirst(final long nowMillis) {
        index = 0;
        switchPending = true;
        switchNotBeforeMillis = nowMillis + BACKOFF_MILLIS[backoffStep];
        if (backoffStep < BACKOFF_MILLIS.length - 1)
            backoffStep++;
    }

    /**
     * Switches to {@code addresses[index]} and starts its trial; the trial completes when {@code handshake},
     * the value on the switching sample, changes.
     */
    private Decision switchToIndex(final Reason reason, final long rxBytes, final long handshake,
                                   final long nowMillis) {
        lastReason = reason;
        current = addresses.get(index);
        startTrial(rxBytes, nowMillis);
        lastHandshakeValue = handshake;
        return new Decision(Kind.SWITCH, current);
    }

    private void startTrial(final long rxBytes, final long nowMillis) {
        trialRunning = true;
        trialStartMillis = nowMillis;
        lastRxBytes = rxBytes;
        lastRxGrowthMillis = nowMillis;
    }
}

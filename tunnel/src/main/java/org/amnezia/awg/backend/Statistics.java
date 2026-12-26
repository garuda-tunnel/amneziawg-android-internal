/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import android.os.SystemClock;

import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

import androidx.annotation.Nullable;

/**
 * Class representing transfer statistics for a {@link Tunnel} instance.
 */
@NonNullForAll
public class Statistics {
    /** What native rotation has established about one candidate address. */
    public enum CandidateState { UNTRIED, TRYING, ACTIVE, DEAD }

    /** One numeric {@code address:port} candidate of a rotating peer and its state. */
    public record Candidate(String endpoint, CandidateState state) { }

    /**
     * Transfer counters, latest handshake, the applied numeric endpoint (if any), and an immutable
     * snapshot of native rotation's candidates in engine order (empty for nonrotating peers).
     */
    public record PeerStats(long rxBytes, long txBytes, long latestHandshakeEpochMillis,
                            @Nullable String appliedEndpoint, List<Candidate> endpointCandidates) {
        /** Copies the candidates so callers cannot mutate the snapshot. */
        public PeerStats {
            endpointCandidates = Collections.unmodifiableList(new ArrayList<>(endpointCandidates));
        }
    }

    private final Map<Key, PeerStats> stats = new HashMap<>();
    private final LongSupplier elapsedMillis;
    private final BooleanSupplier current;
    private long lastTouched;

    /** Creates a kernel snapshot, which expires by age only. */
    Statistics() {
        this(SystemClock::elapsedRealtime, () -> true);
    }

    /** Creates a snapshot using a monotonic clock and a predicate for its source session. */
    Statistics(final LongSupplier elapsedMillis, final BooleanSupplier current) {
        this.elapsedMillis = elapsedMillis;
        this.current = current;
        lastTouched = elapsedMillis.getAsLong();
    }

    /** Records one peer's statistics and refreshes the snapshot's age. */
    void add(final Key key, final long rxBytes, final long txBytes, final long latestHandshake,
             @Nullable final String appliedEndpoint, final List<Candidate> candidates) {
        stats.put(key, new PeerStats(rxBytes, txBytes, latestHandshake, appliedEndpoint, candidates));
        lastTouched = elapsedMillis.getAsLong();
    }

    /** Returns whether the backend session that produced this snapshot is still current. */
    public boolean isCurrent() {
        return current.getAsBoolean();
    }

    /**
     * Check if the statistics are stale, indicating the need for the {@link Backend} to update them.
     *
     * @return boolean indicating if the current statistics instance has stale values.
     */
    public boolean isStale() {
        return !isCurrent() || elapsedMillis.getAsLong() - lastTouched > 900;
    }

    /**
     * Get the statistics for the {@link org.amnezia.awg.config.Peer} referenced by the provided {@link Key}
     *
     * @param peer A {@link Key} representing a {@link org.amnezia.awg.config.Peer}.
     * @return a {@link PeerStats} representing various statistics about this peer.
     */
    @Nullable
    public PeerStats peer(final Key peer) {
        return stats.get(peer);
    }

    /**
     * Get the list of peers being tracked by this instance.
     *
     * @return An array of {@link Key} instances representing AmneziaWG
     * {@link org.amnezia.awg.config.Peer}s
     */
    public Key[] peers() {
        return stats.keySet().toArray(new Key[0]);
    }

    /**
     * Get the total received traffic by all the peers being tracked by this instance
     *
     * @return a long representing the number of bytes received by the peers being tracked.
     */
    public long totalRx() {
        long rx = 0;
        for (final PeerStats val : stats.values()) {
            rx += val.rxBytes;
        }
        return rx;
    }

    /**
     * Get the total transmitted traffic by all the peers being tracked by this instance
     *
     * @return a long representing the number of bytes transmitted by the peers being tracked.
     */
    public long totalTx() {
        long tx = 0;
        for (final PeerStats val : stats.values()) {
            tx += val.txBytes;
        }
        return tx;
    }
}

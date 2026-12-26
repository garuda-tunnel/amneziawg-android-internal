/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.Statistics.Candidate;
import org.amnezia.awg.crypto.Key;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.amnezia.awg.backend.Statistics.CandidateState.ACTIVE;
import static org.amnezia.awg.backend.Statistics.CandidateState.DEAD;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/** Exercises UAPI parsing and snapshot validity without Android, the clock or JNI. */
public class GoBackendStatisticsTest {
    /**
     * A new key starts a clean block, even if the previous block or the new key was malformed. A
     * rotating peer's applied endpoint comes from rotation status, the snapshot its marks come
     * from: the UAPI read can predate a switch, and TRYING must belong to the applied address.
     */
    @Test
    public void parsesAppliedEndpointPerPeerWithoutInheritingPreviousBlock() throws Exception {
        final Key rotatingKey = Key.fromHex("01".repeat(32));
        final Key ordinaryKey = Key.fromHex("02".repeat(32));
        final Key noEndpointKey = Key.fromHex("03".repeat(32));
        final List<Candidate> candidates = new ArrayList<>(List.of(
                new Candidate("198.51.100.4:51820", DEAD), new Candidate("198.51.100.3:51820", ACTIVE)));
        final Statistics parsed = GoBackendStatistics.parse(
                "public_key=" + rotatingKey.toHex() + "\nendpoint=198.51.100.4:51820\n"
                        + "rx_bytes=10\ntx_bytes=20\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=456789000\n"
                        + "public_key=malformed\nendpoint=192.0.2.100:9\nrx_bytes=100\n"
                        + "public_key=" + ordinaryKey.toHex() + "\nendpoint=[2001:db8::1]:51820\nrx_bytes=bad\n"
                        + "public_key=" + noEndpointKey.toHex() + "\ntx_bytes=30",
                Map.of(rotatingKey, new GoBackendWire.PeerStatus("198.51.100.3:51820", candidates)), () -> 0, () -> true);
        candidates.clear();

        assertEquals("198.51.100.3:51820", parsed.peer(rotatingKey).appliedEndpoint());
        assertEquals("[2001:db8::1]:51820", parsed.peer(ordinaryKey).appliedEndpoint());
        assertNull(parsed.peer(noEndpointKey).appliedEndpoint());
        assertEquals(List.of(), parsed.peer(ordinaryKey).endpointCandidates());
        assertEquals(List.of(new Candidate("198.51.100.4:51820", DEAD), new Candidate("198.51.100.3:51820", ACTIVE)),
                parsed.peer(rotatingKey).endpointCandidates());
        assertThrows(UnsupportedOperationException.class, parsed.peer(rotatingKey).endpointCandidates()::clear);
        assertEquals(3, parsed.peers().length);
        assertEquals(10, parsed.totalRx());
        assertEquals(50, parsed.totalTx());
        assertEquals(123456, parsed.peer(rotatingKey).latestHandshakeEpochMillis());
        assertEquals(0, parsed.peer(ordinaryKey).latestHandshakeEpochMillis());
    }

    /** A retired handle invalidates a recent snapshot; age alone does not retire the handle. */
    @Test
    public void invalidatesRetiredSnapshotsRegardlessOfAge() {
        final AtomicBoolean current = new AtomicBoolean(true);
        final AtomicLong now = new AtomicLong(100);
        final Statistics staleStatistics = GoBackendStatistics.parse("", Map.of(), now::get, current::get);
        assertTrue(staleStatistics.isCurrent());
        assertFalse(staleStatistics.isStale());
        now.set(1001);
        assertTrue(staleStatistics.isCurrent());
        assertTrue(staleStatistics.isStale());

        final Statistics retired = GoBackendStatistics.parse("", Map.of(), now::get, current::get);
        current.set(false);
        assertFalse(staleStatistics.isCurrent());
        assertFalse(retired.isCurrent());
        assertTrue(retired.isStale());
    }

    /** Missing transfer fields must not be inherited from the previous valid peer. */
    @Test
    public void peerWithoutRxStartsFromZero() throws Exception {
        final Key first = Key.fromHex("01".repeat(32));
        final Key second = Key.fromHex("02".repeat(32));
        final Statistics stats = GoBackendStatistics.parse(
                "public_key=" + first.toHex() + "\nrx_bytes=99\npublic_key=" + second.toHex() + "\ntx_bytes=1\n",
                Map.of(), () -> 0, () -> true);

        assertEquals(99, stats.peer(first).rxBytes());
        assertEquals(0, stats.peer(second).rxBytes());
    }
}

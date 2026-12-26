/* SPDX-License-Identifier: Apache-2.0 */
package org.amnezia.awg.fragment

import org.amnezia.awg.backend.Statistics.Candidate
import org.amnezia.awg.backend.Statistics.CandidateState
import org.amnezia.awg.backend.Statistics.CandidateState.UNTRIED
import org.amnezia.awg.backend.Statistics.PeerStats
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Pins the detail screen's candidates row decision, which only the live statistics make. */
class PeerStatsRowsTest {
    /**
     * Probing enabled while UP, then the file write failed: the saved profile still has no probe,
     * but the live session rotates the peer. Its candidates are shown in engine order.
     */
    @Test
    fun liveCandidatesShowEvenWhenTheSavedProfileHasNoProbe() {
        val live = PeerStats(0, 0, 0, "192.0.2.2:51820", listOf(Candidate("192.0.2.2:51820", UNTRIED), Candidate("192.0.2.1:51820", UNTRIED)))

        assertEquals("192.0.2.2:51820, 192.0.2.1:51820", endpointCandidatesText(live) { null })
    }

    /** A peer the session does not rotate has an empty list, and no statistics means nothing to show. */
    @Test
    fun emptyOrMissingCandidatesHideTheRow() {
        assertNull(endpointCandidatesText(PeerStats(1, 1, 0, "192.0.2.1:51820", listOf())) { null })
        assertNull(endpointCandidatesText(null) { null })
    }

    /** Each candidate carries its marker in engine order; an untried one has none. */
    @Test
    fun candidatesCarryTheirStatusMarkers() {
        val live = PeerStats(0, 0, 0, "192.0.2.2:51820", listOf(
            Candidate("192.0.2.2:51820", CandidateState.ACTIVE), Candidate("192.0.2.1:51820", CandidateState.DEAD),
            Candidate("192.0.2.3:51820", CandidateState.UNTRIED), Candidate("192.0.2.4:51820", CandidateState.TRYING)))
        val marker = { s: CandidateState -> mapOf(CandidateState.ACTIVE to "(A)", CandidateState.TRYING to "(T)", CandidateState.DEAD to "(D)")[s] }
        assertEquals("192.0.2.2:51820 (A), 192.0.2.1:51820 (D), 192.0.2.3:51820, 192.0.2.4:51820 (T)", endpointCandidatesText(live, marker))
    }
}

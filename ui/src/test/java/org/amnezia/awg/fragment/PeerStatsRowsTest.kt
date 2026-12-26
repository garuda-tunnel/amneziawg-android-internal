/* SPDX-License-Identifier: Apache-2.0 */
package org.amnezia.awg.fragment

import org.amnezia.awg.backend.Statistics.Candidate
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

        assertEquals("192.0.2.2:51820, 192.0.2.1:51820", endpointCandidatesText(live))
    }

    /** A peer the session does not rotate has an empty list, and no statistics means nothing to show. */
    @Test
    fun emptyOrMissingCandidatesHideTheRow() {
        assertNull(endpointCandidatesText(PeerStats(1, 1, 0, "192.0.2.1:51820", listOf())))
        assertNull(endpointCandidatesText(null))
    }
}

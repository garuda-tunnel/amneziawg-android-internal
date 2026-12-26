/* SPDX-License-Identifier: Apache-2.0 */
package org.amnezia.awg.fragment

import org.amnezia.awg.backend.Statistics
import org.amnezia.awg.backend.Statistics.CandidateState

/**
 * Text of a peer's endpoint candidates row, or null to hide the row. Only the live session decides:
 * its latest list in engine order, empty for a peer it does not rotate. The saved profile is not an
 * input, because after a failed save it can lag behind the config the session runs.
 *
 * Each candidate is followed by [marker] when the live engine state has one for it (null hides it,
 * which an untried candidate gets). The markers are text the caller supplies, so the engine state
 * reaches the screen without this layer owning resources.
 *
 * @param stats the peer's live statistics, or null when there is nothing to show
 * @param marker text to append to a candidate, or null to leave the bare address
 */
internal fun endpointCandidatesText(stats: Statistics.PeerStats?, marker: (CandidateState) -> String?): String? =
    stats?.endpointCandidates?.takeIf { it.isNotEmpty() }
        ?.joinToString(", ") { c -> c.endpoint + (marker(c.state)?.let { " $it" } ?: "") }

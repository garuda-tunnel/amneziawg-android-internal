/* SPDX-License-Identifier: Apache-2.0 */
package org.amnezia.awg.fragment

import org.amnezia.awg.backend.Statistics

/**
 * Text of a peer's endpoint candidates row, or null to hide the row. Only the live session decides:
 * its latest list in engine order, empty for a peer it does not rotate. The saved profile is not an
 * input, because after a failed save it can lag behind the config the session runs.
 */
internal fun endpointCandidatesText(stats: Statistics.PeerStats?): String? =
    stats?.endpointCandidates?.takeIf { it.isNotEmpty() }?.joinToString(", ") { it.endpoint }

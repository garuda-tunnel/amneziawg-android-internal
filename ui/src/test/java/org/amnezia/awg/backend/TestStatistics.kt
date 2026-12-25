/* SPDX-License-Identifier: Apache-2.0 */
package org.amnezia.awg.backend

/** Builds a statistics snapshot for UI tests; the constructor is visible to this package only. */
internal fun testStatistics(elapsedMillis: () -> Long, current: () -> Boolean): Statistics =
    Statistics(elapsedMillis, current)

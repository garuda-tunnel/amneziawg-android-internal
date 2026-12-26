/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.crypto.Key;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

/** Covers the log identity Java shares with amneziawg-go's device lines. */
public class GoBackendLogTest {
    /** The Java peer name must equal amneziawg-go's, or Java and Go lines for one peer cannot be correlated. */
    @Test
    public void peerMatchesTheDeviceFormat() throws Exception {
        assertEquals("peer(AAEC…dHh8)", GoBackendLog.peer(Key.fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")));
        assertEquals("AmneziaWG/example", GoBackendLog.tag("example"));
    }
}

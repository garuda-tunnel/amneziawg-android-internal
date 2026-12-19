/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

public class AttributeTest {

    @Test
    public void upper_bound_of_single_value() {
        assertEquals(25L, Attribute.parseUintRangeUpperBound("25"));
    }

    @Test
    public void upper_bound_of_range() {
        assertEquals(25L, Attribute.parseUintRangeUpperBound("15-25"));
    }

    @Test
    public void upper_bound_at_uint32_max_accepted() {
        // Same bound as the Go backend's strconv.ParseUint(part, 10, 32).
        assertEquals(4294967295L, Attribute.parseUintRangeUpperBound("4294967295"));
    }

    @Test
    public void above_uint32_max_rejected() {
        assertRejected("4294967296");
    }

    @Test
    public void whitespace_inside_range_rejected() {
        // Go splits on "-" without trimming; Peer trims the whole value before storing it.
        assertRejected("15 - 25");
    }

    @Test
    public void surrounding_whitespace_rejected() {
        // Go's ParseUint does not trim either; the caller (Peer) does.
        assertRejected(" 25 ");
    }

    @Test
    public void signed_value_rejected() {
        assertRejected("+5");
        assertRejected("-5");
    }

    @Test
    public void empty_range_bound_rejected() {
        assertRejected("5-");
    }

    private static void assertRejected(final String value) {
        try {
            Attribute.parseUintRangeUpperBound(value);
            fail("'" + value + "' must be rejected");
        } catch (final NumberFormatException expected) {
            // Expected: not a value or range of uint32 decimal digits.
        }
    }

    @Test
    public void inverted_range_rejected() {
        assertRejected("25-15");
    }

    @Test
    public void garbage_rejected() {
        assertRejected("x");
    }
}

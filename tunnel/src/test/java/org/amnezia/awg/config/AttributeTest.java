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
    public void inverted_range_rejected() {
        try {
            Attribute.parseUintRangeUpperBound("25-15");
            fail("An inverted range must be rejected");
        } catch (final NumberFormatException expected) {
            // Expected: the upper bound is below the lower bound.
        }
    }

    @Test
    public void garbage_rejected() {
        try {
            Attribute.parseUintRangeUpperBound("x");
            fail("A non-numeric value must be rejected");
        } catch (final NumberFormatException expected) {
            // Expected: not an unsigned integer.
        }
    }
}

/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.util.NonNullForAll;

import java.util.Iterator;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@NonNullForAll
public final class Attribute {
    private static final Pattern LINE_PATTERN = Pattern.compile("(\\w+)\\s*=\\s*(.*?)\\s*$");
    private static final Pattern LIST_SEPARATOR = Pattern.compile("\\s*,\\s*");

    private final String key;
    private final String value;

    private Attribute(final String key, final String value) {
        this.key = key;
        this.value = value;
    }

    public static String join(final Iterable<?> values) {
        final Iterator<?> it = values.iterator();
        if (!it.hasNext()) {
            return "";
        }
        final StringBuilder sb = new StringBuilder();
        sb.append(it.next());
        while (it.hasNext()) {
            sb.append(", ");
            sb.append(it.next());
        }
        return sb.toString();
    }

    public static Optional<Attribute> parse(final CharSequence line) {
        final Matcher matcher = LINE_PATTERN.matcher(line);
        if (!matcher.matches())
            return Optional.empty();
        return Optional.of(new Attribute(matcher.group(1), matcher.group(2)));
    }

    /**
     * Returns the upper bound of an unsigned integer given either as a single value
     * (e.g. {@code "25"}) or an inclusive range (e.g. {@code "15-25"}).
     *
     * @param value the value to parse
     * @return the upper bound, i.e. the single value or the range's upper limit
     * @throws NumberFormatException if {@code value} is neither form, contains a negative
     *                               number, or the range's upper limit is below its lower bound
     */
    public static long parseUintRangeUpperBound(final String value) throws NumberFormatException {
        final String[] parts = value.trim().split("-", -1);
        if (parts.length > 2)
            throw new NumberFormatException("Expected a value or a range, got '" + value + "'");
        final long lo = parseUint(parts[0]);
        if (parts.length == 1)
            return lo;
        final long hi = parseUint(parts[1]);
        if (hi < lo)
            throw new NumberFormatException("Inverted range '" + value + "'");
        return hi;
    }

    private static long parseUint(final String value) {
        final long parsed = Long.parseLong(value.trim());
        if (parsed < 0)
            throw new NumberFormatException("Negative value '" + value + "'");
        return parsed;
    }

    public static String[] split(final CharSequence value) {
        return LIST_SEPARATOR.split(value);
    }

    public String getKey() {
        return key;
    }

    public String getValue() {
        return value;
    }
}

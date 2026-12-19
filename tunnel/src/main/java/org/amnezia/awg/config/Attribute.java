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
     * Returns the upper bound of an unsigned 32-bit integer given either as a single value
     * (e.g. {@code "25"}) or an inclusive range (e.g. {@code "15-25"}). Mirrors the Go backend's
     * {@code UintRange.FromString} ({@code strconv.ParseUint(part, 10, 32)} on each part): each
     * part must be non-empty ASCII decimal digits in {@code 0..4294967295}, with no sign and no
     * whitespace anywhere (the value is not trimmed; callers such as {@code Peer} trim it first).
     *
     * @param value the value to parse, already trimmed
     * @return the upper bound, i.e. the single value or the range's upper limit
     * @throws NumberFormatException if {@code value} is neither form, a part is not a uint32
     *                               decimal, or the range's upper limit is below its lower bound
     */
    public static long parseUintRangeUpperBound(final String value) throws NumberFormatException {
        final String[] parts = value.split("-", -1);
        if (parts.length > 2)
            throw new NumberFormatException("Expected a value or a range, got '" + value + "'");
        final long lo = parseUint32(parts[0]);
        if (parts.length == 1)
            return lo;
        final long hi = parseUint32(parts[1]);
        if (hi < lo)
            throw new NumberFormatException("Inverted range '" + value + "'");
        return hi;
    }

    private static final long UINT32_MAX = 4294967295L;

    private static long parseUint32(final String value) {
        if (value.isEmpty())
            throw new NumberFormatException("Empty value");
        for (int i = 0; i < value.length(); i++) {
            final char c = value.charAt(i);
            if (c < '0' || c > '9')
                throw new NumberFormatException("Not a decimal digit: '" + value + "'");
        }
        final long parsed = Long.parseLong(value);
        if (parsed > UINT32_MAX)
            throw new NumberFormatException("Value above uint32 range: '" + value + "'");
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

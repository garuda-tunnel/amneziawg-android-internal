/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.config.BadConfigException.Location;
import org.amnezia.awg.config.BadConfigException.Reason;
import org.amnezia.awg.config.BadConfigException.Section;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

/**
 * Covers that {@link Config#parse(InputStream)} reports each {@link Reason} with the right
 * {@link Section} and {@link Location}, one fixture per reason under {@code src/test/resources}.
 * A fixture is parsed as a whole, so it must fail for the one reason it stands for and nothing
 * else. Not covered: the value-level validation of endpoint rotation (see
 * {@code EndpointRotationConfigTest}).
 * <p>
 * Fixture choices, fixed against upstream history. {@code 093139bc} tests error categories, i.e.
 * which reason is reported where, not the exact text that triggers it. {@code 108ae682} made the
 * grammar accept empty attribute values, so {@code Endpoint =} is no longer a
 * {@code SYNTAX_ERROR} but an empty value that the attribute parser rejects with
 * {@code INVALID_VALUE}; that case has its own test and {@code syntax-error.conf} uses a line
 * without {@code =}. {@code 6e067b65} (awg3) keeps {@code PersistentKeepalive} as a raw value or
 * range string, so {@code 0L} is no longer a number error there; {@code invalid-number.conf} uses
 * {@code ListenPort = 0L} instead. Neither parser is tightened.
 */
public class BadConfigExceptionTest {
    @Test
    public void throws_correctly_with_INVALID_KEY_reason() {
        assertReason("invalid-key", Reason.INVALID_KEY, Location.PUBLIC_KEY, Section.PEER);
    }

    @Test
    public void throws_correctly_with_INVALID_NUMBER_reason() {
        assertReason("invalid-number", Reason.INVALID_NUMBER, Location.LISTEN_PORT, Section.INTERFACE);
    }

    @Test
    public void throws_correctly_with_INVALID_VALUE_reason() {
        assertReason("invalid-value", Reason.INVALID_VALUE, Location.DNS, Section.INTERFACE);
    }

    @Test
    public void throws_correctly_with_MISSING_ATTRIBUTE_reason() {
        assertReason("missing-attribute", Reason.MISSING_ATTRIBUTE, Location.PUBLIC_KEY, Section.PEER);
    }

    @Test
    public void throws_correctly_with_MISSING_SECTION_reason() {
        assertReason("missing-section", Reason.MISSING_SECTION, Location.TOP_LEVEL, Section.CONFIG);
    }

    @Test
    public void throws_correctly_with_SYNTAX_ERROR_reason() {
        assertReason("syntax-error", Reason.SYNTAX_ERROR, Location.TOP_LEVEL, Section.PEER);
    }

    @Test
    public void throws_correctly_with_UNKNOWN_ATTRIBUTE_reason() {
        assertReason("unknown-attribute", Reason.UNKNOWN_ATTRIBUTE, Location.TOP_LEVEL, Section.PEER);
    }

    @Test
    public void throws_correctly_with_UNKNOWN_SECTION_reason() {
        assertReason("unknown-section", Reason.UNKNOWN_SECTION, Location.TOP_LEVEL, Section.CONFIG);
    }

    @Test
    public void empty_endpoint_is_INVALID_VALUE_not_SYNTAX_ERROR() {
        // The old syntax-error fixture was "Endpoint =". Since 108ae682 the grammar accepts an
        // empty value, so the error moves from the line parser to the attribute parser. This pins
        // that the editor reports a bad value and its location rather than a malformed line.
        final String text = "[Peer]\nEndpoint = \n";
        try {
            Config.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.US_ASCII)));
            fail("Config parsing must fail in this test");
        } catch (final BadConfigException e) {
            assertEquals(Reason.INVALID_VALUE, e.getReason());
            assertEquals(Location.ENDPOINT, e.getLocation());
            assertEquals(Section.PEER, e.getSection());
        } catch (final IOException e) {
            fail("IOException thrown during test");
        }
    }

    private static void assertReason(final String config, final Reason reason, final Location location,
                                     final Section section) {
        try (final InputStream is = stream(config)) {
            Config.parse(is);
            fail("Config parsing must fail in this test");
        } catch (final BadConfigException e) {
            assertEquals(e.getReason(), reason);
            assertEquals(e.getLocation(), location);
            assertEquals(e.getSection(), section);
        } catch (final IOException e) {
            fail("IOException thrown during test");
        }
    }

    /** A fresh stream: {@code Config.parse} consumes it, so a fixture stream is never shared between tests. */
    private static InputStream stream(final String config) {
        return Objects.requireNonNull(BadConfigExceptionTest.class.getClassLoader()
                .getResourceAsStream(config + ".conf"), "Missing test resource " + config + ".conf");
    }
}

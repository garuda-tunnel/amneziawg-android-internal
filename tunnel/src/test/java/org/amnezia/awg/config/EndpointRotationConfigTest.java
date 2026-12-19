/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.config.BadConfigException.Location;
import org.amnezia.awg.config.BadConfigException.Reason;
import org.amnezia.awg.config.BadConfigException.Section;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;
import org.amnezia.awg.crypto.KeyPair;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Covers the {@code EndpointRotation} interface flag: serialization (awg-quick only, never UAPI)
 * and the validation that rotation requires a non-zero {@code PersistentKeepalive} on every peer
 * with an {@code Endpoint}. Does not cover rotation itself (backend policy).
 */
public class EndpointRotationConfigTest {
    private static final String PRIVATE_KEY = "TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=";
    private static final String PUBLIC_KEY = "vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=";
    private static final String SECOND_PUBLIC_KEY = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
    private static final String FLAG_LINE = "EndpointRotation = on\n";
    private static final String KEEPALIVE_LINE = "PersistentKeepalive = 25\n";

    @Test
    public void config_without_flag_serializes_unchanged() throws IOException, BadConfigException {
        // Guards the golden file: configs without the flag must serialize exactly as before.
        assertEquals(readResource("working.conf.expected"), parse(readResource("working.conf")).toAwgQuickString());
    }

    @Test
    public void flag_round_trips() throws IOException, BadConfigException {
        final Config config = parse(config(FLAG_LINE, KEEPALIVE_LINE));
        assertTrue(config.getInterface().isEndpointRotation());
        final String serialized = config.toAwgQuickString();
        assertTrue("Serialized config must contain the flag line:\n" + serialized,
                serialized.contains(FLAG_LINE));
        final Config reparsed = parse(serialized);
        assertTrue(reparsed.getInterface().isEndpointRotation());
        assertEquals("Serialization must be stable over a re-parse", serialized, reparsed.toAwgQuickString());
        assertEquals(config.getPeers(), reparsed.getPeers());
    }

    @Test
    public void flag_off_is_not_written() throws IOException, BadConfigException {
        final Config config = parse(config("EndpointRotation = off\n", KEEPALIVE_LINE));
        assertFalse(config.getInterface().isEndpointRotation());
        assertFalse(parse(config.toAwgQuickString()).getInterface().isEndpointRotation());
        assertFalse("Off flag must not be written:\n" + config.toAwgQuickString(),
                config.toAwgQuickString().contains("EndpointRotation"));
    }

    @Test
    public void flag_not_passed_to_uapi() throws IOException, BadConfigException {
        final String uapi = parse(config(FLAG_LINE, KEEPALIVE_LINE)).toAwgUserspaceString();
        assertFalse("Flag must not reach the UAPI:\n" + uapi,
                uapi.toLowerCase(Locale.ROOT).contains("rotation"));
    }

    @Test
    public void flag_invalid_value_rejected() {
        try {
            parse(config("EndpointRotation = maybe\n", KEEPALIVE_LINE));
            fail("A non-boolean flag value must be rejected");
        } catch (final BadConfigException e) {
            assertEquals(Section.INTERFACE, e.getSection());
            assertEquals(Location.ENDPOINT_ROTATION, e.getLocation());
            assertEquals(Reason.INVALID_VALUE, e.getReason());
        } catch (final IOException e) {
            fail("IOException thrown during test: " + e);
        }
    }

    @Test
    public void rotation_without_keepalive_rejected() {
        assertMissingKeepalive(config(FLAG_LINE, ""));
    }

    @Test
    public void rotation_with_keepalive_off_rejected() {
        assertMissingKeepalive(config(FLAG_LINE, "PersistentKeepalive = off\n"));
    }

    @Test
    public void rotation_with_zero_keepalive_rejected() {
        assertMissingKeepalive(config(FLAG_LINE, "PersistentKeepalive = 0\n"));
    }

    @Test
    public void rotation_with_keepalive_range_accepted() throws IOException, BadConfigException {
        parse(config(FLAG_LINE, "PersistentKeepalive = 15-25\n"));
    }

    @Test
    public void rotation_with_keepalive_above_uint32_rejected() {
        // The Go backend parses keepalive as uint32; reject here with the same reason as other bad numbers.
        try {
            parse(config(FLAG_LINE, "PersistentKeepalive = 4294967296\n"));
            fail("A keepalive above the uint32 range must be rejected");
        } catch (final BadConfigException e) {
            assertEquals(Section.PEER, e.getSection());
            assertEquals(Location.PERSISTENT_KEEPALIVE, e.getLocation());
            assertEquals(Reason.INVALID_NUMBER, e.getReason());
        } catch (final IOException e) {
            fail("IOException thrown during test: " + e);
        }
    }

    @Test
    public void rotation_with_literal_ip_endpoint_accepted() throws IOException, BadConfigException {
        parse(config(FLAG_LINE, KEEPALIVE_LINE).replace("vpn.example.com", "192.0.2.10"));
    }

    @Test
    public void rotation_ignores_peer_without_endpoint() throws IOException, BadConfigException {
        // A peer with no configured endpoint has nothing to rotate, so its keepalive is not required.
        final Config config = parse(config(FLAG_LINE, KEEPALIVE_LINE)
                + "\n[Peer]\nAllowedIPs = 192.0.2.0/24\nPublicKey = " + SECOND_PUBLIC_KEY + "\n");
        assertEquals(2, config.getPeers().size());
        assertTrue(config.getPeers().get(1).getEndpoint().isEmpty());
    }

    @Test
    public void flag_participates_in_equality() throws BadConfigException, KeyFormatException {
        // KeyPair has no equals(), so Interface equality is compared on one shared key pair;
        // otherwise every Interface would differ regardless of the flag.
        final Interface.Builder base = new Interface.Builder()
                .setKeyPair(new KeyPair(Key.fromBase64(PRIVATE_KEY)));
        final Interface off = base.setEndpointRotation(false).build();
        final Interface on = base.setEndpointRotation(true).build();
        assertEquals(off, new Interface.Builder().setKeyPair(off.getKeyPair()).setEndpointRotation(false).build());
        assertNotEquals(on, off);
        assertNotEquals(off, on);
        assertEquals(on, new Interface.Builder().setKeyPair(off.getKeyPair()).setEndpointRotation(true).build());
        assertNotEquals(off.hashCode(), on.hashCode());
    }

    @Test
    public void uapi_bool_stays_lenient() throws BadConfigException, KeyFormatException {
        // toUapiBool shares its word list with the strict flag parser but must stay lenient:
        // anything not truthy is "0", and only the truthy words are "1".
        for (final String truthy : new String[]{"on", "1", "true", "t", "yes", " ON "})
            assertEquals("truthy '" + truthy + "'", "1", uapiRandomTrailers(truthy));
        for (final String other : new String[]{"off", "0", "false", "no", "maybe", "2"})
            assertEquals("non-truthy '" + other + "'", "0", uapiRandomTrailers(other));
    }

    /** The value of the {@code random_trailers=} UAPI line produced for the given raw awg-quick value. */
    private static String uapiRandomTrailers(final String value) throws BadConfigException, KeyFormatException {
        final String uapi = new Interface.Builder().setKeyPair(new KeyPair(Key.fromBase64(PRIVATE_KEY)))
                .setRandomTrailers(value).build().toAwgUserspaceString();
        final int start = uapi.indexOf("random_trailers=") + "random_trailers=".length();
        return uapi.substring(start, uapi.indexOf('\n', start));
    }

    private static void assertMissingKeepalive(final String text) {
        try {
            parse(text);
            fail("Rotation without a usable keepalive must be rejected:\n" + text);
        } catch (final BadConfigException e) {
            assertEquals(Section.PEER, e.getSection());
            assertEquals(Location.PERSISTENT_KEEPALIVE, e.getLocation());
            assertEquals(Reason.MISSING_ATTRIBUTE, e.getReason());
        } catch (final IOException e) {
            fail("IOException thrown during test: " + e);
        }
    }

    private static Config parse(final String text) throws IOException, BadConfigException {
        return Config.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * A minimal valid config: one interface with the given extra lines and one peer with a
     * hostname {@code Endpoint}, the given extra peer lines and the mandatory {@code PublicKey}.
     * {@code PersistentKeepalive} is a peer attribute and therefore belongs in {@code peerLines}.
     */
    private static String config(final String interfaceLines, final String peerLines) {
        return "[Interface]\nPrivateKey = " + PRIVATE_KEY + '\n' + interfaceLines
                + "[Peer]\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820\n" + peerLines
                + "PublicKey = " + PUBLIC_KEY + '\n';
    }

    private static String readResource(final String name) throws IOException {
        try (final InputStream is = Objects.requireNonNull(
                EndpointRotationConfigTest.class.getClassLoader().getResourceAsStream(name),
                "Missing test resource " + name)) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}

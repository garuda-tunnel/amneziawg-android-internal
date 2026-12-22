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
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Covers the configuration of endpoint rotation.
 * <p>
 * The per-peer {@code EndpointRotationProbe} key: awg-quick serialization and round-trip (never
 * UAPI), the numeric UAPI endpoint overrides, and the validation in {@link Config.Builder#build()}
 * (endpoint, IPv4 interface address, effective AllowedIPs owner, unique rotating key). Addresses
 * are documentation ranges (RFC 5737 / RFC 3849) and keys are synthetic, so no test resolves DNS.
 * <p>
 * The older interface-level {@code EndpointRotation} flag: serialization and the validation that
 * rotation requires a non-zero {@code PersistentKeepalive} on every peer with an {@code Endpoint}.
 * Does not cover rotation itself (backend policy).
 */
public class EndpointRotationConfigTest {
    private static final String PRIVATE_KEY = "TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=";
    private static final String PUBLIC_KEY = "vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=";
    private static final String SECOND_PUBLIC_KEY = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
    private static final String FLAG_LINE = "EndpointRotation = on\n";
    private static final String KEEPALIVE_LINE = "PersistentKeepalive = 25\n";
    private static final String PROBE_LINE = "EndpointRotationProbe = 192.0.2.9\n";
    /** The default {@code AllowedIPs} of {@link #probeConfig}: it covers the probe target {@code 192.0.2.9}. */
    private static final String PROBE_OWNER_PREFIX = "192.0.2.0/24";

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
    // --- Per-peer EndpointRotationProbe -------------------------------------------------------------------
    // Fixtures: documentation addresses only (RFC 5737 / RFC 3849), synthetic keys and literal
    // endpoints, so nothing here resolves DNS.

    @Test
    public void probe_round_trips_without_keepalive_and_never_reaches_uapi() throws Exception {
        // Rotation no longer depends on inbound keepalives, so a probe peer needs no
        // PersistentKeepalive; the key must survive a save/reload and stay out of the kernel/UAPI.
        final Config config = parse(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX));
        assertEquals(v4("192.0.2.9"), config.getPeers().get(0).getEndpointRotationProbe().orElseThrow());
        assertTrue(config.hasEndpointRotationProbe());
        final String quick = config.toAwgQuickString();
        assertTrue(quick, quick.contains(PROBE_LINE));
        final Config reparsed = parse(quick);
        // KeyPair has no equals(), so Interface (and hence Config) equality is identity-based;
        // the peers and the serialization carry the probe.
        assertEquals(config.getPeers(), reparsed.getPeers());
        assertEquals(quick, reparsed.toAwgQuickString());
        final String uapi = config.toAwgUserspaceString();
        assertFalse("Probe must not reach the UAPI:\n" + uapi, uapi.contains("RotationProbe"));
        assertEquals(uapi, config.toAwgUserspaceString(Map.of()));
    }

    @Test
    public void probe_written_after_endpoint_only_when_set() throws Exception {
        // A fixed position keeps the file diff minimal when a user edits only the probe.
        final String quick = parse(probeConfig(PROBE_LINE + KEEPALIVE_LINE, PROBE_OWNER_PREFIX)).toAwgQuickString();
        assertTrue(quick, quick.contains("Endpoint = 192.0.2.10:51820\n" + PROBE_LINE
                + "PersistentKeepalive = 25\n"));
        assertFalse(parse(probeConfig(KEEPALIVE_LINE, PROBE_OWNER_PREFIX)).toAwgQuickString()
                .contains("RotationProbe"));
    }

    @Test
    public void probe_keeps_range_and_off_keepalive() throws Exception {
        // PersistentKeepalive is an independent WireGuard option again: a range or "off" must be
        // stored exactly as for an ordinary peer, and the range must reach UAPI unchanged.
        final Config range = parse(probeConfig(PROBE_LINE + "PersistentKeepalive = 15-25\n", PROBE_OWNER_PREFIX));
        assertEquals("15-25", range.getPeers().get(0).getPersistentKeepalive().orElseThrow());
        assertTrue(range.toAwgUserspaceString().contains("persistent_keepalive_interval=15-25\n"));
        final Config off = parse(probeConfig(PROBE_LINE + "PersistentKeepalive = off\n", PROBE_OWNER_PREFIX));
        assertTrue(off.getPeers().get(0).getPersistentKeepalive().isEmpty());
        assertFalse(off.toAwgUserspaceString().contains("persistent_keepalive_interval"));
    }

    @Test
    public void omitted_probe_keeps_golden_serialization_and_ordinary_keepalive() throws Exception {
        // Without a probe nothing may change: the golden file must round-trip byte for byte and an
        // ordinary keepalive range must be kept as written.
        final String golden = readResource("working.conf.expected");
        assertEquals(golden, parse(readResource("working.conf")).toAwgQuickString());
        final Config ordinary = parse(probeConfig("PersistentKeepalive = 15-25\n", PROBE_OWNER_PREFIX));
        assertTrue(ordinary.getPeers().get(0).getEndpointRotationProbe().isEmpty());
        assertFalse(ordinary.hasEndpointRotationProbe());
        assertEquals("15-25", ordinary.getPeers().get(0).getPersistentKeepalive().orElseThrow());
        assertFalse(ordinary.toAwgQuickString().contains("RotationProbe"));
    }

    @Test
    public void probe_participates_in_equality() throws Exception {
        // Otherwise a probe edited in the peer editor would look like "no change" to the config.
        final Peer without = parse(probeConfig("", PROBE_OWNER_PREFIX)).getPeers().get(0);
        final Peer with = parse(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)).getPeers().get(0);
        assertNotEquals(without, with);
        assertNotEquals(with, without);
        assertEquals(with, parse(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)).getPeers().get(0));
        assertNotEquals(without.hashCode(), with.hashCode());
    }

    @Test
    public void probe_without_endpoint_rejected() {
        // There is nothing to rotate for a peer without an Endpoint; the key would silently do nothing.
        assertReason(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX).replace("Endpoint = 192.0.2.10:51820\n", ""),
                Section.PEER, Location.ENDPOINT, Reason.MISSING_ATTRIBUTE);
    }

    @Test
    public void probe_without_ipv4_interface_address_rejected() {
        // The probe's source is the interface's first IPv4 address; without one it cannot be sent.
        assertReason(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)
                        .replace("Address = 192.0.2.1/24, 2001:db8::1/32", "Address = 2001:db8::1/32"),
                Section.INTERFACE, Location.ADDRESS, Reason.MISSING_ATTRIBUTE);
    }

    @Test
    public void hostname_probe_rejected() {
        // The target must be a literal: a name would need DNS from inside the tunnel and could move
        // between peers.
        assertReason(probeConfig("EndpointRotationProbe = probe.example.com\n", PROBE_OWNER_PREFIX),
                Section.PEER, Location.ENDPOINT_ROTATION_PROBE, Reason.INVALID_VALUE);
    }

    @Test
    public void ipv6_mapped_probe_rejected() {
        // Java collapses "::ffff:192.0.2.9" to an Inet4Address, but the text is not a dotted IPv4
        // literal and amneziawg-go would not parse it as the same probe target.
        assertReason(probeConfig("EndpointRotationProbe = ::ffff:192.0.2.9\n", PROBE_OWNER_PREFIX),
                Section.PEER, Location.ENDPOINT_ROTATION_PROBE, Reason.INVALID_VALUE);
    }

    @Test
    public void ipv6_probe_rejected() {
        // Probes are IPv4 only (the source is the interface's IPv4 address).
        assertReason(probeConfig("EndpointRotationProbe = 2001:db8::9\n", PROBE_OWNER_PREFIX),
                Section.PEER, Location.ENDPOINT_ROTATION_PROBE, Reason.INVALID_VALUE);
    }

    @Test
    public void empty_probe_rejected() {
        // An empty value is a probe that was set but left blank: reject rather than guess "off".
        assertReason(probeConfig("EndpointRotationProbe =\n", PROBE_OWNER_PREFIX),
                Section.PEER, Location.ENDPOINT_ROTATION_PROBE, Reason.INVALID_VALUE);
    }

    @Test
    public void effective_owner_uses_longest_prefix_and_last_equal_prefix() throws Exception {
        // Own /32 beats another peer's /24: the probe target is routed to the probe peer.
        assertTrue(parse(probeConfig(PROBE_LINE, "192.0.2.9/32")
                + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 192.0.2.0/24\n")).hasEndpointRotationProbe());
        // The other way round the target is routed to the other peer: the probe would go elsewhere.
        assertReason(probeConfig(PROBE_LINE, "192.0.2.0/24")
                        + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 192.0.2.9/32\n"),
                Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
        // Equal-length prefixes: amneziawg-go takes an exact trie node over in encounter order, so
        // the probe peer must come last. Both sections are built once and reversed verbatim, so a
        // regression that orders by host bits instead of section order fails one of the two.
        final String probeSection = probeConfig(PROBE_LINE, "192.0.2.8/24");
        final String otherSection = peer(SECOND_PUBLIC_KEY, "AllowedIPs = 192.0.2.99/24\n");
        assertReason(probeSection + otherSection, Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
        assertTrue(parse(otherSection + probeSection).hasEndpointRotationProbe());
        // The same literal prefix on both peers behaves the same way.
        final String sameProbeSection = probeConfig(PROBE_LINE, "192.0.2.8/24");
        final String sameOtherSection = peer(SECOND_PUBLIC_KEY, "AllowedIPs = 192.0.2.8/24\n");
        assertReason(sameProbeSection + sameOtherSection, Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
        assertTrue(parse(sameOtherSection + sameProbeSection).hasEndpointRotationProbe());
        // No allowed IPv4 prefix covers the target at all.
        assertReason(probeConfig(PROBE_LINE, "198.51.100.0/24"),
                Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
    }

    @Test
    public void zero_prefix_owns_unmatched_target_and_equal_zero_is_replaced() throws Exception {
        // A /0 matches every IPv4 target and compares by masked bytes, so it loses only to a longer
        // prefix or a later /0.
        assertTrue(parse(probeConfig(PROBE_LINE, "0.0.0.0/0")
                + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 198.51.100.0/24\n")).hasEndpointRotationProbe());
        assertReason(probeConfig(PROBE_LINE, "0.0.0.0/0")
                        + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 192.0.2.0/24\n"),
                Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
        assertReason(probeConfig(PROBE_LINE, "0.0.0.0/0")
                        + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 0.0.0.0/0\n"),
                Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
        assertTrue(parse(peer(SECOND_PUBLIC_KEY, "AllowedIPs = 0.0.0.0/0\n") + probeConfig(PROBE_LINE, "0.0.0.0/0"))
                .hasEndpointRotationProbe());
    }

    @Test
    public void earlier_nonrotating_32_still_owned_after_same_key_empty_section() {
        // Sections with a repeated key merge into one peer in amneziawg-go. The earlier /32 of the
        // repeated key stays effective although its last section is empty, so it still takes the
        // target over from the probe peer.
        assertReason(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)
                        + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 192.0.2.9/32\n")
                        + peer(SECOND_PUBLIC_KEY, ""),
                Section.PEER, Location.ALLOWED_IPS, Reason.INVALID_VALUE);
    }

    @Test
    public void repeated_rotating_key_rejected_even_if_second_section_has_no_endpoint() {
        // The endpoint Go ends up with comes from the merged sections, so the probe could belong
        // to a different endpoint than the one written next to the probe key.
        assertReason(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)
                        + peer(PUBLIC_KEY, "AllowedIPs = 198.51.100.0/24\n"),
                Section.PEER, Location.PUBLIC_KEY, Reason.INVALID_VALUE);
        assertReason(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX) + peer(PUBLIC_KEY, ""),
                Section.PEER, Location.PUBLIC_KEY, Reason.INVALID_VALUE);
        // Order does not matter: the probe may be in any section of the key.
        assertReason(peer(PUBLIC_KEY, "") + probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX),
                Section.PEER, Location.PUBLIC_KEY, Reason.INVALID_VALUE);
    }

    @Test
    public void builder_rejects_same_probe_peer_instance_added_twice() throws Exception {
        // Regression: the uniqueness check used to compare Peer objects, so handing the very same
        // probe Peer to addPeers() twice (a caller that builds one Peer and lists it per section)
        // skipped both occurrences and let a repeated rotating key through.
        final Peer probePeer = parse(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)).getPeers().get(0);
        final Interface interfaze = parse(probeConfig("", PROBE_OWNER_PREFIX)).getInterface();
        try {
            new Config.Builder().setInterface(interfaze).addPeers(List.of(probePeer, probePeer)).build();
            fail("The same rotating Peer added twice must be rejected");
        } catch (final BadConfigException e) {
            assertEquals(Section.PEER, e.getSection());
            assertEquals(Location.PUBLIC_KEY, e.getLocation());
            assertEquals(Reason.INVALID_VALUE, e.getReason());
        }
        // The same Peer without a probe is still accepted twice (ordinary repeated sections).
        final Peer plainPeer = parse(probeConfig("", PROBE_OWNER_PREFIX)).getPeers().get(0);
        assertEquals(2, new Config.Builder().setInterface(interfaze).addPeers(List.of(plainPeer, plainPeer))
                .build().getPeers().size());
    }

    @Test
    public void repeated_nonrotating_key_still_parses() throws Exception {
        // Only a rotating peer's key must be unique; repeated ordinary sections keep working
        // while a probe is configured on another peer.
        final Config config = parse(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)
                + peer(SECOND_PUBLIC_KEY, "Endpoint = 198.51.100.1:51820\n")
                + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 198.51.100.0/24\n"));
        assertEquals(3, config.getPeers().size());
        assertTrue(config.hasEndpointRotationProbe());
        assertTrue(config.getPeers().get(1).getEndpointRotationProbe().isEmpty());
    }

    @Test
    public void self_key_sections_are_ignored_for_ownership() throws Exception {
        // amneziawg-go ignores a peer that has the device's own public key (dummy peer), so its
        // AllowedIPs never route anything and must not take the target over.
        final String ownPublicKey = new KeyPair(Key.fromBase64(PRIVATE_KEY)).getPublicKey().toBase64();
        assertNotEquals(PUBLIC_KEY, ownPublicKey);
        assertTrue(parse(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX)
                + peer(ownPublicKey, "AllowedIPs = 192.0.2.9/32\n")).hasEndpointRotationProbe());
    }

    @Test
    public void validation_skipped_without_probe() throws Exception {
        // Ordinary configs keep today's behaviour: repeated keys and missing endpoints are still
        // accepted when no probe is configured.
        final Config config = parse("[Interface]\nPrivateKey = " + PRIVATE_KEY + "\n"
                + peer(PUBLIC_KEY, "AllowedIPs = 192.0.2.0/24\n")
                + peer(PUBLIC_KEY, ""));
        assertEquals(2, config.getPeers().size());
        assertTrue(config.getPeers().get(0).getEndpoint().isEmpty());
        assertFalse(config.hasEndpointRotationProbe());
    }

    @Test
    public void resolved_override_affects_only_named_peer() throws Exception {
        // Rotation hands Go a resolved address without rewriting the saved address or cloning the
        // peer; other peers keep their ordinary endpoint.
        final Config config = parse(probeConfig(PROBE_LINE, "0.0.0.0/0")
                + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 198.51.100.0/24\nEndpoint = 192.0.2.20:51820\n"));
        final Peer unselectedBefore = config.getPeers().get(1);
        final String uapi = config.toAwgUserspaceString(Map.of(Key.fromBase64(PUBLIC_KEY), v4("198.51.100.7")));
        assertTrue(uapi, uapi.contains("endpoint=198.51.100.7:51820\n"));
        assertFalse("Address must be overridden:\n" + uapi, uapi.contains("endpoint=192.0.2.10:51820"));
        assertTrue(uapi.contains("endpoint=192.0.2.20:51820\n"));
        assertEquals(unselectedBefore, config.getPeers().get(1));
        assertEquals("192.0.2.10", config.getPeers().get(0).getEndpoint().orElseThrow().getHost());
        assertFalse("Probe must not reach the UAPI:\n" + uapi, uapi.contains("RotationProbe"));
    }

    @Test
    public void override_keeps_port_and_ignores_peers_without_endpoint() throws Exception {
        // The original port is part of the saved config; an override only replaces the address. A
        // key without an endpoint has nothing to override.
        final Config config = parse(probeConfig(PROBE_LINE, PROBE_OWNER_PREFIX).replace(":51820", ":51821")
                + peer(SECOND_PUBLIC_KEY, "AllowedIPs = 198.51.100.0/24\n"));
        final String uapi = config.toAwgUserspaceString(Map.of(
                Key.fromBase64(PUBLIC_KEY), v4("198.51.100.7"),
                Key.fromBase64(SECOND_PUBLIC_KEY), v4("198.51.100.8")));
        assertTrue(uapi, uapi.contains("endpoint=198.51.100.7:51821\n"));
        assertFalse(uapi.contains("endpoint=198.51.100.8"));
    }

    private static void assertReason(final String text, final Section section, final Location location,
                                     final Reason reason) {
        try {
            parse(text);
            fail("Expected " + reason + " at " + section + "/" + location + ":\n" + text);
        } catch (final BadConfigException e) {
            assertEquals(text, section, e.getSection());
            assertEquals(text, location, e.getLocation());
            assertEquals(text, reason, e.getReason());
        } catch (final IOException e) {
            fail("IOException thrown during test: " + e);
        }
    }

    private static Inet4Address v4(final String dottedQuad) throws UnknownHostException {
        return (Inet4Address) InetAddress.getByName(dottedQuad);
    }

    /** One {@code [Peer]} section with the given lines and the mandatory {@code PublicKey}. */
    private static String peer(final String publicKey, final String peerLines) {
        return "[Peer]\nPublicKey = " + publicKey + '\n' + peerLines;
    }

    /**
     * A probe-ready config: one interface with the IPv4 address {@code 192.0.2.1/24} and one peer
     * with the given {@code AllowedIPs} ({@code allowedIps}) and a literal {@code Endpoint}.
     * {@code peerLines} are appended to the peer section.
     */
    private static String probeConfig(final String peerLines, final String allowedIps) {
        return "[Interface]\nPrivateKey = " + PRIVATE_KEY + "\nAddress = 192.0.2.1/24, 2001:db8::1/32\n"
                + "[Peer]\nAllowedIPs = " + allowedIps + "\nEndpoint = 192.0.2.10:51820\n" + peerLines
                + "PublicKey = " + PUBLIC_KEY + '\n';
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

/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.config.InetEndpoint.Resolver;

import org.junit.Test;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Covers {@link InetEndpoint#resolveAllIpv4(Resolver, int)} and {@link InetEndpoint#isResolved()}:
 * the candidate list endpoint rotation tries before giving up on a peer. Fake resolver answers are
 * documentation addresses (RFC 5737 / RFC 3849) built with {@link InetAddress#getByAddress},
 * so the tests never touch DNS. Does not cover {@link InetEndpoint#getResolved()}, which keeps
 * its single-address behaviour, or the rotation policy that consumes the list.
 */
public class InetEndpointTest {
    private static final int PORT = 51820;

    /** A resolver that must never be reached: any call fails the test. */
    private static final Resolver FORBIDDEN_RESOLVER = host -> {
        throw new AssertionError("Resolver must not be called for " + host);
    };

    @Test
    public void literal_ipv4_returned_without_resolver() throws Exception {
        // A literal endpoint has a single fixed address; going through DNS could return
        // something else or fail, so the literal must be used as is.
        final InetEndpoint endpoint = InetEndpoint.parse("192.0.2.10:51820");
        assertTrue(endpoint.isResolved());
        assertEquals(List.of(v4("192.0.2.10")), endpoint.resolveAllIpv4(FORBIDDEN_RESOLVER, 16));
    }

    @Test
    public void literal_ipv6_returns_empty() throws Exception {
        // Rotation only handles IPv4; an IPv6-only answer is a valid resolution with
        // nothing to try, not an error.
        // InetEndpoint.parse() keeps the brackets of an IPv6 literal (java.net.URI never strips
        // them), so the host is not numeric and reaches the resolver as-is.
        final InetEndpoint endpoint = InetEndpoint.parse("[2001:db8::1]:51820");
        assertEquals(List.of(), endpoint.resolveAllIpv4(host -> new InetAddress[]{v6Db8One()}, 16));
    }

    @Test
    public void hostname_keeps_ipv4_in_order_without_duplicates() throws Exception {
        // Candidates are tried in order and a repeated answer must not use up a slot of max.
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        assertFalse(endpoint.isResolved());
        final List<String> asked = new ArrayList<>();
        final Resolver resolver = host -> {
            asked.add(host);
            return new InetAddress[]{v6Db8One(), v4("192.0.2.1"), v4("192.0.2.1"), v4("198.51.100.1")};
        };
        assertEquals(Arrays.asList(v4("192.0.2.1"), v4("198.51.100.1")), endpoint.resolveAllIpv4(resolver, 16));
        assertEquals(List.of("vpn.example.com"), asked);
    }

    @Test
    public void hostname_caps_at_max() throws Exception {
        // Without the cap a resolver answer could hand the rotation an unbounded list.
        final InetAddress[] answers = new InetAddress[20];
        final List<Inet4Address> expected = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            answers[i] = v4("198.51.100." + (i + 1));
            if (i < 16)
                expected.add(v4("198.51.100." + (i + 1)));
        }
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        assertEquals(expected, endpoint.resolveAllIpv4(host -> answers, 16));
    }

    @Test
    public void hostname_without_ipv4_returns_empty() throws Exception {
        // An IPv6-only answer is a valid resolution with nothing to try, not an error.
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        assertEquals(List.of(), endpoint.resolveAllIpv4(host -> new InetAddress[]{v6Db8One()}, 16));
    }

    @Test
    public void resolver_null_answer_returns_empty() throws Exception {
        // A null array is "no candidates", not a programming error to crash the rotation monitor on.
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        assertEquals(List.of(), endpoint.resolveAllIpv4(host -> null, 16));
    }

    @Test
    public void resolver_empty_answer_returns_empty() throws Exception {
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        assertEquals(List.of(), endpoint.resolveAllIpv4(host -> new InetAddress[0], 16));
    }

    @Test
    public void max_zero_returns_empty_without_resolving() throws Exception {
        // A non-positive cap means the caller wants nothing; neither parsing nor a lookup may run.
        assertEquals(List.of(), InetEndpoint.parse("192.0.2.10:51820").resolveAllIpv4(FORBIDDEN_RESOLVER, 0));
        assertEquals(List.of(), InetEndpoint.parse("vpn.example.com:51820").resolveAllIpv4(FORBIDDEN_RESOLVER, -1));
    }

    @Test
    public void resolver_failure_propagates() throws Exception {
        // The caller distinguishes "no answer" (keep the current endpoint and retry later)
        // from "no usable address", so the failure must not be swallowed into an empty list.
        final UnknownHostException failure = new UnknownHostException("vpn.example.com");
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        try {
            endpoint.resolveAllIpv4(host -> { throw failure; }, 16);
            fail("Resolver failure must propagate");
        } catch (final UnknownHostException e) {
            assertSame(failure, e);
        }
    }

    private static Inet4Address v4(final String dottedQuad) throws UnknownHostException {
        final String[] parts = dottedQuad.split("\\.");
        final byte[] bytes = new byte[parts.length];
        for (int i = 0; i < parts.length; i++)
            bytes[i] = (byte) Integer.parseInt(parts[i]);
        return (Inet4Address) InetAddress.getByAddress(bytes);
    }

    private static InetAddress v6Db8One() throws UnknownHostException {
        return InetAddress.getByAddress(new byte[]{
                0x20, 0x01, 0x0d, (byte) 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    }
}

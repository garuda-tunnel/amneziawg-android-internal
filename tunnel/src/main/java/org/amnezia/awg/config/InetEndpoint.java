/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import androidx.annotation.Nullable;


/**
 * An external endpoint (host and port) used to connect to an AmneziaWG {@link Peer}.
 * <p>
 * Instances of this class are externally immutable.
 */
@NonNullForAll
public final class InetEndpoint {
    private static final Pattern BARE_IPV6 = Pattern.compile("^[^\\[\\]]*:[^\\[\\]]*");
    private static final Pattern FORBIDDEN_CHARACTERS = Pattern.compile("[/?#]");

    private final String host;
    private final boolean isResolved;
    private final Object lock = new Object();
    private final int port;
    private Instant lastResolution = Instant.EPOCH;
    @Nullable private InetEndpoint resolved;

    private InetEndpoint(final String host, final boolean isResolved, final int port) {
        this.host = host;
        this.isResolved = isResolved;
        this.port = port;
    }

    /**
     * Resolves a host name to all of its addresses, like {@link InetAddress#getAllByName(String)}.
     * Lets the caller choose which network performs the lookup.
     */
    @FunctionalInterface
    public interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    public static InetEndpoint parse(final String endpoint) throws ParseException {
        if (FORBIDDEN_CHARACTERS.matcher(endpoint).find())
            throw new ParseException(InetEndpoint.class, endpoint, "Forbidden characters");
        final URI uri;
        try {
            uri = new URI("awg://" + endpoint);
        } catch (final URISyntaxException e) {
            throw new ParseException(InetEndpoint.class, endpoint, e);
        }
        if (uri.getPort() < 0 || uri.getPort() > 65535)
            throw new ParseException(InetEndpoint.class, endpoint, "Missing/invalid port number");
        try {
            InetAddresses.parse(uri.getHost());
            // Parsing ths host as a numeric address worked, so we don't need to do DNS lookups.
            return new InetEndpoint(uri.getHost(), true, uri.getPort());
        } catch (final ParseException ignored) {
            // Failed to parse the host as a numeric address, so it must be a DNS hostname/FQDN.
            return new InetEndpoint(uri.getHost(), false, uri.getPort());
        }
    }

    @Override
    public boolean equals(final Object obj) {
        if (!(obj instanceof InetEndpoint))
            return false;
        final InetEndpoint other = (InetEndpoint) obj;
        return host.equals(other.host) && port == other.port;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    /**
     * Returns whether the host parsed as a numeric IP address when this endpoint was created,
     * i.e. needs no DNS lookup and has nothing to re-resolve. Endpoint rotation skips such
     * endpoints. A bracketed IPv6 literal currently reports {@code false}: upstream URI parsing
     * keeps the brackets, so it is treated as a host name.
     */
    public boolean isResolved() {
        return isResolved;
    }

    /**
     * Resolves the host to the distinct IPv4 addresses the {@code resolver} returns, in the
     * resolver's order (the first one is tried first), at most {@code max} addresses. IPv6
     * addresses are dropped. A numeric IPv4 host is returned as is, without calling the
     * resolver; any other host, IPv6 literals included, goes through the resolver. An empty list
     * means the host currently has no IPv4 address: the resolver answered {@code null}, an empty
     * array or IPv6 addresses only, or {@code max} is not positive, in which case nothing is
     * parsed or resolved at all.
     * <p>
     * Because the resolver may perform network I/O, this method must not be called from the main
     * thread.
     *
     * @param resolver resolves a host name to all of its addresses
     * @param max      maximum number of addresses to return; not positive returns an empty list
     * @return the IPv4 addresses to try, possibly empty
     * @throws UnknownHostException if the resolver fails
     */
    public List<Inet4Address> resolveAllIpv4(final Resolver resolver, final int max) throws UnknownHostException {
        final List<Inet4Address> result = new ArrayList<>();
        if (max <= 0)
            return result;
        if (isResolved) {
            final InetAddress address;
            try {
                address = InetAddresses.parse(host);
            } catch (final ParseException e) {
                // Unreachable: parse() only sets isResolved after the same call succeeded.
                throw new IllegalStateException(e);
            }
            if (address instanceof Inet4Address)
                result.add((Inet4Address) address);
            return result;
        }
        final InetAddress[] answers = resolver.resolve(host);
        if (answers == null)
            return result;
        for (final InetAddress address : answers) {
            if (result.size() >= max)
                break;
            if (address instanceof Inet4Address && !result.contains(address))
                result.add((Inet4Address) address);
        }
        return result;
    }

    /**
     * Generate an {@code InetEndpoint} instance with the same port and the host resolved using DNS
     * to a numeric address. If the host is already numeric, the existing instance may be returned.
     * Because this function may perform network I/O, it must not be called from the main thread.
     *
     * @return the resolved endpoint, or {@link Optional#empty()}
     */
    public Optional<InetEndpoint> getResolved() {
        if (isResolved)
            return Optional.of(this);
        synchronized (lock) {
            //TODO(zx2c4): Implement a real timeout mechanism using DNS TTL
            if (Duration.between(lastResolution, Instant.now()).toMinutes() > 1) {
                try {
                    // Prefer v4 endpoints over v6 to work around DNS64 and IPv6 NAT issues.
                    final InetAddress[] candidates = InetAddress.getAllByName(host);
                    InetAddress address = candidates[0];
                    for (final InetAddress candidate : candidates) {
                        if (candidate instanceof Inet4Address) {
                            address = candidate;
                            break;
                        }
                    }
                    resolved = new InetEndpoint(address.getHostAddress(), true, port);
                    lastResolution = Instant.now();
                } catch (final UnknownHostException e) {
                    resolved = null;
                }
            }
            return Optional.ofNullable(resolved);
        }
    }

    @Override
    public int hashCode() {
        return host.hashCode() ^ port;
    }

    @Override
    public String toString() {
        final boolean isBareIpv6 = isResolved && BARE_IPV6.matcher(host).matches();
        return (isBareIpv6 ? '[' + host + ']' : host) + ':' + port;
    }
}

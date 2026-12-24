/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.config.BadConfigException.Location;
import org.amnezia.awg.config.BadConfigException.Reason;
import org.amnezia.awg.config.BadConfigException.Section;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import androidx.annotation.Nullable;

/**
 * Represents the contents of a awg-quick configuration file, made up of one or more "Interface"
 * sections (combined together), and zero or more "Peer" sections (treated individually).
 * <p>
 * Instances of this class are immutable.
 */
@NonNullForAll
public final class Config {
    private final Interface interfaze;
    private final List<Peer> peers;

    private Config(final Builder builder) {
        interfaze = Objects.requireNonNull(builder.interfaze, "An [Interface] section is required");
        // Defensively copy to ensure immutability even if the Builder is reused.
        peers = Collections.unmodifiableList(new ArrayList<>(builder.peers));
    }

    /**
     * Parses an series of "Interface" and "Peer" sections into a {@code Config}. Throws
     * {@link BadConfigException} if the input is not well-formed or contains data that cannot
     * be parsed.
     *
     * @param stream a stream of UTF-8 text that is interpreted as an AmneziaWG configuration
     * @return a {@code Config} instance representing the supplied configuration
     */
    public static Config parse(final InputStream stream)
            throws IOException, BadConfigException {
        return parse(new BufferedReader(new InputStreamReader(stream)));
    }

    /**
     * Parses an series of "Interface" and "Peer" sections into a {@code Config}. Throws
     * {@link BadConfigException} if the input is not well-formed or contains data that cannot
     * be parsed.
     *
     * @param reader a BufferedReader of UTF-8 text that is interpreted as an AmneziaWG configuration
     * @return a {@code Config} instance representing the supplied configuration
     */
    public static Config parse(final BufferedReader reader)
            throws IOException, BadConfigException {
        final Builder builder = new Builder();
        final Collection<String> interfaceLines = new ArrayList<>();
        final Collection<String> peerLines = new ArrayList<>();
        boolean inInterfaceSection = false;
        boolean inPeerSection = false;
        boolean seenInterfaceSection = false;
        @Nullable String line;
        while ((line = reader.readLine()) != null) {
            final int commentIndex = line.indexOf('#');
            if (commentIndex != -1)
                line = line.substring(0, commentIndex);
            line = line.trim();
            if (line.isEmpty())
                continue;
            if (line.startsWith("[")) {
                // Consume all [Peer] lines read so far.
                if (inPeerSection) {
                    builder.parsePeer(peerLines);
                    peerLines.clear();
                }
                if ("[Interface]".equalsIgnoreCase(line)) {
                    inInterfaceSection = true;
                    inPeerSection = false;
                    seenInterfaceSection = true;
                } else if ("[Peer]".equalsIgnoreCase(line)) {
                    inInterfaceSection = false;
                    inPeerSection = true;
                } else {
                    throw new BadConfigException(Section.CONFIG, Location.TOP_LEVEL,
                            Reason.UNKNOWN_SECTION, line);
                }
            } else if (inInterfaceSection) {
                interfaceLines.add(line);
            } else if (inPeerSection) {
                peerLines.add(line);
            } else {
                throw new BadConfigException(Section.CONFIG, Location.TOP_LEVEL,
                        Reason.UNKNOWN_SECTION, line);
            }
        }
        if (inPeerSection)
            builder.parsePeer(peerLines);
        if (!seenInterfaceSection)
            throw new BadConfigException(Section.CONFIG, Location.TOP_LEVEL,
                    Reason.MISSING_SECTION, null);
        // Combine all [Interface] sections in the file.
        builder.parseInterface(interfaceLines);
        return builder.build();
    }

    @Override
    public boolean equals(final Object obj) {
        if (!(obj instanceof Config))
            return false;
        final Config other = (Config) obj;
        return interfaze.equals(other.interfaze) && peers.equals(other.peers);
    }

    /**
     * Returns the interface section of the configuration.
     *
     * @return the interface configuration
     */
    public Interface getInterface() {
        return interfaze;
    }

    /**
     * Returns a list of the configuration's peer sections.
     *
     * @return a list of {@link Peer}s
     */
    public List<Peer> getPeers() {
        return peers;
    }

    /**
     * Returns whether any peer has an {@code EndpointRotationProbe}, i.e. whether this config uses
     * endpoint rotation. The kernel module cannot rotate, so the awg-quick backend refuses such a
     * config with {@code BackendException.Reason.ENDPOINT_ROTATION_UNSUPPORTED}.
     *
     * @return {@code true} if at least one peer rotates
     */
    public boolean hasEndpointRotationProbe() {
        for (final Peer peer : peers)
            if (peer.getEndpointRotationProbe().isPresent())
                return true;
        return false;
    }

    @Override
    public int hashCode() {
        return 31 * interfaze.hashCode() + peers.hashCode();
    }

    /**
     * Converts the {@code Config} into a string suitable for debugging purposes. The {@code Config}
     * is identified by its interface's public key and the number of peers it has.
     *
     * @return a concise single-line identifier for the {@code Config}
     */
    @Override
    public String toString() {
        return "(Config " + interfaze + " (" + peers.size() + " peers))";
    }

    /**
     * Converts the {@code Config} into a string suitable for use as a {@code awg-quick}
     * configuration file.
     *
     * @return the {@code Config} represented as one [Interface] and zero or more [Peer] sections
     */
    public String toAwgQuickString() {
        final StringBuilder sb = new StringBuilder();
        sb.append("[Interface]\n").append(interfaze.toAwgQuickString());
        for (final Peer peer : peers)
            sb.append("\n[Peer]\n").append(peer.toAwgQuickString());
        return sb.toString();
    }

    /**
     * Serializes the {@code Config} for use with the AmneziaWG cross-platform userspace API.
     *
     * @return the {@code Config} represented as a series of "key=value" lines
     */
    public String toAwgUserspaceString() {
        return toAwgUserspaceString(Collections.emptyMap());
    }

    /**
     * Serializes the {@code Config} for use with the AmneziaWG cross-platform userspace API, as
     * {@link #toAwgUserspaceString()} does, but the endpoint of every peer whose public key is in
     * {@code endpointOverrides} is written as the given numeric IPv4 address with its configured
     * port instead of the ordinary resolution; see {@link Peer#toAwgUserspaceString(Map)}.
     * Endpoint rotation uses this to hand amneziawg-go a chosen address without rewriting the
     * saved endpoint.
     *
     * @param endpointOverrides resolved IPv4 address per peer public key
     * @return the {@code Config} represented as a series of "key=value" lines
     */
    public String toAwgUserspaceString(final Map<Key, Inet4Address> endpointOverrides) {
        return toAwgUserspaceString(peer -> peer.toAwgUserspaceString(endpointOverrides));
    }

    /** Serializes the supplied endpoint snapshots without doing DNS during serialization. */
    public String toAwgUserspaceStringWithResolvedEndpoints(final Map<Key, Inet4Address> endpointOverrides,
                                                          final Map<Peer, InetEndpoint> resolvedEndpoints) {
        return toAwgUserspaceString(peer -> peer.toAwgUserspaceString(endpointOverrides,
                () -> Optional.ofNullable(resolvedEndpoints.get(peer))));
    }

    private String toAwgUserspaceString(final Function<Peer, String> serializePeer) {
        final StringBuilder sb = new StringBuilder();
        sb.append(interfaze.toAwgUserspaceString());
        sb.append("replace_peers=true\n");
        for (final Peer peer : peers)
            sb.append(serializePeer.apply(peer));
        return sb.toString();
    }

    @SuppressWarnings("UnusedReturnValue")
    public static final class Builder {
        // Defaults to an empty set.
        private final ArrayList<Peer> peers = new ArrayList<>();
        // No default; must be provided before building.
        @Nullable private Interface interfaze;

        public Builder addPeer(final Peer peer) {
            peers.add(peer);
            return this;
        }

        public Builder addPeers(final Collection<Peer> peers) {
            this.peers.addAll(peers);
            return this;
        }

        /**
         * Builds the {@code Config}. Fails if no interface was set, or if a peer with an
         * {@code EndpointRotationProbe} does not satisfy the probe prerequisites: it has an
         * {@code Endpoint} with a nonzero port, the interface has an IPv4 {@code Address} (the
         * probe's source), the target is routed to this peer over the whole config's effective
         * {@code AllowedIPs}, and the peer's public key appears in exactly one section. "Effective" is what
         * amneziawg-go builds from the startup UAPI: sections are applied in order, repeated
         * public-key sections merge into one peer, the longest matching IPv4 prefix wins and an
         * equal-length prefix is taken over by the later one; sections with the interface's own
         * public key are ignored (amneziawg-go drops them). Configs without a probe are not
         * validated; {@code PersistentKeepalive} is an ordinary, independent option. With a
         * probe, every configured {@code RekeyTimeout} value must be at most five seconds.
         *
         * @return the built {@code Config}
         * @throws BadConfigException for a probe peer: {@code Location.ENDPOINT} with
         *                            {@code Reason.MISSING_ATTRIBUTE} or {@code Reason.INVALID_VALUE},
         *                            {@code Section.INTERFACE},
         *                            {@code Location.ADDRESS} with {@code Reason.MISSING_ATTRIBUTE},
         *                            {@code Location.ALLOWED_IPS} or {@code Location.PUBLIC_KEY}
         *                            with {@code Reason.INVALID_VALUE}
         */
        public Config build() throws BadConfigException {
            if (interfaze == null)
                throw new IllegalArgumentException("An [Interface] section is required");
            validateEndpointRotationProbes();
            return new Config(this);
        }

        private void validateEndpointRotationProbes() throws BadConfigException {
            boolean probing = false;
            for (final Peer peer : peers)
                probing |= peer.getEndpointRotationProbe().isPresent();
            if (!probing)
                return;
            validateProbeRekeyTimeout();
            if (!hasIpv4Address())
                throw new BadConfigException(Section.INTERFACE, Location.ADDRESS,
                        Reason.MISSING_ATTRIBUTE, null);
            final Key ownKey = interfaze.getKeyPair().getPublicKey();
            for (final Peer peer : peers) {
                if (peer.getEndpointRotationProbe().isEmpty())
                    continue;
                final InetEndpoint endpoint = peer.getEndpoint().orElseThrow(() ->
                        new BadConfigException(Section.PEER, Location.ENDPOINT, Reason.MISSING_ATTRIBUTE, null));
                if (endpoint.getPort() == 0)
                    throw new BadConfigException(Section.PEER, Location.ENDPOINT,
                            Reason.INVALID_VALUE, endpoint.toString());
                final Key publicKey = peer.getPublicKey();
                // Count matching entries rather than comparing Peer objects: the same instance may
                // be added more than once.
                int sections = 0;
                for (final Peer other : peers)
                    if (other.getPublicKey().equals(publicKey))
                        sections++;
                if (sections != 1)
                    throw new BadConfigException(Section.PEER, Location.PUBLIC_KEY,
                            Reason.INVALID_VALUE, publicKey.toBase64());
                if (!ownsTarget(peer, ownKey))
                    throw new BadConfigException(Section.PEER, Location.ALLOWED_IPS,
                            Reason.INVALID_VALUE, peer.getEndpointRotationProbe().get().getHostAddress());
            }
        }

        private void validateProbeRekeyTimeout() throws BadConfigException {
            final String value = interfaze.getRekeyTimeout().orElse(null);
            if (value == null)
                return;
            final long hi;
            try {
                final String[] bounds = value.split("-", -1);
                if (bounds.length > 2)
                    throw new NumberFormatException("Expected a value or range");
                final long lo = parseRekeySeconds(bounds[0]);
                hi = bounds.length == 1 ? lo : parseRekeySeconds(bounds[1]);
                if (hi < lo)
                    throw new NumberFormatException("Inverted range");
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.INTERFACE, Location.REKEY_TIMEOUT, value, e);
            }
            // The device suppresses initiations using Lo and retransmits using a value up to Hi.
            if (hi > 5)
                throw new BadConfigException(Section.INTERFACE, Location.REKEY_TIMEOUT, Reason.INVALID_VALUE, value);
        }

        private static long parseRekeySeconds(final String value) {
            if (value.isEmpty() || !value.chars().allMatch(c -> c >= '0' && c <= '9'))
                throw new NumberFormatException("Expected unsigned decimal seconds");
            final long seconds = Long.parseLong(value);
            if (seconds > 0xffff_ffffL)
                throw new NumberFormatException("Value outside uint32");
            return seconds;
        }

        private boolean hasIpv4Address() {
            for (final InetNetwork address : interfaze.getAddresses())
                if (address.getAddress() instanceof Inet4Address)
                    return true;
            return false;
        }

        /**
         * Whether amneziawg-go routes the probe target of {@code probePeer} to it: the owner of
         * the longest IPv4 prefix matching the target over the effective AllowedIPs, where an
         * equal-length prefix is taken over by the later section.
         */
        private boolean ownsTarget(final Peer probePeer, final Key ownKey) {
            final byte[] target = probePeer.getEndpointRotationProbe().get().getAddress();
            Key owner = null;
            int ownerMask = -1;
            for (final Peer peer : peers) {
                // amneziawg-go ignores a peer section carrying the device's own public key.
                if (peer.getPublicKey().equals(ownKey))
                    continue;
                for (final InetNetwork allowedIp : peer.getAllowedIps()) {
                    final int mask = allowedIp.getMask();
                    // A shorter prefix never displaces the current owner; an equal one does.
                    if (!(allowedIp.getAddress() instanceof Inet4Address) || mask < ownerMask
                            || !matchesPrefix(target, allowedIp.getAddress().getAddress(), mask))
                        continue;
                    owner = peer.getPublicKey();
                    ownerMask = mask;
                }
            }
            return probePeer.getPublicKey().equals(owner);
        }

        /** Whether the first {@code mask} bits of {@code address} and {@code network} are equal. */
        private static boolean matchesPrefix(final byte[] address, final byte[] network, final int mask) {
            for (int i = 0; i < mask; i++) {
                final int bit = 0x80 >>> (i % 8);
                if ((address[i / 8] & bit) != (network[i / 8] & bit))
                    return false;
            }
            return true;
        }

        public Builder parseInterface(final Iterable<? extends CharSequence> lines)
                throws BadConfigException {
            return setInterface(Interface.parse(lines));
        }

        public Builder parsePeer(final Iterable<? extends CharSequence> lines)
                throws BadConfigException {
            return addPeer(Peer.parse(lines));
        }

        public Builder setInterface(final Interface interfaze) {
            this.interfaze = interfaze;
            return this;
        }
    }
}

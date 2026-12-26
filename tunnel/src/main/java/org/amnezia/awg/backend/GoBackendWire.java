/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendSession.PeerPlan;
import org.amnezia.awg.backend.Statistics.Candidate;
import org.amnezia.awg.backend.Statistics.CandidateState;
import org.amnezia.awg.config.InetAddresses;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.ParseException;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import androidx.annotation.Nullable;

/**
 * Java side of the libwg-go rotation wire format: the start spec, claimed request and pass rows,
 * candidate status rows, resolution lists and native result codes. The grammar belongs to
 * {@code rotation.Control} in libwg-go; the result codes are listed on the declarations in
 * {@link org.amnezia.awg.GoBackend}.
 */
@NonNullForAll
final class GoBackendWire {
    /** A native request to re-resolve one peer's endpoint, identified by its token. */
    record Request(Key key, long token) { }

    /** A native report that one peer's probe passed on {@code address}. */
    record ProbePass(Key key, Inet4Address address) { }

    /** The rows one native poll claimed, each type in native order. */
    record Poll(List<Request> requests, List<ProbePass> passes) { }

    /**
     * One rotating peer's applied numeric endpoint and its candidates in engine order, read in one
     * native snapshot, so a TRYING or ACTIVE mark belongs to {@code applied}.
     */
    record PeerStatus(String applied, List<Candidate> candidates) { }

    /** A native rotation call result. */
    enum Result {
        ACCEPTED,
        /** The token was superseded; only a resolution returns this. */
        STALE,
        /** The handle no longer has live rotation. */
        NOT_LIVE,
        /** The native side rejected the start spec or the resolution format. */
        REJECTED
    }

    private final GoBackendSession.Native jni;
    private final GoBackendSession.Warning warn;

    GoBackendWire(final GoBackendSession.Native jni, final GoBackendSession.Warning warn) {
        this.jni = jni;
        this.warn = warn;
    }

    /**
     * Formats {@code addresses} as numeric {@code address:port} endpoints in the same order. The
     * addresses come from {@link InetEndpoint#resolveAllIpv4} with the native cap, so they are
     * already distinct and within {@link GoBackendSession#MAX_CANDIDATES}.
     */
    static List<String> endpoints(final InetEndpoint endpoint, final List<Inet4Address> addresses) {
        final List<String> endpoints = new ArrayList<>(addresses.size());
        for (final Inet4Address address : addresses)
            endpoints.add(address.getHostAddress() + ':' + endpoint.getPort());
        return Collections.unmodifiableList(endpoints);
    }

    /** Starts rotation with the probe source as the header and one row per peer plan. */
    Result startRotation(final int handle, final Inet4Address source, final Map<Key, PeerPlan> plans) {
        final StringBuilder spec = new StringBuilder().append(source.getHostAddress()).append('\n');
        plans.forEach((key, plan) -> spec.append(key.toHex()).append('\t')
                .append(plan.target().getHostAddress()).append('\t')
                .append(plan.endpoint().isResolved() ? '0' : '1').append('\t')
                .append(String.join(",", plan.endpoints())).append('\n'));
        return result(jni.startRotation(handle, spec.toString()));
    }

    /**
     * Claims pending requests and probe passes. Returns null once the handle is not live; each
     * malformed row, including a row type this version does not know or a nonpositive request ID,
     * is reported with its text and skipped.
     */
    @Nullable Poll poll(final int handle) {
        final String rows = jni.pollRotationRequests(handle);
        if (rows == null)
            return null;
        final List<Request> requests = new ArrayList<>();
        final List<ProbePass> passes = new ArrayList<>();
        for (final String row : rows(rows)) {
            final String[] fields = row.split("\t", -1);
            try {
                if (fields.length == 3 && fields[0].equals("request")) {
                    final long token = Long.parseLong(fields[2]);
                    if (token > 0)
                        requests.add(new Request(Key.fromHex(fields[1]), token));
                    else
                        malformed(row, null);
                } else if (fields.length == 3 && fields[0].equals("pass"))
                    passes.add(new ProbePass(Key.fromHex(fields[1]), ipv4(fields[2])));
                else
                    malformed(row, null);
            } catch (final KeyFormatException | NumberFormatException | ParseException malformed) {
                malformed(row, malformed);
            }
        }
        return new Poll(Collections.unmodifiableList(requests), Collections.unmodifiableList(passes));
    }

    /**
     * Reads each rotating peer's applied endpoint and candidates in engine order. Returns null once
     * the handle is not live; each malformed row is reported with its text and skipped whole, so a
     * peer is never shown with part of its status.
     */
    @Nullable Map<Key, PeerStatus> status(final int handle) {
        final String rows = jni.rotationStatus(handle);
        if (rows == null)
            return null;
        final Map<Key, PeerStatus> status = new HashMap<>();
        for (final String row : rows(rows)) {
            final String[] fields = row.split("\t", -1);
            final List<Candidate> candidates = fields.length == 3 ? candidates(fields[2]) : null;
            if (candidates == null) {
                malformed(row, null);
                continue;
            }
            try {
                ipv4(fields[1]);
                status.put(Key.fromHex(fields[0]), new PeerStatus(fields[1], candidates));
            } catch (final KeyFormatException | ParseException malformed) {
                malformed(row, malformed);
            }
        }
        return Collections.unmodifiableMap(status);
    }

    /** Answers a request; an empty {@code endpoints} list keeps the native candidates. */
    Result submit(final int handle, final Request request, final List<String> endpoints) {
        return result(jni.submitResolution(handle, request.key().toHex(), request.token(), String.join(",", endpoints)));
    }

    private static List<String> rows(final String rows) {
        return rows.isEmpty() ? List.of() : List.of(rows.split("\n"));
    }

    private void malformed(final String row, @Nullable final Throwable cause) {
        warn.log("Ignoring malformed native rotation row: " + row, cause);
    }

    /**
     * The one endpoint rule of this wire boundary, for pass and status rows alike: a numeric
     * {@code IPv4:port} with port 1..65535, written exactly as Go writes it (no leading zeros,
     * brackets or mapped forms). Parses without DNS; the port is not kept.
     */
    private static Inet4Address ipv4(final String endpoint) throws ParseException {
        final InetEndpoint parsed = InetEndpoint.parse(endpoint);
        if (parsed.getPort() >= 1 && InetAddresses.parse(parsed.getHost()) instanceof Inet4Address address
                && (address.getHostAddress() + ':' + parsed.getPort()).equals(endpoint))
            return address;
        throw new ParseException(Inet4Address.class, endpoint, "Not a numeric IPv4 endpoint");
    }

    /** Decodes {@code endpoint=state[,endpoint=state...]}, or null if any entry is malformed. */
    @Nullable
    private static List<Candidate> candidates(final String list) {
        final List<Candidate> candidates = new ArrayList<>();
        for (final String entry : list.split(",", -1)) {
            final String[] parts = entry.split("=", -1);
            if (parts.length != 2)
                return null;
            try {
                ipv4(parts[0]);
            } catch (final ParseException malformed) {
                return null;
            }
            final CandidateState state = switch (parts[1]) {
                case "untried" -> CandidateState.UNTRIED;
                case "trying" -> CandidateState.TRYING;
                case "active" -> CandidateState.ACTIVE;
                case "dead" -> CandidateState.DEAD;
                default -> null;
            };
            if (state == null)
                return null;
            candidates.add(new Candidate(parts[0], state));
        }
        return Collections.unmodifiableList(candidates);
    }

    private static Result result(final int code) {
        return switch (code) {
            case 0 -> Result.ACCEPTED;
            case 1 -> Result.STALE;
            case -1 -> Result.NOT_LIVE;
            case -2 -> Result.REJECTED;
            default -> throw new IllegalStateException("Unknown native rotation result " + code);
        };
    }
}

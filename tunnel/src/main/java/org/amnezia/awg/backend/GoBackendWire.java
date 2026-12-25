/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendSession.PeerPlan;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import androidx.annotation.Nullable;

/**
 * Java side of the libwg-go rotation wire format: the start spec, claimed request rows,
 * resolution lists and native result codes. The grammar belongs to {@code rotation.Control} in
 * libwg-go; the result codes are listed on the declarations in {@link org.amnezia.awg.GoBackend}.
 */
@NonNullForAll
final class GoBackendWire {
    /** A native request to re-resolve one peer's endpoint, identified by its token. */
    record Request(Key key, long token) { }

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
     * Returns the distinct numeric {@code address:port} endpoints for {@code addresses}, in order
     * and capped at {@link GoBackendSession#MAX_CANDIDATES}.
     */
    static List<String> endpoints(final InetEndpoint endpoint, final List<Inet4Address> addresses) {
        final List<String> endpoints = new ArrayList<>();
        for (final Inet4Address address : addresses) {
            final String numeric = address.getHostAddress() + ':' + endpoint.getPort();
            if (!endpoints.contains(numeric))
                endpoints.add(numeric);
            if (endpoints.size() == GoBackendSession.MAX_CANDIDATES)
                break;
        }
        return Collections.unmodifiableList(endpoints);
    }

    /** Starts rotation with the probe source as the header and one row per peer plan. */
    Result startRotation(final int handle, final Inet4Address source, final Map<Key, PeerPlan> plans) {
        final StringBuilder spec = new StringBuilder().append(source.getHostAddress()).append('\n');
        plans.forEach((key, plan) -> spec.append(key.toHex()).append('\t')
                .append(plan.target().getHostAddress()).append('\t')
                .append(plan.endpoint().isResolved() ? '0' : '1').append('\t')
                .append(String.join(",", endpoints(plan.endpoint(), plan.initialCandidates()))).append('\n'));
        return result(jni.startRotation(handle, spec.toString()));
    }

    /**
     * Claims pending requests. Returns null once the handle is not live; malformed rows are
     * reported and skipped.
     */
    @Nullable List<Request> pollRequests(final int handle) {
        final String rows = jni.pollRotationRequests(handle);
        if (rows == null)
            return null;
        final List<Request> requests = new ArrayList<>();
        if (rows.isEmpty())
            return requests;
        for (final String row : rows.split("\n")) {
            final int separator = row.indexOf('\t');
            if (separator < 0)
                continue;
            try {
                requests.add(new Request(Key.fromHex(row.substring(0, separator)),
                        Long.parseLong(row.substring(separator + 1))));
            } catch (final KeyFormatException | NumberFormatException malformed) {
                warn.log("Ignoring malformed native rotation request", malformed);
            }
        }
        return requests;
    }

    /** Answers a request; an empty {@code endpoints} list keeps the native candidates. */
    Result submit(final int handle, final Request request, final List<String> endpoints) {
        return result(jni.submitResolution(handle, request.key().toHex(), request.token(), String.join(",", endpoints)));
    }

    /** Retires pending tokens and restarts probing of the applied endpoints. */
    Result reset(final int handle) {
        return result(jni.resetRotation(handle));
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

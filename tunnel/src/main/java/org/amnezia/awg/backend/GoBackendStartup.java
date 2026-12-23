/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.Attribute;
import org.amnezia.awg.config.BadConfigException;
import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.net.UnknownHostException;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.IntPredicate;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import static java.util.concurrent.TimeUnit.MILLISECONDS;

/** Startup decisions shared by the Android adapter and JVM tests. */
@NonNullForAll
final class GoBackendStartup {
    private GoBackendStartup() { }

    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    /** One monotonic deadline shared by every lookup and retry during startup. */
    static final class DnsBudget {
        private final LongSupplier elapsedMillis;
        private final long deadline;
        private final Sleeper sleeper;

        DnsBudget(final LongSupplier elapsedMillis, final Sleeper sleeper) {
            this.elapsedMillis = elapsedMillis;
            deadline = elapsedMillis.getAsLong() + 30_000;
            this.sleeper = sleeper;
        }

        <T> T await(final InetEndpoint endpoint, final Supplier<Future<T>> submit)
                throws BackendException, ExecutionException, InterruptedException {
            remaining(endpoint);
            final Future<T> job = submit.get();
            if (job == null)
                throw dnsFailure(endpoint);
            try {
                final T result = job.get(remaining(endpoint), MILLISECONDS);
                remaining(endpoint);
                return result;
            } catch (final TimeoutException e) {
                throw dnsFailure(endpoint);
            } finally {
                if (!job.isDone())
                    job.cancel(true);
            }
        }

        void retry(final InetEndpoint endpoint) throws BackendException, InterruptedException {
            sleeper.sleep(Math.min(1000, remaining(endpoint)));
            remaining(endpoint);
        }

        private long remaining(final InetEndpoint endpoint) throws BackendException {
            final long remaining = deadline - elapsedMillis.getAsLong();
            if (remaining <= 0)
                throw dnsFailure(endpoint);
            return remaining;
        }
    }

    static BackendException dnsFailure(final InetEndpoint endpoint) {
        return new BackendException(BackendException.Reason.DNS_RESOLUTION_FAILURE, endpoint.getHost());
    }

    /** Reads the rotating rekey timeout in seconds, or defaults to 5 when absent. */
    static long rekeyTimeoutSeconds(final Config config) throws BadConfigException {
        final String override = config.getInterface().getRekeyTimeout().orElse(null);
        if (override == null)
            return 5;
        try {
            return Attribute.parseUintRangeUpperBound(override);
        } catch (final NumberFormatException e) {
            throw new BadConfigException(BadConfigException.Section.INTERFACE,
                    BadConfigException.Location.REKEY_TIMEOUT, override, e);
        }
    }

    /** Resolves and shuffles the capped, distinct starting IPv4 addresses; empty fails startup. */
    static List<Inet4Address> initialCandidates(final InetEndpoint endpoint, final InetEndpoint.Resolver resolver)
            throws BackendException, UnknownHostException {
        final List<Inet4Address> addresses = endpoint.resolveAllIpv4(resolver, GoBackendSession.MAX_CANDIDATES);
        if (addresses.isEmpty())
            throw dnsFailure(endpoint);
        Collections.shuffle(addresses);
        return addresses;
    }

    /** Attempts to protect available transport sockets without refusing startup on failure. */
    static void protectSockets(final int v4, final int v6, final IntPredicate protect, final Consumer<String> warn) {
        if (v4 < 0 && v6 < 0)
            warn.accept("No VPN transport socket available to protect");
        if (v4 >= 0 && !protect.test(v4))
            warn.accept("Unable to protect IPv4 VPN transport socket");
        if (v6 >= 0 && !protect.test(v6))
            warn.accept("Unable to protect IPv6 VPN transport socket");
    }
}

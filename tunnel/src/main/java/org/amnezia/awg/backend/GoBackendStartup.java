/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendSession.DnsAdmission;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.net.UnknownHostException;
import java.util.Collections;
import java.util.List;
import java.util.Random;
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
        private final Consumer<String> warn;

        DnsBudget(final LongSupplier elapsedMillis, final Sleeper sleeper, final Consumer<String> warn) {
            this.elapsedMillis = elapsedMillis;
            deadline = elapsedMillis.getAsLong() + 30_000;
            this.sleeper = sleeper;
            this.warn = warn;
        }

        <T> T await(final InetEndpoint endpoint, final Key key, final Supplier<DnsAdmission<T>> submit)
                throws BackendException, ExecutionException, InterruptedException {
            Future<T> job;
            boolean warned = false;
            do {
                remaining(endpoint);
                final DnsAdmission<T> admission = submit.get();
                job = admission.job();
                // No physical attempt ran; retry admission within the same startup budget.
                if (job == null) {
                    if (!warned) {
                        warn.accept("Startup DNS for peer " + key.toHex() + ": admission refused: " + admission.refusal());
                        warned = true;
                    }
                    retry(endpoint);
                }
            } while (job == null);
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

    /** Resolves and shuffles the capped, distinct starting IPv4 addresses with {@code random}; empty fails startup. */
    static List<Inet4Address> initialCandidates(final InetEndpoint endpoint, final InetEndpoint.Resolver resolver,
                                                final Random random)
            throws BackendException, UnknownHostException {
        final List<Inet4Address> addresses = endpoint.resolveAllIpv4(resolver, GoBackendSession.MAX_CANDIDATES);
        if (addresses.isEmpty())
            throw dnsFailure(endpoint);
        Collections.shuffle(addresses, random);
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

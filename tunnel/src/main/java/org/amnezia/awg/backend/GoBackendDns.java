/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.net.UnknownHostException;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

import static java.util.concurrent.TimeUnit.MILLISECONDS;

/** Performs sequential, budgeted lookups on the peer's existing worker. */
@NonNullForAll
final class GoBackendDns {
    private GoBackendDns() { }

    /**
     * Tries lookups in network order. A slice only requests interruption: an answer returned
     * inside the overall budget still counts, and an empty result can try the next network.
     * The owner can retire the session even while a platform call ignores interruption.
     */
    static List<Inet4Address> resolve(final InetEndpoint endpoint, final List<InetEndpoint.Resolver> lookups,
                                     final long deadline, final LongSupplier elapsedMillis,
                                     final ScheduledExecutorService scheduler, final BooleanSupplier cancelled) {
        final Thread worker = Thread.currentThread();
        for (int i = 0; i < lookups.size(); ++i) {
            final long remaining = deadline - elapsedMillis.getAsLong();
            if (remaining <= 0 || cancelled.getAsBoolean() || worker.isInterrupted())
                break;
            final Slice slice = new Slice(worker);
            final long budget = Math.max(1, remaining / (lookups.size() - i));
            final Future<?> timeout = scheduler.schedule(slice::interrupt, budget, MILLISECONDS);
            final List<Inet4Address> addresses;
            try {
                addresses = endpoint.resolveAllIpv4(lookups.get(i), GoBackendSession.MAX_CANDIDATES);
            } catch (final UnknownHostException ignored) {
                continue;
            } finally {
                slice.finish(cancelled);
                timeout.cancel(false);
            }
            if (elapsedMillis.getAsLong() >= deadline || cancelled.getAsBoolean() || worker.isInterrupted())
                break;
            if (!addresses.isEmpty()) {
                Collections.shuffle(addresses);
                return addresses;
            }
        }
        return Collections.emptyList();
    }

    private static final class Slice {
        private final Thread worker;
        private boolean finished;
        private boolean interrupted;

        private Slice(final Thread worker) {
            this.worker = worker;
        }

        private synchronized void interrupt() {
            if (!finished && !worker.isInterrupted()) {
                interrupted = true;
                worker.interrupt();
            }
        }

        private synchronized void finish(final BooleanSupplier cancelled) {
            finished = true;
            // The interrupt bit cannot distinguish simultaneous signals. The owner's logical
            // cancellation is authoritative, so clearing our signal must not erase that one.
            if (interrupted && !cancelled.getAsBoolean()) {
                Thread.interrupted();
                if (cancelled.getAsBoolean())
                    worker.interrupt();
            }
        }
    }
}

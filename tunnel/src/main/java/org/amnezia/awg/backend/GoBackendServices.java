/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.Config;
import org.amnezia.awg.util.NonNullForAll;

import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;

import androidx.annotation.Nullable;

/** Owns service generations independently of the Android service adapter. */
@NonNullForAll
final class GoBackendServices<T> {
    private static final long IDLE_STOP_GRACE_SECONDS = 2;
    private volatile Pending<T> pending = new Pending<>();

    /** Captures the service generation a startup will wait for. */
    Pending<T> pending() {
        return pending;
    }

    @FunctionalInterface
    interface Startup<T> {
        void start(Pending<T> service) throws Exception;
    }

    static final class DestroyedGeneration extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        DestroyedGeneration() {
            super("VPN service stopped during startup");
        }
    }

    /** Reruns the whole startup once, and only on a destroyed captured generation. */
    void start(final Startup<T> startup) throws Exception {
        try {
            startup.start(pending());
        } catch (final DestroyedGeneration retired) {
            startup.start(pending());
        }
    }

    /** One published service or a future service waiting for onCreate. */
    static final class Pending<T> {
        private final LinkedBlockingQueue<T> completion = new LinkedBlockingQueue<>(1);
        private final FutureTask<T> result = new FutureTask<>(completion::peek);

        private void complete(final T service) {
            if (completion.offer(service))
                result.run();
        }

        @Nullable T peek() {
            return completion.peek();
        }

        T get() throws ExecutionException, InterruptedException, TimeoutException {
            return result.get(2, TimeUnit.SECONDS);
        }
    }

    /** Registration and idle checks share the monitor of the exact service token. */
    final class Generation {
        private final T service;
        @Nullable private GoBackendSession.Owner owner;
        @Nullable private Object idleStop;
        private boolean destroyed;

        Generation(final T service) {
            this.service = service;
        }

        void create() {
            synchronized (GoBackendServices.this) {
                if (pending.peek() != null)
                    pending = new Pending<>();
                pending.complete(service);
            }
        }

        void checkAlive() {
            synchronized (service) {
                if (destroyed)
                    throw new DestroyedGeneration();
            }
        }

        void requireAccepted(final boolean accepted, final String rejection) {
            if (!accepted) {
                checkAlive();
                throw new IllegalStateException(rejection);
            }
        }

        GoBackendSession register(final GoBackendSession.Owner newOwner, final Tunnel tunnel, final Config config) {
            synchronized (service) {
                checkAlive();
                final GoBackendSession session = newOwner.begin(service, tunnel, config);
                owner = newOwner;
                idleStop = null;
                return session;
            }
        }

        /** Give a queued UP time to register before clearing Android's started service state. */
        void scheduleStopIfIdle(final ScheduledExecutorService scheduler, final Executor callbacks,
                                final BooleanSupplier idle, final Runnable stop) {
            synchronized (service) {
                if (destroyed || !idle.getAsBoolean())
                    return;
                final Object request = new Object();
                idleStop = request;
                scheduler.schedule(() -> callbacks.execute(() -> {
                    synchronized (service) {
                        if (idleStop != request)
                            return;
                        idleStop = null;
                        if (!destroyed && idle.getAsBoolean())
                            stop.run();
                    }
                }), IDLE_STOP_GRACE_SECONDS, TimeUnit.SECONDS);
            }
        }

        /** Retires this generation and prepares a fresh future before a rejected startup can retry. */
        void destroy() {
            final Runnable finish;
            synchronized (service) {
                if (destroyed)
                    return;
                destroyed = true;
                idleStop = null;
                finish = owner == null ? null : owner.retireService(service);
                synchronized (GoBackendServices.this) {
                    if (pending.peek() == service)
                        pending = new Pending<>();
                }
            }
            if (finish != null)
                finish.run();
        }
    }
}

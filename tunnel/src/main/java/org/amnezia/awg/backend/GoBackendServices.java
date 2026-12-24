/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.Config;
import org.amnezia.awg.util.NonNullForAll;

import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;

import androidx.annotation.Nullable;

/** Owns service generations independently of the Android service adapter. */
@NonNullForAll
final class GoBackendServices<T> {
    private volatile Pending<T> pending = new Pending<>();

    /** Captures the service generation a startup will wait for. */
    Pending<T> pending() {
        return pending;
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
                    throw new IllegalStateException("VPN service stopped during startup");
            }
        }

        GoBackendSession register(final GoBackendSession.Owner newOwner, final Tunnel tunnel, final Config config) {
            synchronized (service) {
                checkAlive();
                final GoBackendSession session = newOwner.begin(service, tunnel, config);
                owner = newOwner;
                return session;
            }
        }

        void stopIfIdle(final BooleanSupplier idle, final Runnable stop) {
            synchronized (service) {
                // stopSelf is a request; registration remains valid until onDestroy.
                if (!destroyed && idle.getAsBoolean())
                    stop.run();
            }
        }

        void destroy() {
            final GoBackendSession.Owner lastOwner;
            synchronized (service) {
                destroyed = true;
                lastOwner = owner;
            }
            synchronized (GoBackendServices.this) {
                if (pending.peek() == service)
                    pending = new Pending<>();
            }
            if (lastOwner != null)
                lastOwner.destroyService(service);
        }
    }
}

/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;

import androidx.annotation.Nullable;

import static java.util.concurrent.TimeUnit.MILLISECONDS;

/** Owns one native handle and the Java jobs that may act on it. */
@NonNullForAll
final class GoBackendSession {
    static final int MAX_CANDIDATES = 16;
    static final long DNS_TIMEOUT_MILLIS = 5000;
    private static final long POLL_MILLIS = 1000;

    /** Initial, already resolved rotation settings for a single peer. */
    record PeerPlan(InetEndpoint endpoint, Inet4Address target, List<Inet4Address> initialCandidates) {
        /** Captures the initial candidate order independently of the caller. */
        PeerPlan {
            initialCandidates = Collections.unmodifiableList(new ArrayList<>(initialCandidates));
        }
    }

    /** Handle-scoped operations; retired handles are never reused by the native table. */
    interface Native {
        /** Closes the device and stops native rotation. */
        void turnOff(int handle);
        /** Starts native rotation using the {@code Control.Start} wire format. */
        int startRotation(int handle, String spec);
        /** Claims rotation requests; ordinary live devices return empty, closed devices return null. */
        @Nullable String pollRotationRequests(int handle);
        /** Returns zero only when the native controller accepts this token and answer. */
        int submitResolution(int handle, String publicKeyHex, long token, String endpoints);
        /** Retires pending tokens and restarts probing of the applied endpoints. */
        int resetRotation(int handle);
        /** Reads a UAPI snapshot, or null when the handle cannot provide one. */
        @Nullable String getConfig(int handle);
    }

    /** Resolves an endpoint off the owner lock and scheduler, returning empty on no usable answer. */
    @FunctionalInterface
    interface Resolver {
        /** The cancellation supplier distinguishes a retired job from an expired DNS slice. */
        List<Inet4Address> resolve(InetEndpoint endpoint, BooleanSupplier cancelled);
    }

    /** Reports backend warnings with the original cause when there is one. */
    interface Warning {
        /** Records a warning; {@code cause} is null when there is no exception. */
        void log(String message, @Nullable Throwable cause);
    }

    /** An admitted job, or a refusal reason for the caller to report. */
    record DnsAdmission<T>(@Nullable Future<T> job, @Nullable String refusal) { }

    /** Serializes ownership, not native I/O. Executors live for the backend, not for a session. */
    static final class Owner {
        private final Object lock = new Object();
        private final Native nativeCalls;
        private final Resolver resolver;
        private final ScheduledExecutorService scheduler;
        private final ExecutorService dnsExecutor;
        private final Executor callbackExecutor;
        private final StatusCallback statusCallback;
        private final BiConsumer<Object, BooleanSupplier> serviceStopper;
        private final Warning warn;
        private final Map<Key, DnsJob<?>> dnsJobs = new HashMap<>();
        // Keep a published generation only while it is current or its DOWN is awaiting delivery.
        private final Map<Tunnel, GoBackendSession> latestPublished = new IdentityHashMap<>();
        @Nullable private GoBackendSession active;

        /**
         * The callback executor delivers callbacks serially in submission order. The service
         * stopper must test idleness while excluding registration on that service.
         */
        Owner(final Native nativeCalls, final Resolver resolver, final ScheduledExecutorService scheduler,
              final ExecutorService dnsExecutor, final Executor callbackExecutor,
              final StatusCallback statusCallback, final BiConsumer<Object, BooleanSupplier> serviceStopper,
              final Warning warn) {
            this.nativeCalls = nativeCalls;
            this.resolver = resolver;
            this.scheduler = scheduler;
            this.dnsExecutor = dnsExecutor;
            this.callbackExecutor = callbackExecutor;
            this.statusCallback = statusCallback;
            this.serviceStopper = serviceStopper;
            this.warn = warn;
        }

        /** Shares a capped, zero-queue pool between startup and re-resolution. */
        static ThreadPoolExecutor newDnsExecutor() {
            return new ThreadPoolExecutor(0, 32, 60_000, MILLISECONDS, new SynchronousQueue<>());
        }

        /** Admits work without waiting; callers decide how to report or retry refusals. */
        <T> DnsAdmission<T> submitDns(final Key key, final Callable<T> lookup) {
            synchronized (lock) {
                if (dnsJobs.containsKey(key))
                    return new DnsAdmission<>(null, "key busy");
                final DnsJob<T> job = new DnsJob<>(key, lookup);
                dnsJobs.put(key, job);
                try {
                    dnsExecutor.execute(job.task);
                    return new DnsAdmission<>(job.task, null);
                } catch (final RuntimeException | Error e) {
                    dnsJobs.remove(key, job);
                    if (!(e instanceof RejectedExecutionException))
                        throw e;
                    return new DnsAdmission<>(null, "pool saturated");
                }
            }
        }

        private final class DnsJob<T> {
            private final FutureTask<T> task;
            private boolean running;

            private DnsJob(final Key key, final Callable<T> lookup) {
                task = new FutureTask<>(() -> {
                    synchronized (lock) {
                        if (dnsJobs.get(key) != this)
                            throw new CancellationException();
                        running = true;
                    }
                    try {
                        return lookup.call();
                    } finally {
                        synchronized (lock) {
                            dnsJobs.remove(key, this);
                        }
                    }
                }) {
                    @Override
                    protected void done() {
                        synchronized (lock) {
                            // Cancellation of a running Future must not release the physical slot.
                            if (!running)
                                dnsJobs.remove(key, DnsJob.this);
                        }
                    }
                };
            }
        }

        /**
         * Registers a pending session without I/O. The caller must close a previous session
         * before replacing it and serialize registration with destruction of its service token.
         */
        GoBackendSession begin(final Object serviceToken, final Tunnel tunnel, final Config config) {
            synchronized (lock) {
                if (active != null)
                    throw new IllegalStateException("A VPN session is already registered");
                active = new GoBackendSession(this, serviceToken, tunnel, config);
                return active;
            }
        }

        @FunctionalInterface
        interface Startup {
            void start(GoBackendSession session) throws Exception;
        }

        /** Reserve under the owner lock; null means ownership was lost before any replacement started. */
        @Nullable Tunnel.State replaceCurrent(final GoBackendSession original, final Tunnel tunnel, final Config config,
                                              final Startup startup) throws Exception {
            final GoBackendSession replacement;
            synchronized (lock) {
                if (active != original || !original.published)
                    return null;
                if (original.tunnel == tunnel && original.config == config)
                    return Tunnel.State.UP;
                replacement = new GoBackendSession(this, original.serviceToken, tunnel, config);
                active = replacement;
            }
            completeStartup(replacement, session -> {
                original.finishClose();
                startup.start(session);
            });
            return isCurrent(replacement) ? Tunnel.State.UP : Tunnel.State.DOWN;
        }

        /** Retires a failed startup and leaves teardown scoped to the registered service. */
        void completeStartup(final GoBackendSession session, final Startup startup) throws Exception {
            try {
                startup.start(session);
            } catch (final Exception | Error failure) {
                try {
                    closeAndRequestServiceStop(session);
                } catch (final RuntimeException | Error cleanup) {
                    failure.addSuppressed(cleanup);
                }
                throw failure;
            }
        }

        /** Adopts one newly returned handle, or closes it if the startup no longer owns the slot. */
        boolean attachHandle(final GoBackendSession session, final int handle) {
            if (handle < 0)
                throw new IllegalArgumentException("Cannot attach a failed native activation");
            synchronized (lock) {
                if (active == session && session.handle < 0) {
                    session.handle = handle;
                    return true;
                }
                // The same handle is already owned or was closed by this session.
                if (session.handle == handle)
                    return false;
            }
            nativeCalls.turnOff(handle);
            return false;
        }

        /** Publishes a still-pending, activated session and schedules its captured-handle jobs. */
        boolean publish(final GoBackendSession session) {
            synchronized (lock) {
                if (active != session || session.published || session.handle < 0)
                    return false;
                session.published = true;
                latestPublished.put(session.tunnel, session);
            }
            callbackExecutor.execute(() -> {
                if (isCurrent(session)) {
                    session.tunnel.onStateChange(Tunnel.State.UP);
                    statusCallback.onStatusChanged(session.tunnel, false);
                }
            });
            synchronized (lock) {
                if (active != session)
                    return false;
                session.statusPoll = scheduler.scheduleWithFixedDelay(
                        () -> session.reportFailures("Handshake poll failed", session::pollStatus),
                        0, POLL_MILLIS, MILLISECONDS);
                session.rotationPoll = scheduler.scheduleWithFixedDelay(
                        () -> session.reportFailures("Native session poll failed", session::pollRotation),
                        0, POLL_MILLIS, MILLISECONDS);
                return true;
            }
        }

        /** Returns the published session only; an incomplete startup is not UP. */
        @Nullable GoBackendSession current() {
            synchronized (lock) {
                return active != null && active.published ? active : null;
            }
        }

        /** Checks the exact published generation, not just the tunnel identity. */
        boolean isCurrent(final GoBackendSession session) {
            synchronized (lock) {
                return active == session && session.published;
            }
        }

        /** Retires only this generation; repeating cleanup is a no-op. */
        void close(final GoBackendSession session) {
            if (retire(session))
                session.finishClose();
        }

        private boolean retire(final GoBackendSession session) {
            synchronized (lock) {
                if (active != session)
                    return false;
                active = null;
                return true;
            }
        }

        /** After retiring the captured session, give the idle service a fresh stop deadline. */
        void closeAndRequestServiceStop(final GoBackendSession session) {
            if (!retire(session))
                return;
            try {
                session.finishClose();
            } finally {
                requestServiceStop(session);
            }
        }

        /** Request a deferred stop of the captured service, vetoed by any replacement. */
        void requestServiceStop(final GoBackendSession session) {
            serviceStopper.accept(session.serviceToken, () -> {
                synchronized (lock) {
                    return active == null || active.serviceToken != session.serviceToken;
                }
            });
        }

        /** Detaches this service's session so its resources can be closed outside the service monitor. */
        @Nullable Runnable retireService(final Object serviceToken) {
            final GoBackendSession session;
            synchronized (lock) {
                if (active == null || active.serviceToken != serviceToken)
                    return null;
                session = active;
                active = null;
            }
            return session::finishClose;
        }

        private void deliverDown(final GoBackendSession session) {
            callbackExecutor.execute(() -> {
                synchronized (lock) {
                    if (latestPublished.get(session.tunnel) != session)
                        return;
                    latestPublished.remove(session.tunnel);
                }
                session.tunnel.onStateChange(Tunnel.State.DOWN);
            });
        }
    }

    private static final class RotatingPeer {
        private final InetEndpoint endpoint;
        private List<String> candidates;
        private long latestToken;
        @Nullable private Resolution request;

        private RotatingPeer(final PeerPlan plan) {
            endpoint = plan.endpoint();
            candidates = endpointStrings(endpoint, plan.initialCandidates());
        }
    }

    private final class Resolution {
        private final Key key;
        private final RotatingPeer peer;
        private final long token;
        @Nullable private Future<?> task;
        @Nullable private Future<?> deadline;

        private Resolution(final Key key, final RotatingPeer peer, final long token) {
            this.key = key;
            this.peer = peer;
            this.token = token;
        }
    }

    private final Owner owner;
    private final Object serviceToken;
    private final Tunnel tunnel;
    private final Config config;
    // Owner.lock protects all mutable session and peer state. A handle, once attached, is immutable.
    private int handle = -1;
    private boolean published;
    @Nullable private Future<?> statusPoll;
    @Nullable private Future<?> rotationPoll;
    private Map<Key, RotatingPeer> peers = Map.of();

    private GoBackendSession(final Owner owner, final Object serviceToken, final Tunnel tunnel, final Config config) {
        this.owner = owner;
        this.serviceToken = serviceToken;
        this.tunnel = tunnel;
        this.config = config;
    }

    /** Returns the tunnel captured at startup. */
    Tunnel tunnel() {
        return tunnel;
    }

    Object serviceToken() {
        return serviceToken;
    }

    /** Returns the configuration captured at startup. */
    Config config() {
        return config;
    }

    /** Returns the handle snapshot, or -1 before adoption. A retired handle cannot be reused. */
    int handle() {
        synchronized (owner.lock) {
            return handle;
        }
    }

    /** Returns an immutable snapshot of each rotating peer's latest acknowledged candidates. */
    Map<Key, List<String>> candidates() {
        final Map<Key, List<String>> snapshot = new HashMap<>();
        synchronized (owner.lock) {
            peers.forEach((key, peer) -> snapshot.put(key, peer.candidates));
        }
        return Collections.unmodifiableMap(snapshot);
    }

    /** Starts native rotation for this pending handle after protection and before publication. */
    void enableRotation(final Inet4Address source, final Map<Key, PeerPlan> plans) {
        final Map<Key, RotatingPeer> rotating = new HashMap<>();
        final StringBuilder spec = new StringBuilder()
                .append(source.getHostAddress()).append('\n');
        plans.forEach((key, plan) -> {
            final RotatingPeer peer = new RotatingPeer(plan);
            rotating.put(key, peer);
            spec.append(key.toHex()).append('\t').append(plan.target().getHostAddress()).append('\t')
                    .append(plan.endpoint().isResolved() ? '0' : '1').append('\t')
                    .append(String.join(",", peer.candidates)).append('\n');
        });
        synchronized (owner.lock) {
            if (owner.active != this || published || handle < 0 || !peers.isEmpty())
                throw new IllegalStateException("Rotation requires a pending VPN session with a native handle");
        }
        final int result = owner.nativeCalls.startRotation(handle, spec.toString());
        if (result != 0)
            throw new IllegalStateException("Native rotation start failed: " + result);
        synchronized (owner.lock) {
            if (owner.active != this)
                throw new IllegalStateException("VPN session stopped during rotation start");
            peers = rotating;
        }
    }

    /** Consumes the hint if this is a rotating current session when the call starts. */
    boolean resetRotation() {
        synchronized (owner.lock) {
            if (owner.active != this || !published || peers.isEmpty())
                return false;
        }
        owner.nativeCalls.resetRotation(handle);
        return true;
    }

    private void finishClose() {
        final List<Resolution> jobs = new ArrayList<>();
        synchronized (owner.lock) {
            for (final RotatingPeer peer : peers.values()) {
                if (peer.request != null) {
                    jobs.add(peer.request);
                    peer.request = null;
                }
            }
        }
        cancel(statusPoll, false);
        cancel(rotationPoll, false);
        jobs.forEach(GoBackendSession::cancelResolution);
        try {
            if (handle >= 0)
                owner.nativeCalls.turnOff(handle);
        } finally {
            if (published)
                owner.deliverDown(this);
        }
    }

    private void pollStatus() {
        if (!owner.isCurrent(this) || GoBackendStatistics.firstHandshake(owner.nativeCalls.getConfig(handle)) <= 0)
            return;
        final Future<?> poll;
        synchronized (owner.lock) {
            poll = statusPoll;
        }
        owner.callbackExecutor.execute(() -> {
            if (owner.isCurrent(this))
                owner.statusCallback.onStatusChanged(tunnel, true);
        });
        cancel(poll, false);
    }

    private void pollRotation() {
        if (!owner.isCurrent(this))
            return;
        final String requests = owner.nativeCalls.pollRotationRequests(handle);
        if (requests == null) {
            owner.closeAndRequestServiceStop(this);
            return;
        }
        if (requests.isEmpty())
            return;
        for (final String row : requests.split("\n")) {
            final int separator = row.indexOf('\t');
            if (separator < 0)
                continue;
            try {
                final Key key = Key.fromHex(row.substring(0, separator));
                requestResolution(key, Long.parseLong(row.substring(separator + 1)));
            } catch (final KeyFormatException | NumberFormatException ignored) {
                owner.warn.log("Ignoring malformed native rotation request", ignored);
            }
        }
    }

    private void requestResolution(final Key key, final long token) {
        final Resolution job;
        synchronized (owner.lock) {
            final RotatingPeer peer = peers.get(key);
            if (owner.active != this || peer == null || peer.endpoint.isResolved() || token <= peer.latestToken)
                return;
            peer.latestToken = token;
            if (peer.request != null)
                cancelResolution(peer.request);
            job = new Resolution(key, peer, token);
            peer.request = job;
            job.task = owner.submitDns(key, () -> {
                reportFailures("Rotation DNS worker failed", () -> resolve(job));
                return null;
            }).job();
            if (job.task != null) {
                job.deadline = owner.scheduler.schedule(() -> reportFailures("Rotation DNS deadline failed",
                        () -> finishResolution(job, List.of(), true, null)), DNS_TIMEOUT_MILLIS, MILLISECONDS);
            }
        }
        if (job.task == null)
            finishResolution(job, List.of(), false, null);
    }

    private void resolve(final Resolution job) {
        synchronized (owner.lock) {
            if (owner.active != this || job.peer.request != job)
                return;
        }
        List<String> endpoints = List.of();
        Throwable failure = null;
        try {
            endpoints = endpointStrings(job.peer.endpoint,
                    owner.resolver.resolve(job.peer.endpoint, () -> isResolutionCancelled(job)));
        } catch (final RuntimeException | Error e) {
            failure = e;
        }
        finishResolution(job, endpoints, false, failure);
    }

    private boolean isResolutionCancelled(final Resolution job) {
        synchronized (owner.lock) {
            return owner.active != this || job.peer.request != job;
        }
    }

    private void finishResolution(final Resolution job, final List<String> endpoints, final boolean timedOut,
                                  @Nullable final Throwable failure) {
        if (failure != null)
            owner.warn.log("Rotation DNS failed for peer " + job.key.toHex(), failure);
        synchronized (owner.lock) {
            if (owner.active != this || job.peer.request != job)
                return;
            job.peer.request = null;
        }
        if (timedOut)
            cancel(job.task, true);
        else
            cancel(job.deadline, false);
        if (endpoints.isEmpty() && failure == null) {
            final String message = "Rotation DNS for peer " + job.key.toHex();
            if (job.task == null)
                owner.warn.log(message + ": lookup skipped: slot busy or pool saturated", null);
            else
                owner.warn.log(message + (timedOut ? " timed out" : " yielded no usable IPv4 addresses"), null);
        }
        final int result = owner.nativeCalls.submitResolution(handle, job.key.toHex(), job.token,
                String.join(",", endpoints));
        if (result == -2)
            owner.warn.log("Native rotation rejected a malformed resolution for peer " + job.key.toHex(), null);
        if (result == 0 && !endpoints.isEmpty()) {
            synchronized (owner.lock) {
                if (owner.active == this && job.peer.latestToken == job.token)
                    job.peer.candidates = endpoints;
            }
        }
    }

    private void reportFailures(final String message, final Runnable task) {
        try {
            task.run();
        } catch (final RuntimeException | Error failure) {
            owner.warn.log(message + " (handle " + handle + ')', failure);
        }
    }

    private static void cancelResolution(final Resolution job) {
        cancel(job.deadline, false);
        cancel(job.task, true);
    }

    private static void cancel(@Nullable final Future<?> task, final boolean interrupt) {
        if (task != null)
            task.cancel(interrupt);
    }

    private static List<String> endpointStrings(final InetEndpoint endpoint, final List<Inet4Address> addresses) {
        final List<String> endpoints = new ArrayList<>();
        for (final Inet4Address address : addresses) {
            final String numeric = address.getHostAddress() + ':' + endpoint.getPort();
            if (!endpoints.contains(numeric))
                endpoints.add(numeric);
            if (endpoints.size() == MAX_CANDIDATES)
                break;
        }
        return Collections.unmodifiableList(endpoints);
    }
}

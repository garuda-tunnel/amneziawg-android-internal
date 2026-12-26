/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendWire.Request;
import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.util.ArrayList;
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
import java.util.concurrent.atomic.AtomicBoolean;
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

    /**
     * Initial, already resolved rotation settings for a single peer. The ordered candidates are
     * the one startup record: the UAPI starts on {@link #applied} and the native start spec uses
     * {@link #endpoints}, so native rotation's assumption that its first candidate is applied
     * holds. The display reads native rotation's list, which starts as this one.
     */
    static final class PeerPlan {
        private final InetEndpoint endpoint;
        private final Inet4Address target;
        private final Inet4Address applied;
        private final List<String> endpoints;

        /** Captures the nonempty candidate order independently of the caller and formats it once. */
        PeerPlan(final InetEndpoint endpoint, final Inet4Address target, final List<Inet4Address> initialCandidates) {
            if (initialCandidates.isEmpty())
                throw new IllegalArgumentException("A rotating peer needs at least one candidate");
            this.endpoint = endpoint;
            this.target = target;
            applied = initialCandidates.get(0);
            endpoints = GoBackendWire.endpoints(endpoint, initialCandidates);
        }

        InetEndpoint endpoint() {
            return endpoint;
        }

        Inet4Address target() {
            return target;
        }

        /** Returns the address the startup UAPI applies: the first candidate. */
        Inet4Address applied() {
            return applied;
        }

        /** Returns the candidates as numeric endpoints in the same order. */
        List<String> endpoints() {
            return endpoints;
        }
    }

    /**
     * Handle-scoped JNI calls; retired handles are never reused by the native table. The rotation
     * calls carry the raw wire format, which only {@link GoBackendWire} encodes and decodes.
     */
    interface Native {
        /** Closes the device and stops native rotation. */
        void turnOff(int handle);
        /** Starts native rotation from a {@code Control.Start} spec. */
        int startRotation(int handle, String spec);
        /** Claims request and pass rows; ordinary live devices return empty, closed devices return null. */
        @Nullable String pollRotationRequests(int handle);
        /**
         * Reads status rows carrying the applied endpoint and candidate states; ordinary live devices
         * return empty, closed devices return null.
         */
        @Nullable String rotationStatus(int handle);
        /** Answers one request token with a comma-separated endpoint list. */
        int submitResolution(int handle, String publicKeyHex, long token, String endpoints);
        /** Retires pending tokens and restarts probing of the applied endpoints, if rotation is live. */
        void resetRotation(int handle);
        /** Reads a UAPI snapshot, or null when the handle cannot provide one. */
        @Nullable String getConfig(int handle);
    }

    /** Resolves an endpoint off the owner lock and scheduler, returning empty on no usable answer. */
    @FunctionalInterface
    interface Resolver {
        /** The cancellation supplier distinguishes a retired job from an expired DNS slice. */
        List<Inet4Address> resolve(InetEndpoint endpoint, BooleanSupplier cancelled);
    }

    /**
     * Reports backend warnings that are not about one peer's re-resolution, with the original
     * cause when there is one. Peer re-resolution lines go through {@link GoBackendLog.RotationLog}.
     */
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
        private final GoBackendWire wire;
        private final Resolver resolver;
        private final ScheduledExecutorService scheduler;
        private final ExecutorService dnsExecutor;
        private final Executor callbackExecutor;
        private final StatusCallback statusCallback;
        private final BiConsumer<Object, BooleanSupplier> serviceStopper;
        private final Warning warn;
        private final GoBackendLog.RotationLog rotationLog;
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
              final Warning warn, final GoBackendLog.RotationLog rotationLog) {
            this.nativeCalls = nativeCalls;
            wire = new GoBackendWire(nativeCalls, warn);
            this.resolver = resolver;
            this.scheduler = scheduler;
            this.dnsExecutor = dnsExecutor;
            this.callbackExecutor = callbackExecutor;
            this.statusCallback = statusCallback;
            this.serviceStopper = serviceStopper;
            this.warn = warn;
            this.rotationLog = rotationLog;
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
        private void requestServiceStop(final GoBackendSession session) {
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
        private long latestToken;
        @Nullable private Resolution request;

        private RotatingPeer(final PeerPlan plan) {
            endpoint = plan.endpoint();
        }
    }

    private final class Resolution {
        private final Request request;
        private final RotatingPeer peer;
        @Nullable private Future<?> task;
        @Nullable private Future<?> deadline;

        private Resolution(final Request request, final RotatingPeer peer) {
            this.request = request;
            this.peer = peer;
        }
    }

    private final Owner owner;
    private final Object serviceToken;
    private final Tunnel tunnel;
    private final Config config;
    // Captured at start so rotation lines keep the name the session was started under.
    private final String logTag;
    // Owner.lock protects all mutable session and peer state. A handle, once attached, is immutable.
    private int handle = -1;
    private boolean published;
    @Nullable private Future<?> statusPoll;
    @Nullable private Future<?> rotationPoll;
    private Map<Key, RotatingPeer> peers = Map.of();
    @Nullable private GoBackendLastGood lastGood;
    // Set by the thread that writes a failed pass: the store's writer, or a later startup.
    private final AtomicBoolean lastGoodWarned = new AtomicBoolean();

    private GoBackendSession(final Owner owner, final Object serviceToken, final Tunnel tunnel, final Config config) {
        this.owner = owner;
        this.serviceToken = serviceToken;
        this.tunnel = tunnel;
        this.config = config;
        logTag = GoBackendLog.tag(tunnel.getName());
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

    /**
     * Returns each rotating peer's applied endpoint and candidates with their states, read from
     * native rotation, which alone owns the list. Empty, without a native call, when the session
     * has no rotating peers, and empty when the handle is no longer live, such as during DOWN.
     */
    Map<Key, GoBackendWire.PeerStatus> rotationStatus() {
        synchronized (owner.lock) {
            if (peers.isEmpty())
                return Map.of();
        }
        final Map<Key, GoBackendWire.PeerStatus> status = owner.wire.status(handle);
        return status == null ? Map.of() : status;
    }

    /**
     * Starts native rotation for this pending handle after protection and before publication.
     * Probe passes of peers with a hostname endpoint are remembered in {@code lastGood}.
     */
    void enableRotation(final Inet4Address source, final Map<Key, PeerPlan> plans, final GoBackendLastGood lastGood) {
        final Map<Key, RotatingPeer> rotating = new HashMap<>();
        plans.forEach((key, plan) -> rotating.put(key, new RotatingPeer(plan)));
        synchronized (owner.lock) {
            if (owner.active != this || published || handle < 0 || !peers.isEmpty())
                throw new IllegalStateException("Rotation requires a pending VPN session with a native handle");
        }
        final GoBackendWire.Result result = owner.wire.startRotation(handle, source, plans);
        if (result != GoBackendWire.Result.ACCEPTED)
            throw new IllegalStateException("Native rotation start failed: " + result);
        synchronized (owner.lock) {
            if (owner.active != this)
                throw new IllegalStateException("VPN session stopped during rotation start");
            peers = rotating;
            this.lastGood = lastGood;
        }
    }

    /**
     * Passes a network-change hint to native rotation if this is a rotating current session when
     * the call starts. A session that retires during the call has nothing left to reset.
     */
    void resetRotation() {
        synchronized (owner.lock) {
            if (owner.active != this || !published || peers.isEmpty())
                return;
        }
        owner.nativeCalls.resetRotation(handle);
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
            if (handle >= 0) {
                reportFailures("Final native pass drain failed", this::drainPasses);
                owner.nativeCalls.turnOff(handle);
            }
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
        final GoBackendWire.Poll poll = owner.wire.poll(handle);
        if (poll == null) {
            owner.closeAndRequestServiceStop(this);
            return;
        }
        poll.requests().forEach(this::requestResolution);
        poll.passes().forEach(this::rememberPass);
    }

    /**
     * Claims the passes Go observed since the last poll, once, while closing and before the handle
     * is retired, so a pass seen just before DOWN is not lost. Claimed requests are dropped: the
     * session no longer answers them.
     */
    private void drainPasses() {
        synchronized (owner.lock) {
            if (peers.isEmpty())
                return;
        }
        final GoBackendWire.Poll poll = owner.wire.poll(handle);
        if (poll != null)
            poll.passes().forEach(this::rememberPass);
    }

    /**
     * Queues a pass of a hostname peer as its last-good address. Every pass claimed from this
     * session's live handle counts, including those claimed while it closes; after the handle is
     * retired native reports none. It never waits on file I/O, which runs on the store's writer,
     * and a failed write never touches the tunnel: it is warned once per session under this
     * session's tag.
     */
    private void rememberPass(final GoBackendWire.ProbePass pass) {
        final InetEndpoint endpoint;
        final GoBackendLastGood store;
        synchronized (owner.lock) {
            final RotatingPeer peer = peers.get(pass.key());
            if (peer == null || peer.endpoint.isResolved() || lastGood == null)
                return;
            endpoint = peer.endpoint;
            store = lastGood;
        }
        store.save(pass.key(), endpoint, pass.address(), failure -> {
            if (lastGoodWarned.compareAndSet(false, true))
                owner.rotationLog.warn(logTag, GoBackendLog.peer(pass.key())
                        + " - Rotation: could not save the last good endpoint", failure);
        });
    }

    private void requestResolution(final Request request) {
        final Resolution job;
        synchronized (owner.lock) {
            final RotatingPeer peer = peers.get(request.key());
            if (owner.active != this || peer == null || peer.endpoint.isResolved() || request.token() <= peer.latestToken)
                return;
            peer.latestToken = request.token();
            if (peer.request != null)
                cancelResolution(peer.request);
            job = new Resolution(request, peer);
            peer.request = job;
            job.task = owner.submitDns(request.key(), () -> {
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
            endpoints = GoBackendWire.endpoints(job.peer.endpoint,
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

    /**
     * Completes a request once: the job that still owns it decides, before any outcome line, so a
     * retired job (deadline lost, superseded or session retired) logs and submits nothing.
     */
    private void finishResolution(final Resolution job, final List<String> endpoints, final boolean timedOut,
                                  @Nullable final Throwable failure) {
        synchronized (owner.lock) {
            if (owner.active != this || job.peer.request != job)
                return;
            job.peer.request = null;
        }
        final String tag = logTag;
        final String line = GoBackendLog.peer(job.request.key()) + " - Rotation DNS: ";
        if (failure != null)
            owner.rotationLog.warn(tag, line + "kept previous list: failed", failure);
        if (timedOut)
            cancel(job.task, true);
        else
            cancel(job.deadline, false);
        final GoBackendWire.Result result = owner.wire.submit(handle, job.request, endpoints);
        if (failure == null) {
            if (result == GoBackendWire.Result.REJECTED)
                owner.rotationLog.warn(tag, line + "native rotation rejected the list as malformed", null);
            else if (!endpoints.isEmpty())
                owner.rotationLog.info(tag, line + (result == GoBackendWire.Result.ACCEPTED
                        ? "delivered " + String.join(", ", endpoints)
                        : "answer discarded, request no longer live"));
            else
                owner.rotationLog.warn(tag, line + "kept previous list: " + (job.task == null
                        ? "skipped (slot busy or pool saturated)" : timedOut ? "timeout" : "empty"), null);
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
}

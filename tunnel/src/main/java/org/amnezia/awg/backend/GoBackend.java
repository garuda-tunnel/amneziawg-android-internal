/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.OsConstants;
import android.util.Log;

import org.amnezia.awg.backend.BackendException.Reason;
import org.amnezia.awg.backend.GoBackendSession.PeerPlan;
import org.amnezia.awg.backend.GoBackendStartup.DnsBudget;
import org.amnezia.awg.backend.Tunnel.State;
import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.InetNetwork;
import org.amnezia.awg.config.Peer;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;
import org.amnezia.awg.util.SharedLibraryLoader;

import java.io.File;
import java.io.FileDescriptor;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;

import androidx.annotation.Keep;
import androidx.annotation.Nullable;

import static org.amnezia.awg.GoBackend.*;

/** Backend that uses the amneziawg-go userspace implementation to provide AmneziaWG tunnels. */
@NonNullForAll
public final class GoBackend implements Backend.LiveConfig {
    private static final int DNS_RESOLUTION_RETRIES = 10;
    private static final String TAG = "AmneziaWG/GoBackend";
    private static final GoBackendServices<VpnService> SERVICES = new GoBackendServices<>();
    @Nullable private static volatile AlwaysOnCallback alwaysOnCallback;
    private final ScheduledThreadPoolExecutor scheduler = new ScheduledThreadPoolExecutor(3);
    private final GoBackendSession.Owner sessions;
    private final Platform platform;
    private final GoBackendLastGood lastGood;
    @Nullable private volatile StatusCallback statusCallback;

    /**
     * The Android VPN service, JNI activation calls, monotonic clock, and a rotating peer's startup
     * resolver and shuffle source behind the backend's session policy. Service tokens are
     * {@link VpnService} instances in production. Ordinary peers resolve through
     * {@link InetEndpoint#getResolved()}, which JVM tests do not stub.
     */
    interface Platform {
        /** Returns whether the app already holds VPN consent. */
        boolean prepareVpn();

        /** Starts the VPN service if needed and returns its token. */
        Object startService() throws Exception;

        /** Registers a pending session with the live service generation behind {@code service}. */
        GoBackendSession register(Object service, GoBackendSession.Owner owner, Tunnel tunnel, Config config);

        /** Throws if the service generation was destroyed. */
        void checkAlive(Object service);

        /**
         * Establishes the TUN for {@code config} on {@code service}, turns the native device on and
         * protects its sockets.
         *
         * @return the native handle, which the caller owns
         */
        int activate(Object service, Tunnel tunnel, Config config, String uapi, boolean rotating) throws Exception;

        /**
         * Returns monotonic milliseconds since boot; the startup DNS budget, the re-resolution
         * deadline and statistics ages use it.
         */
        long elapsedRealtime();

        /**
         * Resolves {@code host} to all of its addresses for a rotating peer's startup lookup, on
         * the default network. Ordinary peers do not use it: they resolve through
         * {@link InetEndpoint#getResolved()}.
         */
        InetAddress[] getAllByName(String host) throws UnknownHostException;

        /** Returns the app-private directory of the last-good endpoint records. */
        File lastGoodDirectory();

        /** Returns the source that shuffles a rotating peer's startup candidates. */
        Random random();
    }

    /**
     * Composes the backend from its session owner, the Android and JNI boundary it drives, and the
     * single-threaded executor that writes last-good records.
     */
    GoBackend(final GoBackendSession.Owner sessions, final Platform platform, final Executor lastGoodWriter) {
        this.sessions = sessions;
        this.platform = platform;
        lastGood = new GoBackendLastGood(platform.lastGoodDirectory(), lastGoodWriter, FileDescriptor::sync);
    }

    /** Creates a backend which owns the shared poll scheduler, DNS workers and last-good writer. */
    public GoBackend(final Context context) {
        SharedLibraryLoader.loadSharedLibrary(context, "wg-go");
        platform = new AndroidPlatform(context);
        lastGood = new GoBackendLastGood(platform.lastGoodDirectory(), Executors.newSingleThreadExecutor(task -> {
            final Thread thread = new Thread(task, "AmneziaWG last-good writer");
            thread.setDaemon(true);
            return thread;
        }), FileDescriptor::sync);
        scheduler.setRemoveOnCancelPolicy(true);
        final Handler main = new Handler(Looper.getMainLooper());
        sessions = new GoBackendSession.Owner(new NativeCalls(),
                (endpoint, cancelled) -> resolveOnUnderlyingNetwork(context, endpoint, cancelled), scheduler,
                GoBackendSession.Owner.newDnsExecutor(), main::post, (tunnel, connected) -> {
                    final StatusCallback callback = statusCallback;
                    if (callback != null)
                        callback.onStatusChanged(tunnel, connected);
                }, (service, idle) -> ((VpnService) service).scheduleStopIfIdle(scheduler, main::post, idle),
                (message, cause) -> Log.w(TAG, message, cause),
                new GoBackendLog.RotationLog() {
                    @Override public void info(final String tag, final String message) { Log.i(tag, message); }

                    @Override public void warn(final String tag, final String message, @Nullable final Throwable cause) {
                        Log.w(tag, message, cause);
                    }
                });
    }

    /** Registers a callback for service starts initiated by the system's Always-on VPN mode. */
    public static void setAlwaysOnCallback(final AlwaysOnCallback callback) {
        alwaysOnCallback = callback;
    }

    /** Returns the name of the published tunnel, if any. */
    @Override
    public Set<String> getRunningTunnelNames() {
        final GoBackendSession session = sessions.current();
        return session == null ? Collections.emptySet() : Collections.singleton(session.tunnel().getName());
    }

    /** Reports UP only for the exact tunnel that owns the published session. */
    @Override
    public State getState(final Tunnel tunnel) {
        return currentSession(tunnel) == null ? State.DOWN : State.UP;
    }

    /** Returns the config of this exact tunnel's published session. */
    @Override
    @Nullable
    public Config getActiveConfig(final Tunnel tunnel) {
        final GoBackendSession session = currentSession(tunnel);
        return session == null ? null : session.config();
    }

    /** Returns a statistics snapshot valid only while its source session is current. */
    @Override
    public Statistics getStatistics(final Tunnel tunnel) {
        final GoBackendSession session = currentSession(tunnel);
        if (session == null)
            return new Statistics(platform::elapsedRealtime, () -> false);
        final String uapi = awgGetConfig(session.handle());
        return GoBackendStatistics.parse(uapi == null ? "" : uapi, session.rotationStatus(),
                platform::elapsedRealtime, () -> sessions.isCurrent(session));
    }

    /**
     * Returns the first peer's handshake time in seconds (>= 0), -1 if absent, -2 if unreadable,
     * or -3 if this tunnel has no published session.
     */
    @Override
    public long getLastHandshake(final Tunnel tunnel) {
        final GoBackendSession session = currentSession(tunnel);
        return session == null ? -3 : GoBackendStatistics.firstHandshake(awgGetConfig(session.handle()));
    }

    /** Sets the connection status callback, delivered on the main executor. */
    @Override
    public void setStatusCallback(@Nullable final StatusCallback callback) {
        statusCallback = callback;
    }

    /**
     * Gives this tunnel's current rotating session a network-change hint instead of a restart. A
     * tunnel without such a session ignores it.
     */
    public void resetEndpointRotation(final Tunnel tunnel) {
        final GoBackendSession session = currentSession(tunnel);
        if (session != null)
            session.resetRotation();
    }

    @Nullable
    private GoBackendSession currentSession(final Tunnel tunnel) {
        final GoBackendSession session = sessions.current();
        return session != null && session.tunnel() == tunnel ? session : null;
    }

    private List<Inet4Address> resolveInitialCandidates(final DnsBudget budget, final Key key,
                                                      final InetEndpoint endpoint)
            throws BackendException, ExecutionException, InterruptedException {
        for (int attempt = 1; ; ++attempt) {
            try {
                if (endpoint.isResolved())
                    return GoBackendStartup.initialCandidates(endpoint, platform::getAllByName, platform.random());
                return budget.await(endpoint, key, () -> sessions.submitDns(key,
                        () -> GoBackendStartup.initialCandidates(endpoint, platform::getAllByName, platform.random())));
            } catch (final ExecutionException e) {
                if (e.getCause() instanceof BackendException failure)
                    throw failure;
                if (!(e.getCause() instanceof UnknownHostException))
                    throw e;
                if (attempt >= DNS_RESOLUTION_RETRIES)
                    throw GoBackendStartup.dnsFailure(endpoint);
                retryDns(budget, endpoint);
            } catch (final UnknownHostException impossible) {
                // Numeric endpoints do not invoke the resolver.
                throw new IllegalStateException("Unable to parse a previously resolved endpoint", impossible);
            }
        }
    }

    private Map<Peer, InetEndpoint> resolveOrdinaryEndpoints(final DnsBudget budget, final Config config,
                                                             final Map<Key, PeerPlan> rotation)
            throws BackendException, ExecutionException, InterruptedException {
        final Map<Peer, InetEndpoint> resolved = new HashMap<>();
        dnsRetry: for (int i = 0; i < DNS_RESOLUTION_RETRIES; ++i) {
            for (final Peer peer : config.getPeers()) {
                final InetEndpoint endpoint = peer.getEndpoint().orElse(null);
                final Key key = peer.getPublicKey();
                if (endpoint == null || rotation.containsKey(key) || resolved.containsKey(peer))
                    continue;
                final Optional<InetEndpoint> answer = endpoint.isResolved() ? Optional.of(endpoint)
                        : budget.await(endpoint, key, () -> sessions.submitDns(key, endpoint::getResolved));
                if (answer.isEmpty()) {
                    if (i == DNS_RESOLUTION_RETRIES - 1)
                        throw GoBackendStartup.dnsFailure(endpoint);
                    retryDns(budget, endpoint);
                    continue dnsRetry;
                }
                resolved.put(peer, answer.get());
            }
            break;
        }
        return resolved;
    }

    private static void retryDns(final DnsBudget budget, final InetEndpoint endpoint)
            throws BackendException, InterruptedException {
        Log.w(TAG, "DNS host \"" + endpoint.getHost() + "\" failed to resolve; trying again");
        budget.retry(endpoint);
    }

    /**
     * Resolves on underlying INTERNET + NOT_VPN networks with validated ones first. The advisory
     * slices do not discard a valid answer within the total budget, or run another lookup while
     * Android is still resolving on the peer's worker.
     */
    private List<Inet4Address> resolveOnUnderlyingNetwork(final Context context, final InetEndpoint endpoint,
                                                         final BooleanSupplier cancelled) {
        final long deadline = platform.elapsedRealtime() + GoBackendSession.DNS_TIMEOUT_MILLIS;
        final ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        final List<InetEndpoint.Resolver> validated = new ArrayList<>();
        final List<InetEndpoint.Resolver> unvalidated = new ArrayList<>();
        if (connectivity != null) {
            for (final Network network : connectivity.getAllNetworks()) {
                final NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                if (capabilities != null && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                            ? validated : unvalidated).add(network::getAllByName);
                }
            }
        }
        validated.addAll(unvalidated);
        return GoBackendDns.resolve(endpoint, validated, deadline, platform::elapsedRealtime, scheduler, cancelled);
    }

    /** Returns the amneziawg-go library version. */
    @Override
    public String getVersion() {
        return awgVersion();
    }

    /** Applies an explicit state change, rolling back a failed replacement to the previous config. */
    @Override
    public State setState(final Tunnel tunnel, State state, @Nullable final Config config) throws Exception {
        final GoBackendSession original = sessions.current();
        final boolean wasUp = original != null && original.tunnel() == tunnel;
        if (state == State.TOGGLE)
            state = wasUp ? State.DOWN : State.UP;
        if (state == State.UP) {
            if (config == null)
                throw new BackendException(Reason.TUNNEL_MISSING_CONFIG);
            if (original != null) {
                final State result = replaceLiveSession(original, tunnel, config);
                if (result != null)
                    return result;
                if (sessions.current() != null)
                    return State.DOWN;
            }
            if (!platform.prepareVpn())
                throw new BackendException(Reason.VPN_NOT_AUTHORIZED);
            startOnce(platform.startService(), tunnel, config);
        } else if (wasUp) {
            sessions.closeAndRequestServiceStop(original);
        }
        return getState(tunnel);
    }

    @Override
    public State updateConfigIfUp(final Tunnel tunnel, final Config config) throws Exception {
        final GoBackendSession original = sessions.current();
        if (original == null || original.tunnel() != tunnel)
            return State.DOWN;
        final State result = replaceLiveSession(original, tunnel, config);
        return result != null ? result : State.DOWN;
    }

    /** Null means the original session was no longer current when replacement was requested. */
    @Nullable private State replaceLiveSession(final GoBackendSession original, final Tunnel tunnel,
                                               final Config config) throws Exception {
        try {
            return sessions.replaceCurrent(original, tunnel, config, this::startRegistered);
        } catch (final Exception failure) {
            if (sessions.current() == null) {
                try {
                    // Rollback cannot reclaim the VPN slot or start a new service.
                    startOnce(original.serviceToken(), original.tunnel(), original.config());
                } catch (final Exception rollback) {
                    failure.addSuppressed(rollback);
                }
            }
            throw failure;
        }
    }

    private void startOnce(final Object service, final Tunnel tunnel, final Config config) throws Exception {
        sessions.completeStartup(platform.register(service, sessions, tunnel, config), this::startRegistered);
    }

    private void startRegistered(final GoBackendSession session) throws Exception {
        final Object service = session.serviceToken();
        final Config config = session.config();
        Log.i(TAG, "Bringing tunnel " + session.tunnel().getName() + " UP");
        final boolean rotating = config.hasEndpointRotationProbe();
        final Map<Key, PeerPlan> plans = new HashMap<>();
        final DnsBudget budget = new DnsBudget(platform::elapsedRealtime, Thread::sleep,
                warning -> Log.w(TAG, warning));
        for (final Peer peer : config.getPeers()) {
            final Inet4Address target = peer.getEndpointRotationProbe().orElse(null);
            if (target == null)
                continue;
            final InetEndpoint endpoint = peer.getEndpoint().orElseThrow();
            List<Inet4Address> candidates = resolveInitialCandidates(budget, peer.getPublicKey(), endpoint);
            if (!endpoint.isResolved())
                candidates = lastGood.orderAtStartup(peer.getPublicKey(), endpoint, candidates);
            plans.put(peer.getPublicKey(), new PeerPlan(endpoint, target, candidates));
        }
        final Map<Peer, InetEndpoint> resolved = resolveOrdinaryEndpoints(budget, config, plans);
        final Map<Key, Inet4Address> applied = new HashMap<>();
        plans.forEach((key, plan) -> applied.put(key, plan.applied()));
        final String uapi = config.toAwgUserspaceStringWithResolvedEndpoints(applied, resolved);
        platform.checkAlive(service);
        final int handle = platform.activate(service, session.tunnel(), config, uapi, rotating);
        if (!sessions.attachHandle(session, handle))
            throw new IllegalStateException("VPN session stopped during activation");
        if (rotating) {
            final Inet4Address source = config.getInterface().getAddresses().stream()
                    .map(InetNetwork::getAddress).filter(Inet4Address.class::isInstance)
                    .map(Inet4Address.class::cast).findFirst().orElseThrow();
            session.enableRotation(source, plans, lastGood);
        }
        if (!sessions.publish(session))
            throw new IllegalStateException("VPN session stopped during startup");
    }

    private static final class AndroidPlatform implements Platform {
        private final Context context;
        private final Random random = new Random();

        private AndroidPlatform(final Context context) {
            this.context = context;
        }

        @Override
        public File lastGoodDirectory() {
            return new File(context.getFilesDir(), "rotation-last-good");
        }

        @Override
        public Random random() {
            return random;
        }

        @Override
        public boolean prepareVpn() {
            return VpnService.prepare(context) == null;
        }

        @Override
        public Object startService() throws Exception {
            final GoBackendServices.Pending<VpnService> serviceFuture = SERVICES.pending();
            if (serviceFuture.peek() == null) {
                Log.d(TAG, "Requesting to start VpnService");
                context.startService(new Intent(context, VpnService.class));
            }
            try {
                return serviceFuture.get();
            } catch (final TimeoutException e) {
                final Exception failure = new BackendException(Reason.UNABLE_TO_START_VPN);
                failure.initCause(e);
                throw failure;
            }
        }

        @Override
        public GoBackendSession register(final Object service, final GoBackendSession.Owner owner,
                                         final Tunnel tunnel, final Config config) {
            return ((VpnService) service).generation.register(owner, tunnel, config);
        }

        @Override
        public void checkAlive(final Object service) {
            ((VpnService) service).generation.checkAlive();
        }

        @Override
        public int activate(final Object service, final Tunnel tunnel, final Config config, final String uapi,
                            final boolean rotating) throws Exception {
            final VpnService vpn = (VpnService) service;
            final VpnService.Builder builder = vpn.getBuilder();
            builder.setSession(tunnel.getName());
            for (final String application : config.getInterface().getExcludedApplications())
                builder.addDisallowedApplication(application);
            for (final String application : config.getInterface().getIncludedApplications())
                builder.addAllowedApplication(application);
            for (final InetNetwork address : config.getInterface().getAddresses())
                builder.addAddress(address.getAddress(), address.getMask());
            for (final InetAddress address : config.getInterface().getDnsServers())
                builder.addDnsServer(address.getHostAddress());
            for (final String domain : config.getInterface().getDnsSearchDomains())
                builder.addSearchDomain(domain);

            boolean sawDefaultRoute = false;
            for (final Peer peer : config.getPeers()) {
                for (final InetNetwork address : peer.getAllowedIps()) {
                    if (address.getMask() == 0)
                        sawDefaultRoute = true;
                    builder.addRoute(address.getAddress(), address.getMask());
                }
            }
            // Keep the original kill-switch behavior.
            if (!(sawDefaultRoute && config.getPeers().size() == 1)) {
                builder.allowFamily(OsConstants.AF_INET);
                builder.allowFamily(OsConstants.AF_INET6);
            }
            builder.setMtu(config.getInterface().getMtu().orElse(1280));
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                builder.setMetered(false);
            vpn.setUnderlyingNetworks(null);
            builder.setBlocking(true);
            try (final ParcelFileDescriptor tun = builder.establish()) {
                if (tun == null)
                    throw new BackendException(Reason.TUN_CREATION_ERROR);
                Log.d(TAG, "Go backend " + awgVersion());
                final int handle = awgTurnOn(tunnel.getName(), tun.detachFd(), uapi, rotating);
                if (handle < 0)
                    throw new BackendException(Reason.GO_ACTIVATION_ERROR_CODE, handle);
                // Startup still owns handle cleanup; native protection pins its transport sockets.
                try {
                    awgProtectSockets(handle, vpn);
                } catch (final RuntimeException | Error failure) {
                    try {
                        awgTurnOff(handle);
                    } catch (final RuntimeException | Error cleanup) {
                        failure.addSuppressed(cleanup);
                    }
                    throw failure;
                }
                return handle;
            }
        }

        @Override
        public long elapsedRealtime() {
            return SystemClock.elapsedRealtime();
        }

        @Override
        public InetAddress[] getAllByName(final String host) throws UnknownHostException {
            return InetAddress.getAllByName(host);
        }
    }

    /** Callback invoked for system-initiated Always-on VPN starts. */
    public interface AlwaysOnCallback {
        /** Signals the manager to restore the configured Always-on tunnel. */
        void alwaysOnTriggered();
    }

    private static final class NativeCalls implements GoBackendSession.Native {
        @Override public void turnOff(final int handle) { awgTurnOff(handle); }
        @Override public int startRotation(final int handle, final String spec) { return awgStartRotation(handle, spec); }
        @Override @Nullable public String pollRotationRequests(final int handle) { return awgPollRotationRequests(handle); }
        @Override @Nullable public String rotationStatus(final int handle) { return awgGetRotationStatus(handle); }
        @Override public int submitResolution(final int handle, final String key, final long token, final String endpoints) {
            return awgSubmitRotationResolution(handle, key, token, endpoints);
        }
        @Override public void resetRotation(final int handle) { awgResetRotation(handle); }
        @Override @Nullable public String getConfig(final int handle) { return awgGetConfig(handle); }
    }

    /** Android service generation used as the session registration token. */
    public static class VpnService extends android.net.VpnService {
        private final GoBackendServices<VpnService>.Generation generation = SERVICES.new Generation(this);

        /** Creates a builder bound to this service generation. */
        public Builder getBuilder() {
            return new Builder();
        }

        @Keep
        private void protectSockets(final int v4, final int v6) {
            GoBackendStartup.protectSockets(v4, v6, this::protect, warning -> Log.w(TAG, warning));
        }

        private void scheduleStopIfIdle(final ScheduledExecutorService scheduler, final Executor callbacks,
                                        final BooleanSupplier idle) {
            generation.scheduleStopIfIdle(scheduler, callbacks, idle, this::stopSelf);
        }

        @Override
        public void onCreate() {
            super.onCreate();
            generation.create();
        }

        @Override
        public void onDestroy() {
            try {
                generation.destroy();
            } finally {
                super.onDestroy();
            }
        }

        @Override
        public int onStartCommand(@Nullable final Intent intent, final int flags, final int startId) {
            if (intent == null || intent.getComponent() == null || !intent.getComponent().getPackageName().equals(getPackageName())) {
                Log.d(TAG, "Service started by Always-on VPN feature");
                final AlwaysOnCallback callback = alwaysOnCallback;
                if (callback != null)
                    callback.alwaysOnTriggered();
            }
            return super.onStartCommand(intent, flags, startId);
        }
    }
}

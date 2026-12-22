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
import org.amnezia.awg.backend.Tunnel.State;
import org.amnezia.awg.config.Attribute;
import org.amnezia.awg.config.BadConfigException;
import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.InetNetwork;
import org.amnezia.awg.config.Peer;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;
import org.amnezia.awg.util.SharedLibraryLoader;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import androidx.annotation.Nullable;

import static org.amnezia.awg.GoBackend.*;

/** Backend that uses the amneziawg-go userspace implementation to provide AmneziaWG tunnels. */
@NonNullForAll
public final class GoBackend implements Backend {
    private static final int DNS_RESOLUTION_RETRIES = 10;
    private static final String TAG = "AmneziaWG/GoBackend";
    private static final Object SERVICE_LOCK = new Object();
    @Nullable private static volatile AlwaysOnCallback alwaysOnCallback;
    private static volatile ServiceFuture vpnService = new ServiceFuture();
    private final Context context;
    private final ScheduledThreadPoolExecutor scheduler = new ScheduledThreadPoolExecutor(3);
    private final GoBackendSession.Owner sessions;
    @Nullable private volatile StatusCallback statusCallback;

    /** Creates a backend which owns the shared poll scheduler and DNS workers. */
    public GoBackend(final Context context) {
        SharedLibraryLoader.loadSharedLibrary(context, "wg-go");
        this.context = context;
        scheduler.setRemoveOnCancelPolicy(true);
        final Handler main = new Handler(Looper.getMainLooper());
        sessions = new GoBackendSession.Owner(new NativeCalls(), this::resolveOnUnderlyingNetwork,
                scheduler, Executors.newCachedThreadPool(), main::post, (tunnel, connected) -> {
                    final StatusCallback callback = statusCallback;
                    if (callback != null)
                        callback.onStatusChanged(tunnel, connected);
                }, warning -> Log.w(TAG, warning));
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

    /** Returns a statistics snapshot valid only while its source session is current. */
    @Override
    public Statistics getStatistics(final Tunnel tunnel) {
        final GoBackendSession session = currentSession(tunnel);
        if (session == null)
            return new Statistics(SystemClock::elapsedRealtime, () -> false);
        final String uapi = awgGetConfig(session.handle());
        return GoBackendStatistics.parse(uapi == null ? "" : uapi, session.candidates(),
                SystemClock::elapsedRealtime, () -> sessions.isCurrent(session));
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
     * Gives the exact current rotating session a network-change hint. A true result consumes the
     * hint even if the handle disappears while it is being delivered; do not restart on that race.
     */
    public boolean resetEndpointRotation(final Tunnel tunnel) {
        final GoBackendSession session = currentSession(tunnel);
        return session != null && session.resetRotation();
    }

    @Nullable
    private GoBackendSession currentSession(final Tunnel tunnel) {
        final GoBackendSession session = sessions.current();
        return session != null && session.tunnel() == tunnel ? session : null;
    }

    private List<Inet4Address> resolveInitialCandidates(final InetEndpoint endpoint)
            throws BackendException, InterruptedException {
        for (int attempt = 1; ; ++attempt) {
            final List<Inet4Address> addresses;
            try {
                addresses = endpoint.resolveAllIpv4(InetAddress::getAllByName, GoBackendSession.MAX_CANDIDATES);
            } catch (final UnknownHostException e) {
                if (attempt >= DNS_RESOLUTION_RETRIES)
                    throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, endpoint.getHost());
                logDnsRetry(endpoint);
                continue;
            }
            if (addresses.isEmpty())
                throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, endpoint.getHost());
            Collections.shuffle(addresses);
            return addresses;
        }
    }

    private void resolveOrdinaryEndpoints(final Config config, final Map<Key, PeerPlan> rotation)
            throws BackendException, InterruptedException {
        dnsRetry: for (int i = 0; i < DNS_RESOLUTION_RETRIES; ++i) {
            for (final Peer peer : config.getPeers()) {
                final InetEndpoint endpoint = peer.getEndpoint().orElse(null);
                if (endpoint == null || rotation.containsKey(peer.getPublicKey()))
                    continue;
                if (endpoint.getResolved().isEmpty()) {
                    if (i == DNS_RESOLUTION_RETRIES - 1)
                        throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, endpoint.getHost());
                    logDnsRetry(endpoint);
                    continue dnsRetry;
                }
            }
            break;
        }
    }

    private static void logDnsRetry(final InetEndpoint endpoint) throws InterruptedException {
        Log.w(TAG, "DNS host \"" + endpoint.getHost() + "\" failed to resolve; trying again");
        Thread.sleep(1000);
    }

    private static long rekeyTimeoutSeconds(final Config config) throws BadConfigException {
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

    /**
     * Uses only underlying INTERNET + NOT_VPN networks, preferring validated ones. Each attempt
     * runs inline on the peer worker so a platform call that ignores interrupt cannot overlap
     * another lookup for that peer. A quick failure leaves time for later networks.
     */
    private List<Inet4Address> resolveOnUnderlyingNetwork(final InetEndpoint endpoint) {
        final long deadline = SystemClock.elapsedRealtime() + GoBackendSession.DNS_TIMEOUT_MILLIS;
        final ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        final List<Network> validated = new ArrayList<>();
        final List<Network> unvalidated = new ArrayList<>();
        if (connectivity != null) {
            for (final Network network : connectivity.getAllNetworks()) {
                final NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                if (capabilities != null && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                            ? validated : unvalidated).add(network);
                }
            }
        }
        validated.addAll(unvalidated);
        for (int i = 0; i < validated.size(); ++i) {
            final long budget = (deadline - SystemClock.elapsedRealtime()) / (validated.size() - i);
            if (budget <= 0 || Thread.currentThread().isInterrupted())
                break;
            final Network network = validated.get(i);
            final FutureTask<List<Inet4Address>> lookup = new FutureTask<>(
                    () -> endpoint.resolveAllIpv4(network::getAllByName, GoBackendSession.MAX_CANDIDATES));
            final Future<?> timeout = scheduler.schedule(() -> lookup.cancel(true), budget, TimeUnit.MILLISECONDS);
            try {
                lookup.run();
                final List<Inet4Address> addresses = lookup.get();
                if (!addresses.isEmpty()) {
                    Collections.shuffle(addresses);
                    return addresses;
                }
            } catch (final CancellationException e) {
                break;
            } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (final ExecutionException e) {
                if (!(e.getCause() instanceof UnknownHostException)) {
                    Log.w(TAG, "Underlying DNS lookup failed", e.getCause());
                    break;
                }
            } finally {
                timeout.cancel(false);
            }
        }
        return Collections.emptyList();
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
            if (wasUp && original.config() == config)
                return State.UP;
            if (original != null)
                sessions.close(original);
            try {
                start(tunnel, config);
            } catch (final Exception failure) {
                if (original != null && sessions.current() == null) {
                    try {
                        start(original.tunnel(), original.config());
                    } catch (final Exception rollback) {
                        failure.addSuppressed(rollback);
                    }
                }
                throw failure;
            }
        } else if (wasUp) {
            sessions.close(original);
            ((VpnService) original.serviceToken()).stopSelf();
        }
        return getState(tunnel);
    }

    private void start(final Tunnel tunnel, final Config config) throws Exception {
        Log.i(TAG, "Bringing tunnel " + tunnel.getName() + " UP");
        if (VpnService.prepare(context) != null)
            throw new BackendException(Reason.VPN_NOT_AUTHORIZED);

        final ServiceFuture serviceFuture = vpnService;
        if (serviceFuture.peek() == null) {
            Log.d(TAG, "Requesting to start VpnService");
            context.startService(new Intent(context, VpnService.class));
        }
        final VpnService service;
        try {
            service = serviceFuture.get();
        } catch (final TimeoutException e) {
            final Exception failure = new BackendException(Reason.UNABLE_TO_START_VPN);
            failure.initCause(e);
            throw failure;
        }

        final GoBackendSession session = service.register(this, tunnel, config);
        try {
            final boolean rotating = config.hasEndpointRotationProbe();
            final long rekeyTimeout = rotating ? rekeyTimeoutSeconds(config) : 0;
            final Map<Key, PeerPlan> plans = new HashMap<>();
            final Map<Key, Inet4Address> selected = new HashMap<>();
            for (final Peer peer : config.getPeers()) {
                final Inet4Address target = peer.getEndpointRotationProbe().orElse(null);
                if (target == null)
                    continue;
                final InetEndpoint endpoint = peer.getEndpoint().orElseThrow();
                final List<Inet4Address> candidates = resolveInitialCandidates(endpoint);
                plans.put(peer.getPublicKey(), new PeerPlan(endpoint, target, candidates));
                selected.put(peer.getPublicKey(), candidates.get(0));
            }
            resolveOrdinaryEndpoints(config, plans);
            final String uapi = config.toAwgUserspaceString(selected);
            service.checkAlive();
            activate(service, session, uapi, rotating);
            if (rotating) {
                final Inet4Address source = config.getInterface().getAddresses().stream()
                        .map(InetNetwork::getAddress).filter(Inet4Address.class::isInstance)
                        .map(Inet4Address.class::cast).findFirst().orElseThrow();
                session.enableRotation(source, rekeyTimeout, plans);
            }
            if (!sessions.publish(session))
                throw new IllegalStateException("VPN session stopped during startup");
        } catch (final Exception | Error failure) {
            try {
                sessions.close(session);
            } catch (final RuntimeException | Error cleanup) {
                failure.addSuppressed(cleanup);
            }
            throw failure;
        }
    }

    private void activate(final VpnService service, final GoBackendSession session, final String uapi,
                          final boolean rotating) throws Exception {
        final Config config = session.config();
        final Tunnel tunnel = session.tunnel();
        final VpnService.Builder builder = service.getBuilder();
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
        service.setUnderlyingNetworks(null);
        builder.setBlocking(true);
        try (final ParcelFileDescriptor tun = builder.establish()) {
            if (tun == null)
                throw new BackendException(Reason.TUN_CREATION_ERROR);
            Log.d(TAG, "Go backend " + awgVersion());
            final int handle = awgTurnOn(tunnel.getName(), tun.detachFd(), uapi, rotating);
            if (handle < 0)
                throw new BackendException(Reason.GO_ACTIVATION_ERROR_CODE, handle);
            // Until protection completes, startup owns the handle so onDestroy cannot close
            // and recycle either socket descriptor between reading and protecting it.
            try {
                protectSockets(service, handle);
            } catch (final RuntimeException | Error failure) {
                try {
                    awgTurnOff(handle);
                } catch (final RuntimeException | Error cleanup) {
                    failure.addSuppressed(cleanup);
                }
                throw failure;
            }
            if (!sessions.attachHandle(session, handle))
                throw new IllegalStateException("VPN session stopped during activation");
        }
    }

    private static void protectSockets(final VpnService service, final int handle) {
        final int socketV4 = awgGetSocketV4(handle);
        final int socketV6 = awgGetSocketV6(handle);
        if ((socketV4 < 0 && socketV6 < 0)
                || (socketV4 >= 0 && !service.protect(socketV4))
                || (socketV6 >= 0 && !service.protect(socketV6)))
            throw new IllegalStateException("Unable to protect VPN transport sockets");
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
        @Override public int submitResolution(final int handle, final String key, final long token, final String endpoints) {
            return awgSubmitRotationResolution(handle, key, token, endpoints);
        }
        @Override public int resetRotation(final int handle) { return awgResetRotation(handle); }
        @Override @Nullable public String getConfig(final int handle) { return awgGetConfig(handle); }
    }

    private static final class ServiceFuture {
        private final LinkedBlockingQueue<VpnService> completion = new LinkedBlockingQueue<>(1);
        private final FutureTask<VpnService> result = new FutureTask<>(completion::peek);

        private void complete(final VpnService service) {
            if (completion.offer(service))
                result.run();
        }

        @Nullable
        private VpnService peek() {
            return completion.peek();
        }

        private VpnService get() throws ExecutionException, InterruptedException, TimeoutException {
            return result.get(2, TimeUnit.SECONDS);
        }
    }

    /** Android service generation used as the session registration token. */
    public static class VpnService extends android.net.VpnService {
        @Nullable private GoBackend owner;
        private boolean destroyed;

        /** Creates a builder bound to this service generation. */
        public Builder getBuilder() {
            return new Builder();
        }

        private synchronized void checkAlive() {
            if (destroyed)
                throw new IllegalStateException("VPN service stopped during startup");
        }

        private synchronized GoBackendSession register(final GoBackend backend, final Tunnel tunnel, final Config config) {
            checkAlive();
            final GoBackendSession session = backend.sessions.begin(this, tunnel, config);
            owner = backend;
            return session;
        }

        @Override
        public void onCreate() {
            super.onCreate();
            synchronized (SERVICE_LOCK) {
                if (vpnService.peek() != null)
                    vpnService = new ServiceFuture();
                vpnService.complete(this);
            }
        }

        @Override
        public void onDestroy() {
            final GoBackend backend;
            synchronized (this) {
                destroyed = true;
                backend = owner;
            }
            synchronized (SERVICE_LOCK) {
                if (vpnService.peek() == this)
                    vpnService = new ServiceFuture();
            }
            try {
                if (backend != null)
                    backend.sessions.destroyService(this);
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

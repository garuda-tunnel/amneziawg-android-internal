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
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.OsConstants;
import android.util.Log;

import org.amnezia.awg.backend.BackendException.Reason;
import org.amnezia.awg.backend.EndpointRotationMonitor.PeerRotation;
import org.amnezia.awg.backend.Tunnel.State;
import org.amnezia.awg.util.SharedLibraryLoader;
import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.InetNetwork;
import org.amnezia.awg.config.Peer;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;
import org.amnezia.awg.util.NonNullForAll;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import androidx.annotation.Nullable;
import androidx.collection.ArraySet;

import static org.amnezia.awg.GoBackend.*;

/**
 * Implementation of {@link Backend} that uses the amneziawg-go userspace implementation to provide
 * AmneziaWG tunnels.
 */
@NonNullForAll
public final class GoBackend implements Backend {
    private static final int DNS_RESOLUTION_RETRIES = 10;
    /** Maximum number of IPv4 addresses one endpoint rotation takes from a resolution (DNS answer size is external input). */
    private static final int MAX_ROTATION_ADDRESSES = 16;
    private static final String TAG = "AmneziaWG/GoBackend";
    @Nullable private static AlwaysOnCallback alwaysOnCallback;
    private static GhettoCompletableFuture<VpnService> vpnService = new GhettoCompletableFuture<>();
    private final Context context;
    private final Object transitionLock = new Object();
    @Nullable private volatile Config currentConfig;
    @Nullable private volatile Tunnel currentTunnel;
    private volatile int currentTunnelHandle = -1;
    @Nullable private Thread statusThread;
    @Nullable private StatusCallback statusCallback;
    /** Endpoint rotation monitor of the current tunnel; {@code null} for tunnels without rotation and when down. */
    @Nullable private volatile EndpointRotationMonitor rotationMonitor;

    /**
     * Public constructor for GoBackend.
     *
     * @param context An Android {@link Context}
     */
    public GoBackend(final Context context) {
        SharedLibraryLoader.loadSharedLibrary(context, "wg-go");
        this.context = context;
    }

    /**
     * Set a {@link AlwaysOnCallback} to be invoked when {@link VpnService} is started by the
     * system's Always-On VPN mode.
     *
     * @param cb Callback to be invoked
     */
    public static void setAlwaysOnCallback(final AlwaysOnCallback cb) {
        alwaysOnCallback = cb;
    }



    /**
     * Method to get the names of running tunnels.
     *
     * @return A set of string values denoting names of running tunnels.
     */
    @Override
    public Set<String> getRunningTunnelNames() {
        if (currentTunnel != null) {
            final Set<String> runningTunnels = new ArraySet<>();
            runningTunnels.add(currentTunnel.getName());
            return runningTunnels;
        }
        return Collections.emptySet();
    }

    /**
     * Get the associated {@link State} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to examine the state of.
     * @return {@link State} associated with the given tunnel.
     */
    @Override
    public State getState(final Tunnel tunnel) {
        return currentTunnel == tunnel ? State.UP : State.DOWN;
    }

    /**
     * Get the associated {@link Statistics} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to retrieve statistics for.
     * @return {@link Statistics} associated with the given tunnel.
     */
    @Override
    public Statistics getStatistics(final Tunnel tunnel) {
        final Statistics stats = new Statistics();
        if (tunnel != currentTunnel || currentTunnelHandle == -1)
            return stats;
        final String config = awgGetConfig(currentTunnelHandle);
        if (config == null)
            return stats;
        Key key = null;
        long rx = 0;
        long tx = 0;
        long latestHandshakeMSec = 0;
        for (final String line : config.split("\\n")) {
            if (line.startsWith("public_key=")) {
                if (key != null)
                    stats.add(key, rx, tx, latestHandshakeMSec);
                rx = 0;
                tx = 0;
                latestHandshakeMSec = 0;
                try {
                    key = Key.fromHex(line.substring(11));
                } catch (final KeyFormatException ignored) {
                    key = null;
                }
            } else if (line.startsWith("rx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    rx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    rx = 0;
                }
            } else if (line.startsWith("tx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    tx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    tx = 0;
                }
            } else if (line.startsWith("last_handshake_time_sec=")) {
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(24)) * 1000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            } else if (line.startsWith("last_handshake_time_nsec=")) {
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(25)) / 1000000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            }
        }
        if (key != null)
            stats.add(key, rx, tx, latestHandshakeMSec);
        return stats;
    }


    /**
     * Get the last handshake time for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to retrieve the last handshake time for.
     * @return Last handshake time in seconds (>=0), -1 if no handshake found, -2 on error, -3 if tunnel not active.
     */
    @Override
    public long getLastHandshake(final Tunnel tunnel) {
        if (tunnel != currentTunnel || currentTunnelHandle == -1)
            return -3; // Tunnel not active
        final String config = awgGetConfig(currentTunnelHandle);
        if (config == null) {
            Log.e(TAG, "Failed to get tunnel config");
            return -2;
        }

        for (final String line : config.split("\\n")) {
            if (line.startsWith("last_handshake_time_sec=")) {
                try {
                    return Long.parseLong(line.substring(24));
                } catch (final NumberFormatException ignored) {
                    Log.e(TAG, "Failed to parse last_handshake_time_sec");
                    return -2;
                }
            }
        }

        Log.e(TAG, "Failed to get last_handshake_time_sec");
        return -1;
    }

    /**
     * Set a callback to be notified when connection status changes.
     *
     * @param callback The callback to invoke on status change
     */
    public void setStatusCallback(@Nullable final StatusCallback callback) {
        this.statusCallback = callback;
    }

    /**
     * Launch a background thread to poll handshake status and determine connection state.
     * This is called after tunnel creation to wait for the first successful handshake.
     */
    private void launchStatusJob() {
        stopStatusJob();
        Log.d(TAG, "Launch status job");
        statusThread = new Thread(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                final long lastHandshake = getLastHandshake(currentTunnel);

                // Check if tunnel is no longer active (race condition protection)
                if (lastHandshake == -3L) {
                    Log.d(TAG, "Tunnel is no longer active, stopping status job");
                    break;
                }

                // 0 means no handshake yet, wait and retry
                if (lastHandshake == 0L) {
                    try {
                        Thread.sleep(1000);
                    } catch (final InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    continue;
                }

                // Only positive handshake time indicates successful connection
                // -1 may be returned if unable to parse output (doesn't mean no connection)
                // -2 indicates command execution error (also doesn't mean no connection)
                if (lastHandshake > 0L) {
                    if (statusCallback != null) {
                        statusCallback.onStatusChanged(true);
                    }
                    break;
                }

                // For -1 or -2, retry after delay instead of reporting disconnected
                try {
                    Thread.sleep(1000);
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            statusThread = null;
        }, "StatusJob");
        statusThread.start();
    }

    /**
     * Stop the status polling thread if running.
     */
    private void stopStatusJob() {
        final Thread thread = statusThread;
        if (thread != null) {
            thread.interrupt();
            statusThread = null;
        }
    }

    /**
     * Resolves every endpoint of a rotation-enabled config to all its IPv4 addresses (shuffled, at
     * most {@value #MAX_ROTATION_ADDRESSES}) for later policy creation at initial application.
     * Retries a transient {@link UnknownHostException} like the single-address resolution in
     * {@link #setStateInternal} does ({@value #DNS_RESOLUTION_RETRIES} attempts, 1 s apart). Peers
     * without an endpoint are not rotated. Must run before the tunnel is up.
     *
     * @param config a validated config with endpoint rotation on
     * @param selected receives the first shuffled address for each rotating peer
     * @return the peers to rotate, keyed by public key; empty if no peer has an endpoint
     * @throws BackendException {@link Reason#DNS_RESOLUTION_FAILURE} when an endpoint host has no IPv4 address
     * @throws InterruptedException when the retry sleep is interrupted
     */
    private Map<Key, PeerRotation> rotationPeers(final Config config, final Map<Key, Inet4Address> selected)
            throws BackendException, InterruptedException {
        final Map<Key, PeerRotation> peers = new HashMap<>();
        for (final Peer peer : config.getPeers()) {
            final InetEndpoint endpoint = peer.getEndpoint().orElse(null);
            if (endpoint == null)
                continue;
            final List<Inet4Address> addresses = new ArrayList<>();
            for (int i = 0; ; ++i) {
                try {
                    addresses.addAll(endpoint.resolveAllIpv4(InetAddress::getAllByName, MAX_ROTATION_ADDRESSES));
                    break;
                } catch (final UnknownHostException e) {
                    if (i >= DNS_RESOLUTION_RETRIES - 1)
                        throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, endpoint.getHost());
                    Log.w(TAG, "DNS host \"" + endpoint.getHost() + "\" failed to resolve; trying again");
                    Thread.sleep(1000);
                }
            }
            if (addresses.isEmpty())
                throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, endpoint.getHost());
            Collections.shuffle(addresses);
            selected.put(peer.getPublicKey(), addresses.get(0));
            peers.put(peer.getPublicKey(), new PeerRotation(endpoint, () -> new EndpointRotationPolicy(
                    EndpointRotationPolicy.Timings.from(config.getInterface(), peer), addresses,
                    !endpoint.isResolved(), 0, SystemClock.elapsedRealtime())));
        }
        return peers;
    }

    /**
     * Resolves an endpoint's host on eligible underlying networks, validated ones first, which the tunnel's DNS settings do not
     * reach (the app is not excluded from its own VPN). Answers an empty list when no such network
     * exists or the lookup fails; the monitor then keeps the previous addresses.
     */
    private List<Inet4Address> resolveOnUnderlyingNetwork(final InetEndpoint endpoint) {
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
        for (final Network network : validated) {
            try {
                final List<Inet4Address> addresses = new ArrayList<>(
                        endpoint.resolveAllIpv4(network::getAllByName, MAX_ROTATION_ADDRESSES));
                if (!addresses.isEmpty()) {
                    Collections.shuffle(addresses);
                    return addresses;
                }
            } catch (final UnknownHostException ignored) { }
        }
        Log.w(TAG, "rotation: no underlying network could resolve " + endpoint.getHost());
        return Collections.emptyList();
    }

    /**
     * Get the version of the underlying amneziawg-go library.
     *
     * @return {@link String} value of the version of the amneziawg-go library.
     */
    @Override
    public String getVersion() {
        return awgVersion();
    }

    /**
     * Change the state of a given {@link Tunnel}, optionally applying a given {@link Config}.
     *
     * @param tunnel The tunnel to control the state of.
     * @param state  The new state for this tunnel. Must be {@code UP}, {@code DOWN}, or
     *               {@code TOGGLE}.
     * @param config The configuration for this tunnel, may be null if state is {@code DOWN}.
     * @return {@link State} of the tunnel after state changes are applied.
     * @throws Exception Exception raised while changing tunnel state.
     */
    @Override
    public State setState(final Tunnel tunnel, State state, @Nullable final Config config) throws Exception {
        synchronized (transitionLock) {
            final State originalState = getState(tunnel);

            if (state == State.TOGGLE)
                state = originalState == State.UP ? State.DOWN : State.UP;
            if (state == originalState && tunnel == currentTunnel && config == currentConfig)
                return originalState;
            if (state == State.UP) {
                final Config originalConfig = currentConfig;
                final Tunnel originalTunnel = currentTunnel;
                if (originalTunnel != null)
                    setStateInternal(originalTunnel, null, State.DOWN, false);
                try {
                    setStateInternal(tunnel, config, state, false);
                } catch (final Exception e) {
                    if (originalTunnel != null)
                        setStateInternal(originalTunnel, originalConfig, State.UP, false);
                    throw e;
                }
            } else if (state == State.DOWN && tunnel == currentTunnel) {
                setStateInternal(tunnel, null, State.DOWN, true);
            }
            return getState(tunnel);
        }
    }

    private void setStateInternal(final Tunnel tunnel, @Nullable final Config config, final State state,
                                  final boolean stopService)
            throws Exception {
        Log.i(TAG, "Bringing tunnel " + tunnel.getName() + ' ' + state);

        if (state == State.UP) {
            if (config == null)
                throw new BackendException(Reason.TUNNEL_MISSING_CONFIG);

            if (VpnService.prepare(context) != null)
                throw new BackendException(Reason.VPN_NOT_AUTHORIZED);

            final VpnService service;
            if (!vpnService.isDone()) {
                Log.d(TAG, "Requesting to start VpnService");
                context.startService(new Intent(context, VpnService.class));
            }

            try {
                service = vpnService.get(2, TimeUnit.SECONDS);
            } catch (final TimeoutException e) {
                final Exception be = new BackendException(Reason.UNABLE_TO_START_VPN);
                be.initCause(e);
                throw be;
            }
            service.setOwner(this);

            if (currentTunnelHandle != -1) {
                Log.w(TAG, "Tunnel already up");
                return;
            }


            // Endpoint rotation: resolve all IPv4 addresses of every endpoint; the policies start on
            // the first address of each shuffled list, which is applied to the backend after UP.
            final Map<Key, Inet4Address> selected = new HashMap<>();
            final Map<Key, PeerRotation> rotation = config.getInterface().isEndpointRotation()
                    ? rotationPeers(config, selected) : Collections.emptyMap();

            dnsRetry: for (int i = 0; i < DNS_RESOLUTION_RETRIES; ++i) {
                // Pre-resolve IPs so they're cached when building the userspace string
                for (final Peer peer : config.getPeers()) {
                    final InetEndpoint ep = peer.getEndpoint().orElse(null);
                    if (ep == null || rotation.containsKey(peer.getPublicKey()))
                        continue;
                    if (ep.getResolved().orElse(null) == null) {
                        if (i < DNS_RESOLUTION_RETRIES - 1) {
                            Log.w(TAG, "DNS host \"" + ep.getHost() + "\" failed to resolve; trying again");
                            Thread.sleep(1000);
                            continue dnsRetry;
                        } else
                            throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, ep.getHost());
                    }
                }
                break;
            }

            // Build config
            final String goConfig;
            if (rotation.isEmpty()) {
                goConfig = config.toAwgUserspaceString();
            } else {
                final Config.Builder resolved = new Config.Builder().setInterface(config.getInterface());
                for (final Peer peer : config.getPeers()) {
                    final Inet4Address address = selected.get(peer.getPublicKey());
                    // A repeated public-key section without an endpoint stays as written (no endpoint line).
                    if (address == null || peer.getEndpoint().isEmpty()) {
                        resolved.addPeer(peer);
                        continue;
                    }
                    final Peer.Builder copy = new Peer.Builder().setPublicKey(peer.getPublicKey())
                            .addAllowedIps(peer.getAllowedIps())
                            .parseEndpoint(address.getHostAddress() + ':' + peer.getEndpoint().orElseThrow().getPort());
                    if (peer.getPersistentKeepalive().isPresent())
                        copy.setPersistentKeepalive(peer.getPersistentKeepalive().get());
                    peer.getPreSharedKey().ifPresent(copy::setPreSharedKey);
                    resolved.addPeer(copy.build());
                }
                goConfig = resolved.build().toAwgUserspaceString();
            }

            // Create the vpn tunnel with android API
            final VpnService.Builder builder = service.getBuilder();
            builder.setSession(tunnel.getName());

            for (final String excludedApplication : config.getInterface().getExcludedApplications())
                builder.addDisallowedApplication(excludedApplication);

            for (final String includedApplication : config.getInterface().getIncludedApplications())
                builder.addAllowedApplication(includedApplication);

            for (final InetNetwork addr : config.getInterface().getAddresses())
                builder.addAddress(addr.getAddress(), addr.getMask());

            for (final InetAddress addr : config.getInterface().getDnsServers())
                builder.addDnsServer(addr.getHostAddress());

            for (final String dnsSearchDomain : config.getInterface().getDnsSearchDomains())
                builder.addSearchDomain(dnsSearchDomain);

            boolean sawDefaultRoute = false;
            for (final Peer peer : config.getPeers()) {
                for (final InetNetwork addr : peer.getAllowedIps()) {
                    if (addr.getMask() == 0)
                        sawDefaultRoute = true;
                    builder.addRoute(addr.getAddress(), addr.getMask());
                }
            }

            // "Kill-switch" semantics
            if (!(sawDefaultRoute && config.getPeers().size() == 1)) {
                builder.allowFamily(OsConstants.AF_INET);
                builder.allowFamily(OsConstants.AF_INET6);
            }

            builder.setMtu(config.getInterface().getMtu().orElse(1280));

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                builder.setMetered(false);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                service.setUnderlyingNetworks(null);

            builder.setBlocking(true);
            int activatedHandle = -1;
            try (final ParcelFileDescriptor tun = builder.establish()) {
                if (tun == null)
                    throw new BackendException(Reason.TUN_CREATION_ERROR);
                Log.d(TAG, "Go backend " + awgVersion());
                activatedHandle = awgTurnOn(tunnel.getName(), tun.detachFd(), goConfig);
            } catch (final Exception e) {
                if (activatedHandle >= 0) {
                    try {
                        awgTurnOff(activatedHandle);
                    } catch (final Throwable cleanup) {
                        e.addSuppressed(cleanup);
                    }
                }
                throw e;
            }
            final int handle = activatedHandle;
            if (handle < 0)
                throw new BackendException(Reason.GO_ACTIVATION_ERROR_CODE, handle);

            boolean published = false;
            try {
                synchronized (service) {
                    if (service.destroyed)
                        throw new IllegalStateException("VPN service stopped during tunnel startup");
                    synchronized (this) {
                        currentTunnelHandle = handle;
                        currentTunnel = tunnel;
                        currentConfig = config;
                        published = true;
                    }
                }

                service.protect(awgGetSocketV4(handle));
                service.protect(awgGetSocketV6(handle));

                if (!rotation.isEmpty()) {
                    final EndpointRotationMonitor monitor = new EndpointRotationMonitor(tunnel.getName(), rotation,
                        () -> getStatistics(tunnel)::peer,
                        (key, endpoint) -> awgSetEndpoint(handle, key.toHex(),
                                endpoint.getAddress().getHostAddress() + ':' + endpoint.getPort()) == 0,
                        this::resolveOnUnderlyingNetwork, SystemClock::elapsedRealtime,
                        () -> currentTunnel == tunnel && currentTunnelHandle == handle);
                    synchronized (this) {
                        if (currentTunnel != tunnel || currentTunnelHandle != handle)
                            throw new IllegalStateException("Tunnel stopped during startup");
                        rotationMonitor = monitor;
                    }
                    monitor.start();
                }

                if (currentTunnel != tunnel || currentTunnelHandle != handle)
                    throw new IllegalStateException("Tunnel stopped during startup");
                launchStatusJob();
                tunnel.onStateChange(state);
                return;
            } catch (final Exception e) {
                try {
                    stopStatusJob();
                } catch (final Throwable cleanup) {
                    e.addSuppressed(cleanup);
                } finally {
                    try {
                        if (published)
                            turnOff(handle);
                        else
                            awgTurnOff(handle);
                    } catch (final Throwable cleanup) {
                        e.addSuppressed(cleanup);
                    }
                }
                throw e;
            }
        } else {
            if (currentTunnelHandle == -1) {
                Log.w(TAG, "Tunnel already down");
                return;
            }
            stopStatusJob();
            int handleToClose = currentTunnelHandle;
            turnOff(handleToClose);
            if (stopService) {
                try {
                    vpnService.get(0, TimeUnit.NANOSECONDS).stopSelf();
                } catch (final TimeoutException ignored) { }
            }
        }

        tunnel.onStateChange(state);
    }

    /** Atomically claims the current handle for teardown; the Go table protects in-flight calls. */
    private void turnOff(final int handle) {
        final EndpointRotationMonitor monitor;
        synchronized (this) {
            if (currentTunnelHandle != handle || handle < 0)
                return;
            currentTunnel = null;
            currentTunnelHandle = -1;
            currentConfig = null;
            monitor = rotationMonitor;
            rotationMonitor = null;
        }
        try {
            if (monitor != null)
                monitor.stop();
        } catch (final RuntimeException | Error failure) {
            try {
                awgTurnOff(handle);
            } catch (final RuntimeException | Error cleanup) {
                failure.addSuppressed(cleanup);
            }
            throw failure;
        }
        awgTurnOff(handle);
    }

    /**
     * Callback for {@link GoBackend} that is invoked when {@link VpnService} is started by the
     * system's Always-On VPN mode.
     */
    public interface AlwaysOnCallback {
        void alwaysOnTriggered();
    }

    // TODO: When we finally drop API 21 and move to API 24, delete this and replace with the ordinary CompletableFuture.
    private static final class GhettoCompletableFuture<V> {
        private final LinkedBlockingQueue<V> completion = new LinkedBlockingQueue<>(1);
        private final FutureTask<V> result = new FutureTask<>(completion::peek);

        public boolean complete(final V value) {
            final boolean offered = completion.offer(value);
            if (offered)
                result.run();
            return offered;
        }

        public V get() throws ExecutionException, InterruptedException {
            return result.get();
        }

        public V get(final long timeout, final TimeUnit unit) throws ExecutionException, InterruptedException, TimeoutException {
            return result.get(timeout, unit);
        }

        public boolean isDone() {
            return !completion.isEmpty();
        }

        public GhettoCompletableFuture<V> newIncompleteFuture() {
            return new GhettoCompletableFuture<>();
        }
    }

    /**
     * {@link android.net.VpnService} implementation for {@link GoBackend}
     */
    public static class VpnService extends android.net.VpnService {
        @Nullable private volatile GoBackend owner;
        private boolean destroyed;

        public Builder getBuilder() {
            return new Builder();
        }

        @Override
        public void onCreate() {
            vpnService.complete(this);
            super.onCreate();
        }

        @Override
        public void onDestroy() {
            // Upstream closes on main; a Go reader holds the lock for one endpoint set and best-effort initiation.
            synchronized (this) {
                destroyed = true;
            }
            final GoBackend backend = owner;
            if (backend != null) {
                final Tunnel tunnel;
                synchronized (backend) {
                    tunnel = backend.currentTunnel;
                    if (tunnel != null && backend.currentTunnelHandle != -1)
                        backend.turnOff(backend.currentTunnelHandle);
                }
                if (tunnel != null) {
                    tunnel.onStateChange(State.DOWN);
                }
            }
            vpnService = vpnService.newIncompleteFuture();
            super.onDestroy();
        }

        @Override
        public int onStartCommand(@Nullable final Intent intent, final int flags, final int startId) {
            vpnService.complete(this);
            if (intent == null || intent.getComponent() == null || !intent.getComponent().getPackageName().equals(getPackageName())) {
                Log.d(TAG, "Service started by Always-on VPN feature");
                if (alwaysOnCallback != null)
                    alwaysOnCallback.alwaysOnTriggered();
            }
            return super.onStartCommand(intent, flags, startId);
        }

        public void setOwner(final GoBackend owner) {
            this.owner = owner;
        }
    }
}

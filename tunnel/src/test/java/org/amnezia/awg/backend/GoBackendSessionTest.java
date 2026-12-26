/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendSession.DnsAdmission;
import org.amnezia.awg.backend.Statistics.Candidate;
import org.amnezia.awg.config.Config;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.StringReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Queue;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Delayed;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import androidx.annotation.Nullable;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/** Drives the real session owner with fake JNI, manual queues and a virtual scheduler. */
public class GoBackendSessionTest {
    @Rule public final TemporaryFolder tmp = new TemporaryFolder();

    private static final int OLD_HANDLE = 7;
    private static final int NEW_HANDLE = 8;
    private static final int ROLLBACK_HANDLE = 9;
    private static final String OLD_A = "192.0.2.1:51820";
    private static final String NEW_A = "198.51.100.1:51820";
    private static final String NEW_B = "198.51.100.2:51820";

    /** A failed startup's finally block cannot close the newly active handle or stop its status job. */
    @Test
    public void staleStartupCleanupCannotStopReplacementStatusJob() throws Exception {
        final Fixture f = new Fixture();
        final Object oldService = new Object();
        final GoBackendSession oldSession = f.begin(oldService, new TestTunnel(), OLD_HANDLE);
        assertNull(f.owner.current());
        f.generation(oldService).destroy();

        final TestTunnel newTunnel = new TestTunnel();
        f.publish(new Object(), newTunnel, NEW_HANDLE);
        f.owner.closeAndRequestServiceStop(oldSession);
        f.scheduler.advance(0);
        f.deliver();

        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
        assertEquals(List.of(newTunnel), f.deliveredConnectedCallbacks);
    }

    /** A handle returned by a stalled activation still has to be closed after its service dies. */
    @Test
    public void onDestroyDuringStartupRejectsLateHandleAndEmitsNoUp() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackendSession destroyedSession = f.generation(service).register(f.owner, tunnel, f.config);
        f.generation(service).destroy();

        assertThrows(IllegalStateException.class, () -> f.generation(service).register(f.owner, tunnel, f.config));
        assertFalse(f.owner.attachHandle(destroyedSession, OLD_HANDLE));
        assertFalse(f.owner.publish(destroyedSession));
        f.owner.closeAndRequestServiceStop(destroyedSession);
        f.deliver();
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
        assertNull(f.owner.current());
        assertEquals(List.of(), tunnel.states);
    }

    /** Destroy between reading UP and applying an edit must not start another session. */
    @Test
    public void destroyedServiceCannotBeRestartedByLiveConfigEdit() throws Exception {
        assertRetiredEditDoesNotStart(false);
    }

    /** A terminal native poll between reading UP and applying an edit is equally final. */
    @Test
    public void terminalNativePollCannotBeOverriddenByLiveConfigEdit() throws Exception {
        assertRetiredEditDoesNotStart(true);
    }

    private void assertRetiredEditDoesNotStart(final boolean terminalPoll) throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        f.publish(service, tunnel, OLD_HANDLE);
        f.deliver();
        final GoBackendSession observedUp = f.owner.current();
        assertNotNull(observedUp);
        if (terminalPoll) {
            f.nativeCalls.closed = true;
            f.scheduler.advance(0);
        } else {
            f.generation(service).destroy();
        }
        f.deliver();

        final var state = f.owner.replaceCurrent(observedUp, tunnel, f.editedConfig, pending ->
                fail("Retired session reached startup"));

        assertNull(state);
        assertNull(f.owner.current());
        assertEquals(List.of(Tunnel.State.UP, Tunnel.State.DOWN), tunnel.states);
        final List<String> calls = new ArrayList<>();
        final GoBackend backend = f.backend(calls, (started, config) -> {
            throw new AssertionError("Save attempted a live replacement");
        });
        assertEquals(Tunnel.State.DOWN, backend.updateConfigIfUp(tunnel, f.editedConfig));
        assertEquals(List.of(), calls);
        assertEquals(Tunnel.State.DOWN, backend.getState(tunnel));
    }

    /** Explicit UP after the live session's service was destroyed prepares and starts a fresh service. */
    @Test
    public void explicitUpStartsFreshAfterLosingLiveSession() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        f.publish(service, tunnel, OLD_HANDLE);
        f.generation(service).destroy();
        f.deliver();
        final List<String> calls = new ArrayList<>();
        final GoBackend backend = f.backend(calls, (started, config) -> {
            assertNotSame(service, started);
            return NEW_HANDLE;
        });

        assertEquals(Tunnel.State.UP, backend.setState(tunnel, Tunnel.State.UP, f.editedConfig));
        assertEquals(List.of("prepare", "start"), calls);
        assertEquals(NEW_HANDLE, f.owner.current().handle());
        assertSame(f.editedConfig, f.owner.current().config());
    }

    /** Retiring a replacement during its startup must not cause another prepare or start. */
    @Test
    public void explicitUpDoesNotRestartRetiredReplacement() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        f.publish(service, tunnel, OLD_HANDLE);
        final List<String> calls = new ArrayList<>();
        final GoBackend backend = f.backend(calls, (started, config) -> {
            f.generation(service).destroy();
            return NEW_HANDLE;
        });

        final IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> backend.setState(tunnel, Tunnel.State.UP, f.editedConfig));

        assertEquals("rollback cannot register on the destroyed service", 1, failure.getSuppressed().length);
        assertEquals(List.of(), calls);
        assertEquals(Tunnel.State.DOWN, backend.getState(tunnel));
        assertEquals(List.of(OLD_HANDLE, NEW_HANDLE), f.nativeCalls.handlesClosed);
    }

    /** A failed live edit restarts the original config on the original service without a fresh start. */
    @Test
    public void failedLiveEditRollsBackToOriginalConfigOnSameService() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        f.publish(service, tunnel, OLD_HANDLE);
        final BackendException rejected = new BackendException(BackendException.Reason.TUN_CREATION_ERROR);
        final List<Config> activated = new ArrayList<>();
        final List<String> calls = new ArrayList<>();
        final GoBackend backend = f.backend(calls, (started, config) -> {
            assertSame(service, started);
            activated.add(config);
            if (config == f.editedConfig)
                throw rejected;
            return ROLLBACK_HANDLE;
        });

        assertSame(rejected, assertThrows(BackendException.class,
                () -> backend.setState(tunnel, Tunnel.State.UP, f.editedConfig)));

        assertEquals(List.of(f.editedConfig, f.config), activated);
        assertEquals(List.of(), calls);
        final GoBackendSession restored = f.owner.current();
        assertNotNull(restored);
        assertSame(service, restored.serviceToken());
        assertSame(f.config, restored.config());
        assertEquals(ROLLBACK_HANDLE, restored.handle());
        assertEquals(Tunnel.State.UP, backend.getState(tunnel));
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
    }

    /**
     * A save of a live tunnel goes through {@code updateConfigIfUp}: the edited config runs on the
     * same service without a fresh prepare or start, becomes the active config, and the old
     * handle is closed. A save that left the old config running would persist a file the live
     * tunnel does not use.
     */
    @Test
    public void liveSaveReplacesSessionWithEditedConfigOnCurrentService() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        f.publish(service, tunnel, OLD_HANDLE);
        final List<String> calls = new ArrayList<>();
        final GoBackend backend = f.backend(calls, (started, config) -> {
            assertSame(service, started);
            assertSame(f.editedConfig, config);
            return NEW_HANDLE;
        });

        assertEquals(Tunnel.State.UP, backend.updateConfigIfUp(tunnel, f.editedConfig));

        assertSame(f.editedConfig, backend.getActiveConfig(tunnel));
        assertEquals(List.of(), calls);
        assertEquals(NEW_HANDLE, f.owner.current().handle());
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
    }

    /**
     * Startup resolves a rotating peer's host to several addresses, applies the first native
     * candidate in the UAPI, and shows the native list. Native rotation assumes its first
     * candidate is the applied address; a UAPI on another address (or none) would make it probe
     * and report the wrong one.
     */
    @Test
    public void startupUapiAppliesTheFirstNativeCandidate() throws Exception {
        final Fixture f = new Fixture();
        // Each later lookup answers a disjoint set, so a UAPI address resolved apart from the plan
        // can never equal the plan's first candidate.
        final AtomicInteger lookups = new AtomicInteger();
        f.startupDns = host -> {
            assertEquals("vpn.example.com", host);
            final int base = lookups.getAndIncrement() == 0 ? 1 : 101;
            final InetAddress[] answer = new InetAddress[GoBackendSession.MAX_CANDIDATES];
            for (int i = 0; i < answer.length; ++i)
                answer[i] = ip(192, 0, 2, base + i);
            return answer;
        };
        final ThreadPoolExecutor pool = GoBackendSession.Owner.newDnsExecutor();
        final GoBackendSession.Owner owner = new GoBackendSession.Owner(f.nativeCalls, f.resolver,
                f.scheduler, pool, f.callbacks::add, (tunnel, connected) -> { }, (service, idle) -> { },
                (message, cause) -> f.warnings.add(message), f.rotationLog());
        try {
            final GoBackend backend = f.backend(owner, new ArrayList<>(), (service, config) -> NEW_HANDLE);

            assertEquals(Tunnel.State.UP,
                    backend.setState(new TestTunnel(), Tunnel.State.UP, f.hostnameRotatingConfig));

            assertEquals(List.of(true), f.activatedRotating);
            final String[] row = f.nativeCalls.spec.split("\\n")[1].split("\\t");
            assertEquals(f.peerA.toHex(), row[0]);
            final List<String> nativeCandidates = List.of(row[3].split(","));
            final Set<String> firstAnswer = new HashSet<>();
            for (int i = 1; i <= GoBackendSession.MAX_CANDIDATES; ++i)
                firstAnswer.add("192.0.2." + i + ":51820");
            assertEquals(firstAnswer, new HashSet<>(nativeCandidates));
            assertEquals(List.of("endpoint=" + nativeCandidates.get(0)), f.activatedUapis.get(0).lines()
                    .filter(line -> line.startsWith("endpoint=")).toList());
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * A plan's applied address is its first formatted endpoint. The UAPI and the native
     * rotation must agree on the applied address: native rotation assumes its first
     * candidate is applied, so a UAPI on another address would make it probe and report
     * the wrong one.
     */
    @Test
    public void peerPlanAppliesItsFirstEndpoint() throws Exception {
        final GoBackendSession.PeerPlan plan = new GoBackendSession.PeerPlan(InetEndpoint.parse("vpn.example.com:51820"),
                ip(10, 0, 0, 2), List.of(ip(192, 0, 2, 3), ip(192, 0, 2, 1), ip(192, 0, 2, 2)));

        assertEquals(List.of("192.0.2.3:51820", "192.0.2.1:51820", "192.0.2.2:51820"), plan.endpoints());
        assertEquals(plan.endpoints().get(0), plan.applied().getHostAddress() + ":51820");
    }

    /** A plan without a candidate has no address to apply or offer to native rotation. */
    @Test
    public void peerPlanRejectsAnEmptyCandidateList() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> new GoBackendSession.PeerPlan(
                InetEndpoint.parse("vpn.example.com:51820"), ip(10, 0, 0, 2), List.of()));
    }

    /**
     * A literal rotating endpoint has nothing to look up: startup takes no DNS admission,
     * which would spend the startup budget and could be refused, and the UAPI and native
     * rotation start on the literal address. JVM tests do not stub {@code InetEndpoint}
     * resolution, so this runs only with a literal.
     */
    @Test
    public void literalRotatingEndpointStartsWithoutDnsAdmission() throws Exception {
        final Fixture f = new Fixture();
        f.work.onExecute = () -> { throw new AssertionError("literal endpoint used DNS admission"); };
        final GoBackend backend = f.backend(new ArrayList<>(), (service, config) -> NEW_HANDLE);

        assertEquals(Tunnel.State.UP,
                backend.setState(new TestTunnel(), Tunnel.State.UP, f.rotatingConfig("192.0.2.1:51820")));

        assertEquals(List.of(true), f.activatedRotating);
        assertEquals(List.of("endpoint=192.0.2.1:51820"), f.activatedUapis.get(0).lines()
                .filter(line -> line.startsWith("endpoint=")).toList());
        assertEquals(f.peerA.toHex() + "\t10.0.0.2\t0\t" + OLD_A, f.nativeCalls.spec.split("\n")[1]);
    }

    /**
     * Startup DNS spends its budget on the platform clock: once that clock passes the budget,
     * startup fails with a DNS error before any lookup or activation.
     */
    @Test
    public void startupDnsBudgetRunsOnThePlatformClock() throws Exception {
        final Fixture f = new Fixture();
        f.clockStep = 30_000;
        final TestTunnel tunnel = new TestTunnel();
        final GoBackend backend = f.backend(new ArrayList<>(), (service, config) -> {
            throw new AssertionError("Activated after the DNS budget ran out");
        });

        final BackendException failure = assertThrows(BackendException.class,
                () -> backend.setState(tunnel, Tunnel.State.UP, f.hostnameRotatingConfig));

        assertEquals(BackendException.Reason.DNS_RESOLUTION_FAILURE, failure.getReason());
        assertTrue("no lookup was submitted", f.work.isEmpty());
        assertEquals(Tunnel.State.DOWN, backend.getState(tunnel));
    }

    /** A replacement retired after publishing reports DOWN, not a lost original, and closes both handles. */
    @Test
    public void replacementRetiredAfterPublishReportsDown() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackendSession original = f.publish(service, tunnel, OLD_HANDLE);

        final var state = f.owner.replaceCurrent(original, tunnel, f.editedConfig, pending -> {
            assertTrue(f.owner.attachHandle(pending, NEW_HANDLE));
            assertTrue(f.owner.publish(pending));
            f.generation(service).destroy();
        });

        assertEquals(Tunnel.State.DOWN, state);
        assertNull(f.owner.current());
        assertEquals(List.of(OLD_HANDLE, NEW_HANDLE), f.nativeCalls.handlesClosed);
    }

    /** The active config belongs to the tunnel of the published session only, and ends with it. */
    @Test
    public void activeConfigIsTheLiveSessionsConfigForItsTunnelOnly() throws Exception {
        final Fixture f = new Fixture();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackend backend = f.backend(new ArrayList<>(), (service, config) -> {
            throw new AssertionError("Reading the active config activated a tunnel");
        });
        final GoBackendSession pending = f.begin(new Object(), tunnel, OLD_HANDLE);
        assertNull("a pending startup has no active config", backend.getActiveConfig(tunnel));
        assertTrue(f.owner.publish(pending));

        assertSame(f.config, backend.getActiveConfig(tunnel));
        assertNull(backend.getActiveConfig(new TestTunnel()));
        f.down(pending);
        assertNull(backend.getActiveConfig(tunnel));
    }

    /** Service destruction closes a published handle and delivers DOWN exactly once. */
    @Test
    public void destroyingPublishedServiceDeliversOneDownAndClosesOnce() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackendSession session = f.publish(service, tunnel, OLD_HANDLE);
        f.deliver();

        assertSame(service, f.services.pending().peek());
        f.generation(service).destroy();
        assertNull("destroying the published service must reset the future", f.services.pending().peek());
        f.generation(service).destroy();
        f.down(session);
        f.deliver();

        assertNull(f.owner.current());
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
        assertEquals(List.of(Tunnel.State.UP, Tunnel.State.DOWN), tunnel.states);
    }

    /** The startup's captured rollback cannot affect a replacement published after a native rejection. */
    @Test
    public void rejectedRotationStartRollsBackOnlyCapturedSession() throws Exception {
        final Fixture f = new Fixture();
        final TestTunnel failedTunnel = new TestTunnel();
        final GoBackendSession failed = f.begin(new Object(), failedTunnel, OLD_HANDLE);
        f.nativeCalls.result = -2;

        assertThrows(IllegalStateException.class, () ->
                failed.enableRotation(ip(10, 0, 0, 1), Map.of(f.peerA, f.planA), f.lastGood()));
        f.owner.closeAndRequestServiceStop(failed);
        final TestTunnel replacement = new TestTunnel();
        final GoBackendSession live = f.publish(new Object(), replacement, NEW_HANDLE);
        f.owner.closeAndRequestServiceStop(failed);
        f.scheduler.advance(0);
        f.deliver();

        assertSame(live, f.owner.current());
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
        assertEquals(List.of(), failedTunnel.states);
        assertEquals(List.of(replacement), f.deliveredConnectedCallbacks);
    }

    /** A late onDestroy is scoped to the exact service object, not to the backend instance. */
    @Test
    public void lateOnDestroyFromALeavesBRunning() throws Exception {
        final Fixture f = new Fixture();
        final Object serviceA = new Object();
        f.down(f.publish(serviceA, new TestTunnel(), OLD_HANDLE));
        final TestTunnel bTunnel = new TestTunnel();
        final Object serviceB = new Object();
        final GoBackendSession bSession = f.publish(serviceB, bTunnel, NEW_HANDLE);

        f.generation(serviceA).destroy();
        assertSame(serviceB, f.services.pending().get());
        f.scheduler.advance(0);
        f.deliver();

        assertSame(bSession, f.owner.current());
        assertEquals(List.of(bTunnel), f.deliveredConnectedCallbacks);
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
    }

    /** Queued status cannot follow a different tunnel; only an already published A is marked down. */
    @Test
    public void staleQueuedStatusDoesNotFollowActiveTunnel() throws Exception {
        final Fixture f = new Fixture();
        final TestTunnel aTunnel = new TestTunnel();
        final GoBackendSession aSession = f.publish(new Object(), aTunnel, OLD_HANDLE);
        f.scheduler.advance(0);
        f.down(aSession);
        final TestTunnel bTunnel = new TestTunnel();
        final GoBackendSession bSession = f.publish(new Object(), bTunnel, NEW_HANDLE);

        f.scheduler.advance(0);
        f.deliver();

        assertSame(bSession, f.owner.current());
        assertEquals(List.of(bTunnel), f.deliveredConnectedCallbacks);
        assertEquals(List.of(Tunnel.State.DOWN), aTunnel.states);
        assertEquals(List.of(Tunnel.State.UP), bTunnel.states);
    }

    /** A replacement for the same tunnel must not see either the old UP or the old DOWN. */
    @Test
    public void sameTunnelReplacementDropsQueuedOldState() throws Exception {
        final Fixture f = new Fixture();
        final TestTunnel tunnel = new TestTunnel();
        f.down(f.publish(new Object(), tunnel, OLD_HANDLE));
        f.publish(new Object(), tunnel, NEW_HANDLE);

        f.scheduler.advance(0);
        f.deliver();

        assertEquals(List.of(Tunnel.State.UP), tunnel.states);
    }

    /** A replacement with no handshake never inherits the previous session's connected status. */
    @Test
    public void replacementResetsConnectionStatusWithEitherCallbackOrder() throws Exception {
        for (final boolean deliverOldDownFirst : List.of(true, false)) {
            final Fixture f = new Fixture();
            final TestTunnel tunnel = new TestTunnel();
            final GoBackendSession a = f.publish(new Object(), tunnel, OLD_HANDLE);
            f.scheduler.advance(0);
            f.deliver();
            assertTrue(tunnel.connected);

            f.down(a);
            if (deliverOldDownFirst)
                f.deliver();
            f.nativeCalls.readConfig = () -> "last_handshake_time_sec=0\n";
            f.publish(new Object(), tunnel, NEW_HANDLE);
            f.scheduler.advance(0);
            f.deliver();

            assertEquals(Tunnel.State.UP, tunnel.states.get(tunnel.states.size() - 1));
            assertFalse("retained CONNECTED when old DOWN delivered first: " + deliverOldDownFirst, tunnel.connected);
        }
    }

    /** A terminal native poll must retire even a connected ordinary or rotating session. */
    @Test
    public void terminalNativePollRetiresSessionAndDeliversDown() throws Exception {
        for (final boolean rotating : List.of(true, false)) {
            final Fixture f = new Fixture();
            final TestTunnel tunnel = new TestTunnel();
            final Object service = new Object();
            final GoBackendSession session = f.begin(service, tunnel, OLD_HANDLE);
            if (rotating)
                session.enableRotation(ip(10, 0, 0, 1), Map.of(f.peerA, f.planA), f.lastGood());
            assertTrue(f.owner.publish(session));
            f.scheduler.advance(0);
            f.deliver();
            assertTrue(tunnel.connected);

            f.nativeCalls.closed = true;
            f.scheduler.advance(1000);
            f.deliver();

            assertNull(f.owner.current());
            assertEquals(List.of(Tunnel.State.UP, Tunnel.State.DOWN), tunnel.states);
            assertEquals(List.of(OLD_HANDLE), f.nativeCalls.handlesClosed);
            assertTrue(f.stoppedServices.isEmpty());
            f.scheduler.advance(2000);
            f.deliver();
            assertEquals(List.of(service), f.stoppedServices);
        }
    }

    /** A pending or published replacement may adopt the same service before its stop is delivered. */
    @Test
    public void terminalNativePollDoesNotStopServiceUsedByReplacement() throws Exception {
        for (final boolean published : List.of(false, true)) {
            final Fixture f = new Fixture();
            final Object service = new Object();
            f.publish(service, new TestTunnel(), OLD_HANDLE);
            f.scheduler.advance(0);
            f.deliver();

            f.nativeCalls.closed = true;
            f.scheduler.advance(1000);
            f.nativeCalls.closed = false;
            final GoBackendSession replacement = f.begin(service, new TestTunnel(), NEW_HANDLE);
            if (published)
                assertTrue(f.owner.publish(replacement));
            f.deliver();
            f.scheduler.advance(2000);
            f.deliver();
            assertTrue(f.stoppedServices.isEmpty());
            if (!published)
                assertTrue(f.owner.publish(replacement));
            assertSame(replacement, f.owner.current());
        }
    }

    /** Explicit DOWN followed by UP must not request a platform stop on the reused service. */
    @Test
    public void explicitDownAllowsImmediateUpOnSameService() throws Exception {
        assertUpCancelsIdleStop(false);
    }

    /** The native close path shares the same grace before any platform stop request. */
    @Test
    public void selfCloseAllowsImmediateUpOnSameService() throws Exception {
        assertUpCancelsIdleStop(true);
    }

    private void assertUpCancelsIdleStop(final boolean nativeExit) throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackendSession original = f.publish(service, tunnel, OLD_HANDLE);
        final GoBackendServices.Pending<Object> first = f.services.pending();
        f.scheduler.advance(0);
        f.deliver();

        if (nativeExit) {
            f.nativeCalls.closed = true;
            f.scheduler.advance(1000);
            f.nativeCalls.closed = false;
            f.deliver();
        } else {
            f.down(original);
        }

        f.scheduler.advance(1999);
        f.deliver();
        assertTrue(f.stoppedServices.isEmpty());
        assertSame(first, f.services.pending());
        assertSame(service, first.get());
        final GoBackendSession replacement = f.publish(service, tunnel, NEW_HANDLE);
        f.scheduler.advance(1);
        f.deliver();
        assertSame(replacement, f.owner.current());
        assertTrue(f.stoppedServices.isEmpty());
    }

    /** A service without a replacement receives a single stop exactly at the grace deadline. */
    @Test
    public void downWithoutUpStopsServiceAfterGracePeriod() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final GoBackendSession session = f.publish(service, new TestTunnel(), OLD_HANDLE);
        f.down(session);

        f.scheduler.advance(1999);
        f.deliver();
        assertTrue(f.stoppedServices.isEmpty());
        f.scheduler.advance(1);
        f.deliver();
        assertEquals(List.of(service), f.stoppedServices);
        f.scheduler.advance(2000);
        f.deliver();
        assertEquals(List.of(service), f.stoppedServices);
    }

    /** A new registration cancels the old stop even if the service is idle again by the old deadline. */
    @Test
    public void registrationCancelsPendingStopEvenIfReplacementCloses() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackendSession first = f.publish(service, tunnel, OLD_HANDLE);
        f.down(first);

        f.scheduler.advance(500);
        final GoBackendSession replacement = f.publish(service, tunnel, NEW_HANDLE);
        f.scheduler.advance(1499);
        f.down(replacement);
        f.scheduler.advance(1);
        f.deliver();

        assertTrue(f.stoppedServices.isEmpty());
    }

    /** A failed unpublished UP closes its handle and gets a fresh idle deadline. */
    @Test
    public void failedStartupRearmsDeferredServiceStop() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackendSession original = f.publish(service, tunnel, OLD_HANDLE);
        f.down(original);
        f.scheduler.advance(500);
        final GoBackendSession failed = f.begin(service, tunnel, NEW_HANDLE);

        f.owner.closeAndRequestServiceStop(failed);

        assertNull(f.owner.current());
        assertEquals(List.of(OLD_HANDLE, NEW_HANDLE), f.nativeCalls.handlesClosed);
        f.scheduler.advance(1999);
        f.deliver();
        assertTrue(f.stoppedServices.isEmpty());
        f.scheduler.advance(1);
        f.deliver();
        assertEquals(List.of(service), f.stoppedServices);
    }

    /** The previous session's deadline cannot stop a service during a later idle period. */
    @Test
    public void replacementDownGetsItsOwnGracePeriod() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final TestTunnel tunnel = new TestTunnel();
        final GoBackendSession first = f.publish(service, tunnel, OLD_HANDLE);
        f.down(first);
        f.scheduler.advance(1000);

        final GoBackendSession second = f.publish(service, tunnel, NEW_HANDLE);
        f.down(second);
        f.scheduler.advance(1000);
        f.deliver();
        assertTrue(f.stoppedServices.isEmpty());

        f.scheduler.advance(1000);
        f.deliver();
        assertEquals(List.of(service), f.stoppedServices);
    }

    /** The Main callback must recheck idleness while holding the service monitor, not trust the timer. */
    @Test
    public void firedIdleTimerRechecksIdlenessOnMain() throws Exception {
        final Fixture f = new Fixture();
        final Object service = new Object();
        final AtomicBoolean idle = new AtomicBoolean(true);
        f.generation(service).scheduleStopIfIdle(f.scheduler, f.callbacks::add, () -> {
            assertTrue(Thread.holdsLock(service));
            return idle.get();
        }, () -> f.stoppedServices.add(service));
        f.scheduler.advance(2000);
        idle.set(false);
        f.deliver();

        assertTrue(f.stoppedServices.isEmpty());
    }

    /** A DNS call that ignores interruption cannot block another peer or deliver into a replacement. */
    @Test
    public void blockedDnsDoesNotDelayOtherPeerAndLateResultCannotAlterCandidates() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession old = f.rotating(OLD_HANDLE);
        f.nativeCalls.request(f.peerA, 1);
        f.scheduler.advance(1000);
        final long requestPollPeriodMillis = f.nativeCalls.polls.get(1) - f.nativeCalls.polls.get(0);
        assertEquals(1000, requestPollPeriodMillis);
        final long startedAt = f.scheduler.now;
        final List<Submission> beforeTimeout = new ArrayList<>();
        final List<Submission> afterTimeout = new ArrayList<>();
        final List<Boolean> pendingWork = new ArrayList<>();
        final List<Long> timeoutTimes = new ArrayList<>();

        f.resolver = (endpoint, cancelled) -> {
            if (endpoint.equals(f.planA.endpoint())) {
                f.nativeCalls.request(f.peerB, 2);
                f.scheduler.advance(1000);
                f.work.remove().run();
                f.scheduler.advance(3999);
                beforeTimeout.addAll(f.nativeCalls.submissions);
                f.scheduler.advance(1);
                afterTimeout.addAll(f.nativeCalls.submissions);
                timeoutTimes.add(f.scheduler.now - startedAt);

                f.nativeCalls.request(f.peerA, 3);
                f.scheduler.advance(1000);
                pendingWork.add(!f.work.isEmpty());
                f.down(old);
                f.rotating(NEW_HANDLE);
                return List.of(ip(198, 51, 100, 1));
            }
            return List.of(ip(198, 51, 100, 2));
        };
        try {
            f.work.remove().run();
        } finally {
            Thread.interrupted(); // The manual worker ran on the JUnit thread.
        }

        final Submission resolvedB = new Submission(OLD_HANDLE, f.peerB.toHex(), 2, NEW_B);
        assertEquals(List.of(resolvedB), beforeTimeout);
        assertEquals(List.of(resolvedB, new Submission(OLD_HANDLE, f.peerA.toHex(), 1, "")), afterTimeout);
        assertEquals(List.of(5000L), timeoutTimes);
        assertEquals(List.of(false), pendingWork);
        assertEquals(new Submission(OLD_HANDLE, f.peerA.toHex(), 3, ""), f.nativeCalls.submissions.get(2));
        final List<Submission> lateSubmissionsToReplacement = new ArrayList<>(f.nativeCalls.submissions.subList(3, f.nativeCalls.submissions.size()));
        assertEquals(List.of(), lateSubmissionsToReplacement);
        assertEquals(NEW_HANDLE, f.owner.current().handle());
        assertEquals(List.of("I AmneziaWG/test peer(AgIC…CAgI) - Rotation DNS: delivered 198.51.100.2:51820",
                "W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: timeout",
                "W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: "
                        + "skipped (slot busy or pool saturated)"), f.rotationLines);
    }

    /** A replacement must not submit another physical lookup for a key that is still blocked. */
    @Test
    public void replacementDoesNotStartDnsWhileRetiredGenerationStillResolves() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession old = f.rotating(OLD_HANDLE);
        final List<Boolean> replacementQueuedWork = new ArrayList<>();
        f.resolver = (endpoint, cancelled) -> {
            f.down(old);
            f.rotating(NEW_HANDLE);
            assertNull(f.owner.submitDns(f.peerA, () -> { throw new AssertionError("duplicate startup lookup"); }).job());
            f.nativeCalls.request(f.peerA, 1);
            f.scheduler.advance(1000);
            replacementQueuedWork.add(!f.work.isEmpty());
            return List.of(ip(198, 51, 100, 1));
        };
        f.nativeCalls.request(f.peerA, 1);
        f.scheduler.advance(1000);
        try {
            f.work.remove().run();
        } finally {
            Thread.interrupted();
        }

        assertEquals(List.of(false), replacementQueuedWork);
        assertEquals(List.of(new Submission(NEW_HANDLE, f.peerA.toHex(), 1, "")), f.nativeCalls.submissions);
        assertEquals(List.of("W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: "
                + "skipped (slot busy or pool saturated)"), f.rotationLines);
        f.resolver = (endpoint, cancelled) -> List.of(ip(198, 51, 100, 1));
        f.resolve(f.peerA, 2);
        assertEquals(new Submission(NEW_HANDLE, f.peerA.toHex(), 2, NEW_A), f.nativeCalls.submissions.get(1));
    }

    /** A saturated backend reports the refusal immediately and never queues another lookup. */
    @Test
    public void dnsRejectsNewKeysWhenThirtyTwoPhysicalWorkersAreBlocked() throws Exception {
        final Fixture f = new Fixture();
        final ThreadPoolExecutor pool = GoBackendSession.Owner.newDnsExecutor();
        final GoBackendSession.Owner owner = new GoBackendSession.Owner(f.nativeCalls, f.resolver,
                f.scheduler, pool, f.callbacks::add, (tunnel, connected) -> { },
                (service, idle) -> { },
                (message, cause) -> f.warnings.add(message), f.rotationLog());
        final CountDownLatch started = new CountDownLatch(32);
        final CountDownLatch release = new CountDownLatch(1);
        try {
            for (int i = 0; i < 32; ++i)
                assertNotNull(owner.submitDns(Key.fromHex(String.format("%02x", i).repeat(32)), () -> {
                    started.countDown();
                    release.await();
                    return List.of();
                }).job());
            assertTrue(started.await(5, TimeUnit.SECONDS));
            final var refused = owner.submitDns(Key.fromHex("ff".repeat(32)), () -> List.of());
            assertNull(refused.job());
            assertEquals("pool saturated", refused.refusal());
            assertEquals(32, pool.getLargestPoolSize());
            assertTrue(f.warnings.isEmpty());
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
        assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS));
    }

    /** Repeated startup admission refusals warn only once per lookup, with the first reason. */
    @Test
    public void startupDnsWarnsOncePerLookupWithAdmissionRefusalReason() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendStartup.DnsBudget budget = new GoBackendStartup.DnsBudget(
                f.scheduler::now, f.scheduler::advance, f.warnings::add);
        final InetEndpoint endpoint = f.planA.endpoint();
        assertNotNull(f.owner.submitDns(f.peerA, () -> List.of()).job());
        f.scheduler.schedule(() -> f.work.remove().run(), 2000, TimeUnit.MILLISECONDS);

        final Supplier<DnsAdmission<List<String>>> lookup = () -> {
            final var admission = f.owner.submitDns(f.peerA, () -> List.of(NEW_A));
            if (admission.job() != null)
                f.work.remove().run();
            return admission;
        };
        assertEquals(List.of(NEW_A), budget.await(endpoint, f.peerA, lookup));

        f.work.onExecute = () -> {
            if (f.scheduler.now() < 4000)
                throw new RejectedExecutionException("test pool saturation");
        };
        assertEquals(List.of(NEW_A), budget.await(endpoint, f.peerA, lookup));

        final String prefix = "Startup DNS for peer " + f.peerA.toHex() + ": admission refused: ";
        assertEquals(List.of(prefix + "key busy", prefix + "pool saturated"), f.warnings);
        assertTrue(f.causes.isEmpty());
    }

    /** Re-resolution acknowledges a saturated-pool skip with one warning and no worker. */
    @Test
    public void saturatedRotationLookupLogsOneSkipWarning() throws Exception {
        final Fixture f = new Fixture();
        f.rotating(OLD_HANDLE);
        f.work.onExecute = () -> { throw new RejectedExecutionException("test pool saturation"); };
        f.nativeCalls.request(f.peerA, 1);
        f.scheduler.advance(1000);

        assertTrue(f.work.isEmpty());
        assertEquals(List.of(new Submission(OLD_HANDLE, f.peerA.toHex(), 1, "")), f.nativeCalls.submissions);
        assertEquals(List.of("W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: "
                + "skipped (slot busy or pool saturated)"), f.rotationLines);
        assertTrue(f.causes.isEmpty());
    }

    /** An executor failure before lookup starts must propagate without stranding the peer's slot. */
    @Test
    public void unexpectedDnsExecutorFailureReleasesReservedPeerKey() throws Exception {
        final Fixture f = new Fixture();
        final Error failure = new OutOfMemoryError("unable to create native thread");
        f.work.onExecute = () -> { throw failure; };

        assertSame(failure, assertThrows(OutOfMemoryError.class,
                () -> f.owner.submitDns(f.peerA, () -> List.of())));
        f.work.onExecute = () -> { };
        final var replacement = f.owner.submitDns(f.peerA, () -> List.of(NEW_A)).job();
        assertNotNull(replacement);
        f.work.remove().run();
        assertEquals(List.of(NEW_A), replacement.get());
        assertTrue(f.warnings.isEmpty());
    }

    /** Worker exceptions must retain their cause and still acknowledge the unresolved token. */
    @Test
    public void logsResolverRuntimeFailureAndErrorWithCause() throws Exception {
        final Fixture f = new Fixture();
        f.rotating(OLD_HANDLE);
        final RuntimeException runtime = new IllegalStateException("resolver");
        final Error error = new AssertionError("resolver error");
        f.resolver = (endpoint, cancelled) -> { throw runtime; };
        f.resolve(f.peerA, 1);
        f.resolver = (endpoint, cancelled) -> { throw error; };
        f.resolve(f.peerA, 2);

        assertEquals(List.of(runtime, error), f.causes);
        assertEquals(List.of("W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: failed",
                "W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: failed"), f.rotationLines);
        assertEquals(List.of(new Submission(OLD_HANDLE, f.peerA.toHex(), 1, ""),
                new Submission(OLD_HANDLE, f.peerA.toHex(), 2, "")), f.nativeCalls.submissions);
    }

    /**
     * One re-resolution logs one outcome. When the deadline wins, the timeout is the outcome; a
     * resolver that then throws while unwinding the cancellation belongs to a retired job and
     * must not add a second line for the same request.
     */
    @Test
    public void retiredDnsJobLogsNoSecondOutcome() throws Exception {
        final Fixture f = new Fixture();
        f.rotating(OLD_HANDLE);
        f.resolver = (endpoint, cancelled) -> {
            f.scheduler.advance(GoBackendSession.DNS_TIMEOUT_MILLIS);
            throw new IllegalStateException("cancelled lookup unwinding");
        };
        f.nativeCalls.request(f.peerA, 1);
        f.scheduler.advance(1000);
        try {
            f.work.remove().run();
        } finally {
            Thread.interrupted(); // The deadline interrupted the manual worker, which ran on the JUnit thread.
        }

        assertEquals(List.of("W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: timeout"),
                f.rotationLines);
        assertEquals(List.of(new Submission(OLD_HANDLE, f.peerA.toHex(), 1, "")), f.nativeCalls.submissions);
    }

    /** A transient native poll failure must be reported without suppressing future polls. */
    @Test
    public void pollingReportsFailuresAndContinues() throws Exception {
        final Fixture f = new Fixture();
        final RuntimeException statusFailure = new IllegalStateException("status read");
        final Error rotationFailure = new AssertionError("rotation poll");
        f.nativeCalls.readConfig = () -> { throw statusFailure; };
        f.nativeCalls.onPoll = () -> { throw rotationFailure; };
        final GoBackendSession session = f.rotating(OLD_HANDLE);
        f.deliver();
        assertEquals(List.of(), f.deliveredConnectedCallbacks);
        assertEquals(List.of(statusFailure, rotationFailure), f.causes);

        f.nativeCalls.readConfig = () -> "last_handshake_time_sec=123\n";
        f.nativeCalls.onPoll = () -> { };
        f.resolver = (endpoint, cancelled) -> List.of(ip(198, 51, 100, 1));
        f.resolve(f.peerA, 1);
        f.deliver();

        assertEquals(List.of(session.tunnel()), f.deliveredConnectedCallbacks);
        assertEquals(List.of(new Submission(OLD_HANDLE, f.peerA.toHex(), 1, NEW_A)), f.nativeCalls.submissions);
    }

    /** A malformed submission is a Java/native contract bug, not a stale token. */
    @Test
    public void warnsWhenNativeRejectsTheResolutionFormat() throws Exception {
        final Fixture f = new Fixture();
        f.rotating(OLD_HANDLE);
        f.nativeCalls.result = -2;
        f.resolver = (endpoint, cancelled) -> List.of(ip(198, 51, 100, 1));
        f.resolve(f.peerA, 1);

        assertEquals(List.of("W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: "
                + "native rotation rejected the list as malformed"), f.rotationLines);
    }

    /**
     * Each re-resolution says what it delivered or why the old list stays, under the tunnel's tag.
     * Java and Go lines for one peer must be readable together, so the lines use the device's
     * peer name; without them an operator cannot tell a stale answer from an empty one.
     */
    @Test
    public void reResolutionLogsItsOutcomeUnderTheTunnelTag() throws Exception {
        final Fixture f = new Fixture();
        f.rotating(OLD_HANDLE);
        f.resolver = (endpoint, cancelled) -> List.of(ip(198, 51, 100, 1));
        f.resolve(f.peerA, 1);
        assertEquals(List.of("I AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: delivered 198.51.100.1:51820"),
                f.rotationLines);

        f.resolver = (endpoint, cancelled) -> List.of();
        f.resolve(f.peerA, 2);
        assertEquals("W AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: kept previous list: empty",
                f.rotationLines.get(f.rotationLines.size() - 1));

        f.nativeCalls.result = 1;
        f.resolver = (endpoint, cancelled) -> List.of(ip(198, 51, 100, 2));
        f.resolve(f.peerA, 3);
        assertEquals("I AmneziaWG/test peer(AQEB…BAQE) - Rotation DNS: answer discarded, request no longer live",
                f.rotationLines.get(f.rotationLines.size() - 1));
    }

    /**
     * Native rotation receives the distinct DNS answer capped at its limit, and an empty answer
     * submits an empty list, which keeps the native candidates. Go owns the displayed list, so
     * what Go receives is what the details screen later shows.
     */
    @Test
    public void resolutionSubmitsTheCappedDistinctAnswer() throws Exception {
        final Fixture f = new Fixture();
        f.rotating(OLD_HANDLE);
        final List<InetAddress> answer = new ArrayList<>(List.of(ip(198, 51, 100, 1)));
        final Set<String> firstSixteen = new HashSet<>();
        for (int i = 1; i <= 17; ++i) {
            answer.add(ip(198, 51, 100, i));
            if (i <= GoBackendSession.MAX_CANDIDATES)
                firstSixteen.add("198.51.100." + i + ":51820");
        }
        // The production resolver path: the DNS answer has a duplicate and one address over the cap.
        f.resolver = (endpoint, cancelled) -> GoBackendDns.resolve(endpoint,
                List.of(host -> answer.toArray(new InetAddress[0])), f.scheduler.now() + GoBackendSession.DNS_TIMEOUT_MILLIS,
                f.scheduler::now, f.scheduler, cancelled);
        f.resolve(f.peerA, 1);

        final List<String> submitted = List.of(f.nativeCalls.submissions.get(0).endpoints().split(","));
        assertEquals(GoBackendSession.MAX_CANDIDATES, submitted.size());
        assertEquals(firstSixteen, new HashSet<>(submitted));
        f.nativeCalls.result = 1;
        f.resolver = (endpoint, cancelled) -> List.of(ip(203, 0, 113, 1));
        f.resolve(f.peerA, 2);
        assertEquals(new Submission(OLD_HANDLE, f.peerA.toHex(), 2, "203.0.113.1:51820"), f.nativeCalls.submissions.get(1));

        f.nativeCalls.result = 0;
        f.resolver = (endpoint, cancelled) -> List.of();
        f.resolve(f.peerA, 3);
        assertEquals(new Submission(OLD_HANDLE, f.peerA.toHex(), 3, ""), f.nativeCalls.submissions.get(2));
    }

    /**
     * The details screen reads candidates and their states from native rotation, the only owner
     * of the list; a Java copy could drift from what the engine actually probes.
     */
    @Test
    public void statisticsCandidatesComeFromNativeStatus() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession session = f.rotating(OLD_HANDLE);
        f.nativeCalls.rotationStatus = f.peerA.toHex() + "\t" + NEW_A + "\t" + NEW_A + "=active," + OLD_A + "=dead\n";

        assertEquals(new GoBackendWire.PeerStatus(NEW_A, List.of(new Candidate(NEW_A, Statistics.CandidateState.ACTIVE),
                new Candidate(OLD_A, Statistics.CandidateState.DEAD))), session.rotationStatus().get(f.peerA));
    }

    /**
     * A statistics refresh that races DOWN reads a retired handle. Native returns null, and the
     * session reports no candidates instead of throwing into the UI refresh.
     */
    @Test
    public void statusOfRetiredHandleIsEmpty() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession session = f.rotating(OLD_HANDLE);
        f.nativeCalls.rotationStatus = null;

        assertEquals(Map.of(), session.rotationStatus());
    }

    /** A session without rotating peers has no candidates and makes no native status call. */
    @Test
    public void nonrotatingSessionHasNoCandidatesWithoutNativeCall() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession session = f.publish(new Object(), new TestTunnel(), OLD_HANDLE);
        f.nativeCalls.rotationStatus = f.peerA.toHex() + "\t" + OLD_A + "\t" + OLD_A + "=active\n";

        assertEquals(Map.of(), session.rotationStatus());
        assertEquals(0, f.nativeCalls.statusReads);
    }

    /** A newer request supersedes a queued worker, and a duplicate or older token cannot revive it. */
    @Test
    public void newerTokenCancelsOlderQueuedWork() throws Exception {
        final Fixture f = new Fixture();
        f.rotating(OLD_HANDLE);
        f.nativeCalls.request(f.peerA, 1);
        f.scheduler.advance(1000);
        f.nativeCalls.request(f.peerA, 2);
        f.scheduler.advance(1000);
        f.nativeCalls.request(f.peerA, 1);
        f.scheduler.advance(1000);

        f.resolver = (endpoint, cancelled) -> List.of(ip(198, 51, 100, 1));
        while (!f.work.isEmpty())
            f.work.remove().run();

        assertEquals(List.of(new Submission(OLD_HANDLE, f.peerA.toHex(), 2, NEW_A)), f.nativeCalls.submissions);
    }

    /**
     * At the second UP the address that passed in the first session becomes the starting UAPI
     * endpoint and the first native candidate, so a reconnect skips addresses known not to work.
     * The pass travels the production path: the first session's poll, the backend's own writer
     * and directory, then the second UP's read. The shuffle keeps resolver order, so without the
     * ordering the second UP would start on 192.0.2.1.
     */
    @Test
    public void secondUpStartsOnTheLastGoodAddress() throws Exception {
        final Fixture f = new Fixture();
        f.startupDns = host -> {
            final InetAddress[] answer = new InetAddress[GoBackendSession.MAX_CANDIDATES];
            for (int i = 0; i < answer.length; ++i)
                answer[i] = ip(192, 0, 2, 1 + i);
            return answer;
        };
        final ManualExecutor writer = new ManualExecutor();
        f.lastGoodWriter = writer;
        final ThreadPoolExecutor pool = GoBackendSession.Owner.newDnsExecutor();
        final GoBackendSession.Owner owner = new GoBackendSession.Owner(f.nativeCalls, f.resolver,
                f.scheduler, pool, f.callbacks::add, (tunnel, connected) -> { }, (service, idle) -> { },
                (message, cause) -> f.warnings.add(message), f.rotationLog());
        try {
            final AtomicInteger handles = new AtomicInteger(NEW_HANDLE);
            final GoBackend backend = f.backend(owner, new ArrayList<>(),
                    (service, config) -> handles.getAndIncrement());
            final TestTunnel tunnel = new TestTunnel();
            assertEquals(Tunnel.State.UP, backend.setState(tunnel, Tunnel.State.UP, f.hostnameRotatingConfig));
            assertEquals(List.of("endpoint=192.0.2.1:51820"), endpointLines(f.activatedUapis.get(0)));

            f.nativeCalls.pass(f.peerA, "192.0.2.7:51820");
            f.scheduler.advance(1000);
            assertFalse("the poll queued no write", writer.isEmpty());
            while (!writer.isEmpty())
                writer.remove().run();
            assertEquals(Tunnel.State.DOWN, backend.setState(tunnel, Tunnel.State.DOWN, null));
            assertEquals(Tunnel.State.UP, backend.setState(tunnel, Tunnel.State.UP, f.hostnameRotatingConfig));

            assertEquals(List.of("endpoint=192.0.2.7:51820"), endpointLines(f.activatedUapis.get(1)));
            final String candidates = f.nativeCalls.spec.split("\\n")[1].split("\\t")[3];
            assertTrue(candidates, candidates.startsWith("192.0.2.7:51820,192.0.2.1:51820,"));
        } finally {
            pool.shutdownNow();
        }
    }

    private static List<String> endpointLines(final String uapi) {
        return uapi.lines().filter(line -> line.startsWith("endpoint=")).toList();
    }

    /**
     * A pass Go observed before DOWN is saved even if no poll ran since: close drains the passes
     * once before it retires the handle, so a quick reconnect starts on that address. Nothing
     * the retired session's native side reports after DOWN is written.
     */
    @Test
    public void passObservedBeforeDownIsSavedAtClose() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession session = f.rotating(OLD_HANDLE);
        f.nativeCalls.pass(f.peerA, "192.0.2.5:51820");

        f.down(session);
        f.nativeCalls.pass(f.peerA, "192.0.2.6:51820");
        f.scheduler.advance(1000);

        assertEquals(List.of(ip(192, 0, 2, 5), ip(192, 0, 2, 6)), f.lastGood().orderAtStartup(f.peerA,
                f.planA.endpoint(), List.of(ip(192, 0, 2, 6), ip(192, 0, 2, 5))));
    }

    /** A literal endpoint never uses last-good, even though native emits its passes. */
    @Test
    public void literalPeerPassWritesNothing() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession session = f.begin(new Object(), new TestTunnel(), OLD_HANDLE);
        session.enableRotation(ip(10, 0, 0, 1), Map.of(f.peerA, new GoBackendSession.PeerPlan(
                InetEndpoint.parse("192.0.2.1:51820"), ip(10, 0, 0, 2), List.of(ip(192, 0, 2, 1)))), f.lastGood());
        assertTrue(f.owner.publish(session));
        f.scheduler.advance(0);

        f.nativeCalls.pass(f.peerA, "192.0.2.1:51820");
        f.scheduler.advance(1000);

        final String[] files = f.lastGoodDir.list();
        assertTrue(files == null || files.length == 0);
    }

    /** A failed write warns once per session and never affects the tunnel: the store is a hint. */
    @Test
    public void saveFailureWarnsOnceAndKeepsTheTunnelUp() throws Exception {
        final Fixture f = new Fixture();
        f.lastGoodDir = tmp.newFile();
        f.startupDns = host -> new InetAddress[]{ip(192, 0, 2, 1), ip(192, 0, 2, 2), ip(192, 0, 2, 3)};
        final ThreadPoolExecutor pool = GoBackendSession.Owner.newDnsExecutor();
        final GoBackendSession.Owner owner = new GoBackendSession.Owner(f.nativeCalls, f.resolver,
                f.scheduler, pool, f.callbacks::add, (tunnel, connected) -> { }, (service, idle) -> { },
                (message, cause) -> f.warnings.add(message), f.rotationLog());
        try {
            final GoBackend backend = f.backend(owner, new ArrayList<>(), (service, config) -> NEW_HANDLE);
            final TestTunnel tunnel = new TestTunnel();
            assertEquals(Tunnel.State.UP, backend.setState(tunnel, Tunnel.State.UP, f.hostnameRotatingConfig));

            f.nativeCalls.pass(f.peerA, "192.0.2.1:51820");
            f.scheduler.advance(1000);
            f.nativeCalls.pass(f.peerA, "192.0.2.2:51820");
            f.scheduler.advance(1000);

            assertEquals(List.of("W AmneziaWG/test peer(AQEB…BAQE) - Rotation: could not save the last good endpoint"),
                    f.rotationLines.stream().filter(line -> line.contains("could not save the last good endpoint")).toList());
            assertEquals(Tunnel.State.UP, backend.getState(tunnel));
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * The rotation poll is the one task that picks up every peer's DNS request, so a pass whose
     * write is stuck in its sync must not delay it: peer B would lose its 8 s request window.
     */
    @Test(timeout = 10_000)
    public void blockedLastGoodWriteDoesNotDelayAnotherPeersDnsRequest() throws Exception {
        final Fixture f = new Fixture();
        final CountDownLatch inSync = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final ExecutorService writer = Executors.newSingleThreadExecutor();
        f.lastGoodWriter = writer;
        f.lastGoodSync = fd -> {
            inSync.countDown();
            try {
                release.await();
            } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        try {
            f.rotating(OLD_HANDLE);
            f.nativeCalls.pass(f.peerA, "192.0.2.5:51820");
            f.scheduler.advance(1000);
            inSync.await();

            f.nativeCalls.request(f.peerB, 1);
            f.scheduler.advance(1000);

            assertFalse("peer B's DNS request was not picked up", f.work.isEmpty());
        } finally {
            release.countDown();
            writer.shutdown();
        }
    }

    /** A network-change hint reaches native rotation only once the rotating session is published. */
    @Test
    public void resetRotationWaitsForPublication() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession session = f.begin(new Object(), new TestTunnel(), OLD_HANDLE);

        session.enableRotation(ip(10, 0, 0, 1), Map.of(f.peerB, f.planB), f.lastGood());
        session.resetRotation();
        assertEquals(List.of(), f.nativeCalls.resets);
        assertTrue(f.owner.publish(session));
        session.resetRotation();
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.resets);
    }

    /** A session that stops during a hint receives no later hint on its retired handle. */
    @Test
    public void resetAfterSessionStopsInsideNativeCallReachesNoHandle() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession session = f.rotating(OLD_HANDLE);
        f.nativeCalls.onReset = () -> f.down(session);

        session.resetRotation();
        session.resetRotation();
        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.resets);
    }

    /**
     * The backend gives a network hint only to the asking tunnel's rotating handle and never
     * restarts, prepares or closes anything for it.
     */
    @Test
    public void networkHintReachesOnlyThisTunnelsRotatingHandleWithoutRestart() throws Exception {
        final Fixture f = new Fixture();
        final GoBackendSession rotating = f.rotating(OLD_HANDLE);
        final List<String> calls = new ArrayList<>();
        final GoBackend backend = f.backend(calls, (service, config) -> {
            throw new AssertionError("A network hint activated a tunnel");
        });

        backend.resetEndpointRotation(new TestTunnel());
        assertEquals(List.of(), f.nativeCalls.resets);
        backend.resetEndpointRotation(rotating.tunnel());

        assertEquals(List.of(OLD_HANDLE), f.nativeCalls.resets);
        assertEquals(List.of(), calls);
        assertSame(rotating, f.owner.current());
        assertEquals(List.of(), f.nativeCalls.handlesClosed);
        f.down(rotating);
        final TestTunnel ordinary = new TestTunnel();
        f.publish(new Object(), ordinary, NEW_HANDLE);
        backend.resetEndpointRotation(ordinary);
        assertEquals("a session without rotation gets no hint", List.of(OLD_HANDLE), f.nativeCalls.resets);
    }

    private static Inet4Address ip(final int a, final int b, final int c, final int d) {
        try {
            return (Inet4Address) InetAddress.getByAddress(new byte[]{(byte) a, (byte) b, (byte) c, (byte) d});
        } catch (final java.net.UnknownHostException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static final class TestTunnel implements Tunnel {
        private boolean connected;
        private final List<State> states = new ArrayList<>();

        @Override public String getName() { return "test"; }
        @Override public void onStateChange(final State state) {
            states.add(state);
            if (state == State.DOWN)
                connected = false;
        }
    }

    private record Submission(int handle, String key, long token, String endpoints) { }

    @FunctionalInterface
    private interface Activation {
        int activate(Object service, Config config) throws Exception;
    }

    private final class Fixture {
        private final ManualScheduler scheduler = new ManualScheduler();
        private final ManualExecutor work = new ManualExecutor();
        private final Queue<Runnable> callbacks = new ArrayDeque<>();
        private final List<Tunnel> deliveredConnectedCallbacks = new ArrayList<>();
        private final List<Object> stoppedServices = new ArrayList<>();
        private final GoBackendServices<Object> services = new GoBackendServices<>();
        private final Map<Object, GoBackendServices<Object>.Generation> generations = new IdentityHashMap<>();
        private final List<String> warnings = new ArrayList<>();
        private final List<String> rotationLines = new ArrayList<>();
        private final List<Throwable> causes = new ArrayList<>();
        private final FakeNative nativeCalls = new FakeNative(scheduler);
        private final Config config = Config.parse(new BufferedReader(
                new StringReader("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")));
        private final Config editedConfig = Config.parse(new BufferedReader(new StringReader(
                "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nListenPort = 51821\n")));
        private final Key peerA = Key.fromHex("01".repeat(32));
        private final Key peerB = Key.fromHex("02".repeat(32));
        private final Config hostnameRotatingConfig = rotatingConfig("vpn.example.com:51820");
        private final List<String> activatedUapis = new ArrayList<>();
        private final List<Boolean> activatedRotating = new ArrayList<>();
        private long now;
        private long clockStep;
        private File lastGoodDir = new File(tmp.getRoot(), "last-good");
        private Executor lastGoodWriter = Runnable::run;
        private GoBackendLastGood.Sync lastGoodSync = FileDescriptor::sync;
        // A shuffle source that keeps the resolver's order, so startup candidate order is deterministic.
        private final Random resolverOrder = new Random() {
            @Override public int nextInt(final int bound) { return bound - 1; }
        };
        private InetEndpoint.Resolver startupDns = host -> {
            throw new java.net.UnknownHostException(host);
        };
        private final GoBackendSession.PeerPlan planA = new GoBackendSession.PeerPlan(
                InetEndpoint.parse("a.example.com:51820"), ip(10, 0, 0, 2), List.of(ip(192, 0, 2, 1)));
        private final GoBackendSession.PeerPlan planB = new GoBackendSession.PeerPlan(
                InetEndpoint.parse("b.example.com:51820"), ip(10, 0, 0, 3), List.of(ip(192, 0, 2, 2)));
        private GoBackendSession.Resolver resolver = (endpoint, cancelled) -> List.of();
        private final GoBackendSession.Owner owner = new GoBackendSession.Owner(nativeCalls,
                (endpoint, cancelled) -> resolver.resolve(endpoint, cancelled), scheduler, work,
                callbacks::add, (tunnel, connected) -> {
                    ((TestTunnel) tunnel).connected = connected;
                    if (connected)
                        deliveredConnectedCallbacks.add(tunnel);
                }, (service, idle) -> generations.get(service).scheduleStopIfIdle(scheduler, callbacks::add, idle, () -> {
                    assertTrue(Thread.holdsLock(service));
                    stoppedServices.add(service);
                }), (message, cause) -> {
                    warnings.add(message);
                    if (cause != null)
                        causes.add(cause);
                }, rotationLog());

        private final GoBackend downOnly = backend(new ArrayList<>(), (service, activated) -> {
            throw new AssertionError("DOWN activated a tunnel");
        });

        private Fixture() throws Exception { }

        /** A store over {@link #lastGoodDir}, as the backend builds it from its platform. */
        private GoBackendLastGood lastGood() {
            return new GoBackendLastGood(lastGoodDir, lastGoodWriter, lastGoodSync);
        }

        /** Records rotation lines with their level, as logcat shows them. */
        private GoBackendLog.RotationLog rotationLog() {
            return new GoBackendLog.RotationLog() {
                @Override public void info(final String tag, final String message) {
                    rotationLines.add("I " + tag + ' ' + message);
                }

                @Override public void warn(final String tag, final String message, @Nullable final Throwable cause) {
                    rotationLines.add("W " + tag + ' ' + message);
                    if (cause != null)
                        causes.add(cause);
                }
            };
        }

        private Config rotatingConfig(final String endpoint) throws Exception {
            return Config.parse(new BufferedReader(new StringReader("[Interface]\n"
                    + "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.1/32\n"
                    + "[Peer]\nPublicKey = " + peerA.toBase64() + "\nAllowedIPs = 10.0.0.2/32\n"
                    + "Endpoint = " + endpoint + "\nEndpointRotationProbe = 10.0.0.2\n")));
        }

        /** Explicit DOWN through the real backend, which retires the session and requests the idle stop. */
        private void down(final GoBackendSession session) {
            try {
                assertEquals(Tunnel.State.DOWN, downOnly.setState(session.tunnel(), Tunnel.State.DOWN, null));
            } catch (final Exception e) {
                throw new AssertionError(e);
            }
        }

        /** The real backend policy over fake service generations; {@code activation} replaces TUN and JNI setup. */
        private GoBackend backend(final List<String> calls, final Activation activation) {
            return backend(owner, calls, activation);
        }

        private GoBackend backend(final GoBackendSession.Owner sessions, final List<String> calls,
                                  final Activation activation) {
            return new GoBackend(sessions, new GoBackend.Platform() {
                @Override public boolean prepareVpn() { return calls.add("prepare"); }
                @Override public Object startService() { calls.add("start"); return new Object(); }
                @Override public GoBackendSession register(final Object service, final GoBackendSession.Owner sessions,
                                                           final Tunnel tunnel, final Config config) {
                    return generation(service).register(sessions, tunnel, config);
                }
                @Override public void checkAlive(final Object service) { generation(service).checkAlive(); }
                @Override public int activate(final Object service, final Tunnel tunnel, final Config config,
                                              final String uapi, final boolean rotating) throws Exception {
                    activatedUapis.add(uapi);
                    activatedRotating.add(rotating);
                    return activation.activate(service, config);
                }
                @Override public long elapsedRealtime() { return now += clockStep; }
                @Override public InetAddress[] getAllByName(final String host) throws java.net.UnknownHostException {
                    return startupDns.resolve(host);
                }
                @Override public File lastGoodDirectory() { return lastGoodDir; }
                @Override public Random random() { return resolverOrder; }
            }, lastGoodWriter);
        }

        private GoBackendServices<Object>.Generation generation(final Object service) {
            return generations.computeIfAbsent(service, token -> {
                final var created = services.new Generation(token);
                created.create();
                return created;
            });
        }

        private GoBackendSession begin(final Object service, final TestTunnel tunnel, final int handle) {
            final GoBackendSession session = generation(service).register(owner, tunnel, config);
            assertTrue(owner.attachHandle(session, handle));
            return session;
        }

        private GoBackendSession publish(final Object service, final TestTunnel tunnel, final int handle) {
            final GoBackendSession session = begin(service, tunnel, handle);
            assertTrue(owner.publish(session));
            return session;
        }

        private GoBackendSession rotating(final int handle) {
            final GoBackendSession session = begin(new Object(), new TestTunnel(), handle);
            session.enableRotation(ip(10, 0, 0, 1), Map.of(peerA, planA, peerB, planB), lastGood());
            assertTrue(owner.publish(session));
            scheduler.advance(0);
            return session;
        }

        private void resolve(final Key peer, final long token) {
            nativeCalls.request(peer, token);
            scheduler.advance(1000);
            work.remove().run();
        }

        private void deliver() {
            while (!callbacks.isEmpty())
                callbacks.remove().run();
        }
    }

    private static final class FakeNative implements GoBackendSession.Native {
        private final ManualScheduler scheduler;
        private final List<Integer> handlesClosed = new ArrayList<>();
        private final List<Long> polls = new ArrayList<>();
        private final List<Submission> submissions = new ArrayList<>();
        private final List<Integer> resets = new ArrayList<>();
        private final Map<Key, Long> requests = new HashMap<>();
        private final List<String> passes = new ArrayList<>();
        @Nullable private String rotationStatus = "";
        private int statusReads;
        private int result;
        private Runnable onReset = () -> { };
        private String spec = "";
        private Supplier<String> readConfig = () -> "last_handshake_time_sec=123\n";
        private Runnable onPoll = () -> { };
        private boolean closed;

        private FakeNative(final ManualScheduler scheduler) {
            this.scheduler = scheduler;
        }

        private void request(final Key key, final long token) {
            requests.put(key, token);
        }

        private void pass(final Key key, final String endpoint) {
            passes.add("pass\t" + key.toHex() + '\t' + endpoint + '\n');
        }

        // Like api-android.go, a turned-off handle is retired: its poll returns null from then on.
        @Override public void turnOff(final int handle) { handlesClosed.add(handle); }
        @Override public String getConfig(final int handle) { return readConfig.get(); }
        @Override public int startRotation(final int handle, final String spec) { this.spec = spec; return result; }

        @Override
        public String pollRotationRequests(final int handle) {
            onPoll.run();
            polls.add(scheduler.now);
            if (closed || handlesClosed.contains(handle))
                return null;
            final StringBuilder rows = new StringBuilder();
            requests.forEach((key, token) -> rows.append("request\t").append(key.toHex()).append('\t').append(token).append('\n'));
            requests.clear();
            passes.forEach(rows::append);
            passes.clear();
            return rows.toString();
        }

        @Override
        @Nullable
        public String rotationStatus(final int handle) {
            statusReads++;
            return rotationStatus;
        }

        @Override
        public int submitResolution(final int handle, final String key, final long token, final String endpoints) {
            submissions.add(new Submission(handle, key, token, endpoints));
            return result;
        }

        @Override
        public void resetRotation(final int handle) {
            resets.add(handle);
            onReset.run();
        }
    }

    private static class ManualExecutor extends AbstractExecutorService {
        private final Queue<Runnable> pending = new ArrayDeque<>();
        private Runnable onExecute = () -> { };

        @Override public void execute(final Runnable task) { onExecute.run(); pending.add(task); }
        @Override public boolean isShutdown() { return false; }
        @Override public boolean isTerminated() { return false; }
        @Override public void shutdown() { throw new UnsupportedOperationException(); }
        @Override public List<Runnable> shutdownNow() { throw new UnsupportedOperationException(); }
        @Override public boolean awaitTermination(final long timeout, final TimeUnit unit) { throw new UnsupportedOperationException(); }
        final Runnable remove() { return pending.remove(); }
        final boolean isEmpty() { return pending.isEmpty(); }
    }

    static final class ManualScheduler extends ManualExecutor implements ScheduledExecutorService {
        private final Queue<Job<?>> jobs = new PriorityQueue<>(
                Comparator.<Job<?>>comparingLong(job -> job.due).thenComparingLong(job -> job.order));
        private long now;
        private long order;

        long now() {
            return now;
        }

        void advance(final long millis) {
            final long target = now + millis;
            while (!jobs.isEmpty() && jobs.peek().due <= target) {
                final Job<?> job = jobs.remove();
                now = job.due;
                job.fire();
            }
            now = target;
        }

        private <V> Job<V> add(final Callable<V> call, final long delay, final long period, final TimeUnit unit) {
            final Job<V> job = new Job<>(call, unit.toMillis(delay), unit.toMillis(period));
            jobs.add(job);
            return job;
        }

        @Override
        public ScheduledFuture<?> schedule(final Runnable task, final long delay, final TimeUnit unit) {
            return schedule(() -> { task.run(); return null; }, delay, unit);
        }

        @Override
        public <V> ScheduledFuture<V> schedule(final Callable<V> task, final long delay, final TimeUnit unit) {
            return add(task, delay, 0, unit);
        }

        @Override
        public ScheduledFuture<?> scheduleWithFixedDelay(final Runnable task, final long first, final long delay, final TimeUnit unit) {
            return add(() -> { task.run(); return null; }, first, delay, unit);
        }

        @Override
        public ScheduledFuture<?> scheduleAtFixedRate(final Runnable task, final long first, final long period, final TimeUnit unit) {
            return scheduleWithFixedDelay(task, first, period, unit);
        }

        private final class Job<V> extends FutureTask<V> implements ScheduledFuture<V> {
            private final long period;
            private final long order = ManualScheduler.this.order++;
            private long due;

            private Job(final Callable<V> call, final long delay, final long period) {
                super(call);
                due = now + delay;
                this.period = period;
            }

            private void fire() {
                if (period == 0)
                    run();
                else if (runAndReset()) {
                    due += period;
                    jobs.add(this);
                }
            }

            @Override public long getDelay(final TimeUnit unit) { return unit.convert(due - now, TimeUnit.MILLISECONDS); }
            @Override public int compareTo(final Delayed other) { return Long.compare(getDelay(TimeUnit.MILLISECONDS), other.getDelay(TimeUnit.MILLISECONDS)); }
        }
    }
}

/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendSession.DnsAdmission;
import org.amnezia.awg.backend.GoBackendSessionTest.ManualScheduler;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;

import org.junit.Test;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/** Exercises the Android adapters' decision logic with fake addresses and time, not Android calls. */
public class GoBackendAdaptersTest {
    /** Platform DNS may ignore the advisory interrupt and still finish inside the total budget. */
    @Test
    public void usesSlowValidAnswerAfterSliceButBeforeTotalDeadline() throws Exception {
        final ManualScheduler clock = new ManualScheduler();
        final Inet4Address answer = ipv4(1);
        final List<String> networks = new ArrayList<>();
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final List<Inet4Address> result;
        try {
            result = GoBackendDns.resolve(endpoint, List.of(host -> {
                networks.add("first");
                clock.advance(3000);
                return new InetAddress[]{answer};
            }, host -> {
                networks.add("second");
                return new InetAddress[]{ipv4(2)};
            }), 5000, clock::now, clock, () -> false);
            assertFalse(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }

        assertEquals(List.of(answer), result);
        assertEquals(List.of("first"), networks);
    }

    /** A quick DNS failure leaves the second network the remaining total budget. */
    @Test
    public void fastNegativeFallsThroughToSecondNetwork() throws Exception {
        final ManualScheduler clock = new ManualScheduler();
        final Inet4Address answer = ipv4(2);
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final List<Inet4Address> result = GoBackendDns.resolve(endpoint, List.of(host -> {
            clock.advance(100);
            throw new UnknownHostException(host);
        }, host -> {
            clock.advance(4000);
            return new InetAddress[]{answer};
        }), 5000, clock::now, clock, () -> false);

        assertEquals(List.of(answer), result);
    }

    /** A negative answer after a slice interrupt still permits trying the next network in budget. */
    @Test
    public void negativeAfterSliceFallsThroughAndClearsOnlySliceInterrupt() throws Exception {
        final ManualScheduler clock = new ManualScheduler();
        final Inet4Address answer = ipv4(2);
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final List<Inet4Address> result;
        try {
            result = GoBackendDns.resolve(endpoint, List.of(host -> {
                clock.advance(3000);
                assertTrue(Thread.currentThread().isInterrupted());
                return new InetAddress[0];
            }, host -> {
                assertFalse(Thread.currentThread().isInterrupted());
                return new InetAddress[]{answer};
            }), 5000, clock::now, clock, () -> false);
        } finally {
            Thread.interrupted();
        }

        assertEquals(List.of(answer), result);
    }

    /** A concurrent session cancellation still wins even when a slice also interrupted the worker. */
    @Test
    public void sessionCancellationIsNotClearedAsASliceInterrupt() throws Exception {
        final ManualScheduler clock = new ManualScheduler();
        final AtomicBoolean cancelled = new AtomicBoolean();
        final List<String> networks = new ArrayList<>();
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        try {
            final List<Inet4Address> result = GoBackendDns.resolve(endpoint, List.of(host -> {
                networks.add("first");
                clock.advance(3000);
                cancelled.set(true);
                Thread.currentThread().interrupt();
                return new InetAddress[]{ipv4(1)};
            }, host -> {
                networks.add("second");
                return new InetAddress[]{ipv4(2)};
            }), 5000, clock::now, clock, cancelled::get);

            assertEquals(List.of(), result);
            assertEquals(List.of("first"), networks);
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    /** A stuck subsequent lookup gets only what is left of the one startup budget. */
    @Test
    public void startupBudgetIncludesPriorLookupsAndRetriesAndExpiresAtThirtySeconds() throws Exception {
        final ManualScheduler clock = new ManualScheduler();
        final GoBackendStartup.DnsBudget budget = new GoBackendStartup.DnsBudget(clock::now, clock::advance,
                warning -> { throw new AssertionError(warning); });
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final Key key = Key.fromHex("01".repeat(32));
        final FutureTask<List<Inet4Address>> first = new FutureTask<>(() -> List.of(ipv4(1)));
        first.run();
        assertEquals(List.of(ipv4(1)), budget.await(endpoint, key, () -> {
            clock.advance(7000);
            return new DnsAdmission<>(first, null);
        }));
        budget.retry(endpoint);
        final FutureTask<List<Inet4Address>> stuck = new FutureTask<>(List::of) {
            @Override
            public List<Inet4Address> get() {
                throw new AssertionError("startup waited without a DNS deadline");
            }

            @Override
            public List<Inet4Address> get(final long timeout, final TimeUnit unit) throws TimeoutException {
                clock.advance(unit.toMillis(timeout));
                throw new TimeoutException();
            }
        };
        final BackendException failure = assertThrows(BackendException.class,
                () -> budget.await(endpoint, key, () -> new DnsAdmission<>(stuck, null)));
        assertEquals(BackendException.Reason.DNS_RESOLUTION_FAILURE, failure.getReason());
        assertEquals(30_000, clock.now());
        assertTrue(stuck.isCancelled());
    }

    /** Startup retries unsubmitted work and can still use the answer when the slot frees. */
    @Test
    public void startupRetriesBusySlotUntilItFreesWithinBudget() throws Exception {
        final ManualScheduler clock = new ManualScheduler();
        final List<String> warnings = new ArrayList<>();
        final GoBackendStartup.DnsBudget budget = new GoBackendStartup.DnsBudget(clock::now, clock::advance, warnings::add);
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final Key key = Key.fromHex("01".repeat(32));
        final FutureTask<List<Inet4Address>> answer = new FutureTask<>(() -> List.of(ipv4(1)));
        answer.run();
        final List<Long> submissions = new ArrayList<>();

        assertEquals(List.of(ipv4(1)), budget.await(endpoint, key, () -> {
            submissions.add(clock.now());
            return clock.now() >= 3000 ? new DnsAdmission<>(answer, null) : new DnsAdmission<>(null, "key busy");
        }));
        assertEquals(List.of(0L, 1000L, 2000L, 3000L), submissions);
        assertEquals(List.of("Startup DNS for peer " + key.toHex() + ": admission refused: key busy"), warnings);
    }

    /** A slot that never frees does not consume lookup attempts or extend the shared deadline. */
    @Test
    public void startupFailsAtThirtySecondsWhenSlotStaysBusy() throws Exception {
        final ManualScheduler clock = new ManualScheduler();
        final List<String> warnings = new ArrayList<>();
        final GoBackendStartup.DnsBudget budget = new GoBackendStartup.DnsBudget(clock::now, clock::advance, warnings::add);
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final Key key = Key.fromHex("01".repeat(32));
        final List<Long> submissions = new ArrayList<>();

        final BackendException failure = assertThrows(BackendException.class, () -> budget.await(endpoint, key, () -> {
            submissions.add(clock.now());
            return new DnsAdmission<>(null, "key busy");
        }));
        assertEquals(BackendException.Reason.DNS_RESOLUTION_FAILURE, failure.getReason());
        assertEquals(30_000, clock.now());
        assertEquals(29_000L, (long) submissions.get(submissions.size() - 1));
        assertEquals(List.of("Startup DNS for peer " + key.toHex() + ": admission refused: key busy"), warnings);
    }

    /** Empty and IPv6-only responses cannot start an IPv4 probe session. */
    @Test
    public void emptyOrIpv6OnlyInitialAnswerFailsWithDnsReason() throws Exception {
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final InetAddress ipv6 = InetAddress.getByAddress(new byte[16]);
        for (final InetAddress[] answer : List.of(new InetAddress[0], new InetAddress[]{ipv6})) {
            final BackendException error = assertThrows(BackendException.class,
                    () -> GoBackendStartup.initialCandidates(endpoint, host -> answer, new Random(1)));
            assertEquals(BackendException.Reason.DNS_RESOLUTION_FAILURE, error.getReason());
        }
    }

    /** Initial candidates retain only distinct IPv4 and include at most the first sixteen. */
    @Test
    public void initialCandidatesAreDistinctAndCapped() throws Exception {
        final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");
        final List<InetAddress> dns = new ArrayList<>();
        final HashSet<Inet4Address> expected = new HashSet<>();
        dns.add(InetAddress.getByAddress(new byte[16]));
        for (int i = 1; i <= 17; ++i) {
            final Inet4Address address = ipv4(i);
            dns.add(address);
            dns.add(address);
            if (i <= 16)
                expected.add(address);
        }
        final List<Inet4Address> candidates = GoBackendStartup.initialCandidates(endpoint, host -> dns.toArray(new InetAddress[0]), new Random(1));

        assertEquals(16, candidates.size());
        assertEquals(expected, new HashSet<>(candidates));
    }

    /** A missing socket or failed protection is diagnosable but must not fail startup. */
    @Test
    public void protectsBothAvailableSocketsAndOnlyWarnsOnFailureOrAbsence() {
        final List<Integer> protectedSockets = new ArrayList<>();
        final List<String> warnings = new ArrayList<>();
        GoBackendStartup.protectSockets(5, 6, socket -> {
            protectedSockets.add(socket);
            return socket == 6;
        }, warnings::add);
        GoBackendStartup.protectSockets(-1, -1, socket -> {
            protectedSockets.add(socket);
            return true;
        }, warnings::add);

        assertEquals(List.of(5, 6), protectedSockets);
        assertEquals(2, warnings.size());
    }

    private static Inet4Address ipv4(final int last) throws UnknownHostException {
        return (Inet4Address) InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, (byte) last});
    }
}

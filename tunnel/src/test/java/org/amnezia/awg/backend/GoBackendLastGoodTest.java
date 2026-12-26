/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Pins the last-good endpoint store against a real temporary directory: startup ordering, the
 * anti-goal that a record DNS no longer returns is forgotten, write suppression and atomic writes.
 * Session wiring (which passes reach the store) is covered in {@link GoBackendSessionTest}.
 */
public class GoBackendLastGoodTest {
    @Rule public final TemporaryFolder tmp = new TemporaryFolder();

    private final Key key = Key.fromHex("01".repeat(32));
    private final InetEndpoint endpoint = InetEndpoint.parse("vpn.example.com:51820");

    public GoBackendLastGoodTest() throws Exception { }

    /**
     * Spec: last-good goes first when DNS still returns it; the rest keep their shuffled order. This
     * is the feature's payoff: a reconnect starts on the address that worked instead of a random one.
     */
    @Test
    public void rememberedAddressMovesFrontWhenResolutionStillHasIt() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        store.remember(key, endpoint, ip(3));

        assertEquals(List.of(ip(3), ip(1), ip(2)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(3), ip(2))));
    }

    /** Anti-goal: never connect to an address current DNS no longer returns; the record is forgotten. */
    @Test
    public void recordIsDeletedWhenResolutionDropsIt() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        store.remember(key, endpoint, ip(9));

        assertEquals(List.of(ip(1), ip(2)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(2))));
        assertFalse(record().exists());
    }

    /**
     * Spec: a pass of the stored address is not rewritten, so a healthy peer costs no flash writes.
     * The record's modification time is the observable proof that no write happened.
     */
    @Test
    public void unchangedAddressIsNotRewritten() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        store.remember(key, endpoint, ip(3));
        final long old = 1_000_000_000_000L;
        assertTrue(record().setLastModified(old));

        store.remember(key, endpoint, ip(3));

        assertEquals(old, record().lastModified());
        assertEquals("192.0.2.3\n", read(record()));
    }

    /** A port change is a different record, so the old port's address is not applied. */
    @Test
    public void recordIsKeyedByHostAndPort() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        store.remember(key, endpoint, ip(3));

        assertEquals(List.of(ip(1), ip(3)),
                store.orderAtStartup(key, InetEndpoint.parse("vpn.example.com:51821"), List.of(ip(1), ip(3))));
    }

    /** Corrupt content counts as no record and is removed, so UP keeps the DNS order. */
    @Test
    public void unreadableRecordIsDeletedAndIgnored() throws Exception {
        write(record(), "not-an-ip\n");

        assertEquals(List.of(ip(1), ip(2)),
                store(tmp.getRoot()).orderAtStartup(key, endpoint, List.of(ip(1), ip(2))));
        assertFalse(record().exists());
    }

    /**
     * Storage hygiene: a first write creates the directory and leaves exactly one record file, so
     * the store never accumulates temp files in the app's private storage.
     */
    @Test
    public void writeCreatesTheDirectoryAtomically() throws Exception {
        final File directory = new File(tmp.getRoot(), "d");
        store(directory).remember(key, endpoint, ip(3));

        assertArrayEquals(new String[]{GoBackendLastGood.fileName(key, endpoint)}, directory.list());
        assertEquals("192.0.2.3\n", read(new File(directory, GoBackendLastGood.fileName(key, endpoint))));
    }

    /**
     * Records are keyed by peer key and host: reading one record neither reorders by another's
     * address nor deletes it, or two peers (or two hosts of one peer) would erase each other's hint.
     */
    @Test
    public void recordsOfOtherKeysAndHostsAreIndependent() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        final Key otherKey = Key.fromHex("02".repeat(32));
        final InetEndpoint otherHost = InetEndpoint.parse("other.example.com:51820");
        store.remember(key, endpoint, ip(3));
        store.remember(otherKey, endpoint, ip(5));
        store.remember(key, otherHost, ip(7));

        assertEquals(List.of(ip(1), ip(5), ip(7)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(5), ip(7))));

        assertFalse(record().exists());
        assertEquals("192.0.2.5\n", read(new File(tmp.getRoot(), GoBackendLastGood.fileName(otherKey, endpoint))));
        assertEquals("192.0.2.7\n", read(new File(tmp.getRoot(), GoBackendLastGood.fileName(key, otherHost))));
    }

    /** A pass of a different address replaces the record, so the next UP starts on the newer one. */
    @Test
    public void changedAddressReplacesTheRecord() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        store.remember(key, endpoint, ip(3));

        store.remember(key, endpoint, ip(4));

        assertEquals("192.0.2.4\n", read(record()));
        assertArrayEquals(new String[]{GoBackendLastGood.fileName(key, endpoint)}, tmp.getRoot().list());
        assertEquals(List.of(ip(4), ip(1), ip(3)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(4), ip(3))));
    }

    /**
     * A failed replace reports the error and removes its temp file, so repeated failures cannot
     * fill the app's private storage.
     */
    @Test
    public void failedReplaceLeavesNoTempFile() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        assertTrue(record().mkdirs());

        assertThrows(IOException.class, () -> store.remember(key, endpoint, ip(3)));

        assertArrayEquals(new String[0], tmp.getRoot().list((directory, name) -> name.endsWith(".tmp")));
    }

    /**
     * After UP forgets a record, the same address passing again is written again; a stale
     * in-memory copy must not suppress it, or the hint would be lost until the address changes.
     */
    @Test
    public void deletedRecordIsRewrittenByTheNextPass() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        store.remember(key, endpoint, ip(9));
        store.orderAtStartup(key, endpoint, List.of(ip(1), ip(2)));

        store.remember(key, endpoint, ip(9));

        assertEquals("192.0.2.9\n", read(record()));
    }

    /**
     * Records are read independently: while one record's startup read is stuck inside its own
     * lock, another record's startup read completes, so a slow read for one peer cannot delay
     * another peer's UP. The stuck read is held by its candidate list, not by the filesystem.
     */
    @Test
    public void stuckRecordReadDoesNotDelayAnotherRecordsStartup() throws Exception {
        final GoBackendLastGood store = store(tmp.getRoot());
        store.remember(key, endpoint, ip(3));
        final CountDownLatch inside = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final List<Inet4Address> stuck = new ArrayList<>(List.of(ip(1), ip(3))) {
            @Override public boolean contains(final Object address) {
                inside.countDown();
                try {
                    if (!release.await(10, TimeUnit.SECONDS))
                        throw new AssertionError("never released");
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return super.contains(address);
            }
        };
        final ExecutorService threads = Executors.newFixedThreadPool(2);
        try {
            final Future<List<Inet4Address>> x = threads.submit(() -> store.orderAtStartup(key, endpoint, stuck));
            assertTrue(inside.await(5, TimeUnit.SECONDS));

            final Future<List<Inet4Address>> y = threads.submit(() ->
                    store.orderAtStartup(Key.fromHex("02".repeat(32)), endpoint, List.of(ip(1))));
            assertEquals(List.of(ip(1)), y.get(5, TimeUnit.SECONDS));

            release.countDown();
            assertEquals(List.of(ip(3), ip(1)), x.get(5, TimeUnit.SECONDS));
        } finally {
            release.countDown();
            threads.shutdown();
        }
        assertTrue(threads.awaitTermination(5, TimeUnit.SECONDS));
    }

    /**
     * A pass still queued when the next UP reads its record wins over the file, so a quick
     * reconnect starts on the address the last session saw pass. The UP path writes nothing; the
     * writer later stores only the latest queued pass.
     */
    @Test
    public void startupPrefersItsRecordsQueuedPassAndLeavesTheWriteToTheWriter() throws Exception {
        final List<Runnable> queued = new ArrayList<>();
        final GoBackendLastGood store = new GoBackendLastGood(tmp.getRoot(), queued::add);
        store.remember(key, endpoint, ip(2));
        store.save(key, endpoint, ip(9), failure -> { throw new AssertionError(failure); });
        store.save(key, endpoint, ip(3), failure -> { throw new AssertionError(failure); });

        assertEquals(List.of(ip(3), ip(1), ip(2)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(2), ip(3))));
        assertEquals("192.0.2.2\n", read(record()));

        queued.forEach(Runnable::run);
        assertEquals("192.0.2.3\n", read(record()));
    }

    /**
     * Anti-goal: a queued pass whose address fresh DNS no longer returns is forgotten with the
     * record; otherwise the writer would later re-create a record for the dropped address.
     */
    @Test
    public void queuedPassDroppedByResolutionIsNotWrittenLater() throws Exception {
        final List<Runnable> queued = new ArrayList<>();
        final GoBackendLastGood store = new GoBackendLastGood(tmp.getRoot(), queued::add);
        store.save(key, endpoint, ip(9), failure -> { throw new AssertionError(failure); });

        assertEquals(List.of(ip(1), ip(2)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(2))));
        queued.forEach(Runnable::run);

        assertFalse(record().exists());
    }

    /** The write failure goes to the pass's own callback, so the session that saw it can warn. */
    @Test
    public void failedQueuedWriteReachesItsCallback() throws Exception {
        final GoBackendLastGood store = store(tmp.newFile());
        final List<Exception> failures = new ArrayList<>();

        store.save(key, endpoint, ip(3), failures::add);

        assertEquals(1, failures.size());
    }

    private static GoBackendLastGood store(final File directory) {
        return new GoBackendLastGood(directory, Runnable::run);
    }

    private File record() {
        return new File(tmp.getRoot(), GoBackendLastGood.fileName(key, endpoint));
    }

    private static Inet4Address ip(final int last) throws IOException {
        return (Inet4Address) InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, (byte) last});
    }

    private static void write(final File file, final String text) throws IOException {
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(text.getBytes(StandardCharsets.US_ASCII));
        }
    }

    private static String read(final File file) throws IOException {
        return new String(Files.readAllBytes(file.toPath()), StandardCharsets.US_ASCII);
    }
}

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
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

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

    /** Spec: last-good goes first when DNS still returns it; the rest keep their shuffled order. */
    @Test
    public void rememberedAddressMovesFrontWhenResolutionStillHasIt() throws Exception {
        final GoBackendLastGood store = new GoBackendLastGood(tmp.getRoot());
        store.remember(key, endpoint, ip(3));

        assertEquals(List.of(ip(3), ip(1), ip(2)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(3), ip(2))));
    }

    /** Anti-goal: never connect to an address current DNS no longer returns; the record is forgotten. */
    @Test
    public void recordIsDeletedWhenResolutionDropsIt() throws Exception {
        final GoBackendLastGood store = new GoBackendLastGood(tmp.getRoot());
        store.remember(key, endpoint, ip(9));

        assertEquals(List.of(ip(1), ip(2)), store.orderAtStartup(key, endpoint, List.of(ip(1), ip(2))));
        assertFalse(record().exists());
    }

    /** Spec: a pass of the stored address is not rewritten, so a healthy peer costs no flash writes. */
    @Test
    public void unchangedAddressIsNotRewritten() throws Exception {
        final GoBackendLastGood store = new GoBackendLastGood(tmp.getRoot());
        store.remember(key, endpoint, ip(3));
        write(record(), "192.0.2.99\n");

        store.remember(key, endpoint, ip(3));

        assertEquals("192.0.2.99\n", read(record()));
    }

    /** Review Focus 1: a port change is a different record, so the old port's address is not applied. */
    @Test
    public void recordIsKeyedByHostAndPort() throws Exception {
        final GoBackendLastGood store = new GoBackendLastGood(tmp.getRoot());
        store.remember(key, endpoint, ip(3));

        assertEquals(List.of(ip(1), ip(3)),
                store.orderAtStartup(key, InetEndpoint.parse("vpn.example.com:51821"), List.of(ip(1), ip(3))));
    }

    /** Review Focus 2: corrupt content counts as no record and is removed, so UP keeps the DNS order. */
    @Test
    public void unreadableRecordIsDeletedAndIgnored() throws Exception {
        write(record(), "not-an-ip\n");

        assertEquals(List.of(ip(1), ip(2)),
                new GoBackendLastGood(tmp.getRoot()).orderAtStartup(key, endpoint, List.of(ip(1), ip(2))));
        assertFalse(record().exists());
    }

    /** A first write creates the directory and leaves no temp file behind that a later read could trip on. */
    @Test
    public void writeCreatesTheDirectoryAtomically() throws Exception {
        final File directory = new File(tmp.getRoot(), "d");
        new GoBackendLastGood(directory).remember(key, endpoint, ip(3));

        assertArrayEquals(new String[]{GoBackendLastGood.fileName(key, endpoint)}, directory.list());
        assertEquals("192.0.2.3\n", read(new File(directory, GoBackendLastGood.fileName(key, endpoint))));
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

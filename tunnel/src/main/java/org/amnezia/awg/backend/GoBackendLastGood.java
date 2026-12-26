/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.config.InetAddresses;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.config.ParseException;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import androidx.annotation.Nullable;

/**
 * Remembers, per peer key and configured {@code host:port}, the last address that passed a probe,
 * so the next UP can try it first. It is a hint: the address counts only if it is among the up to
 * {@link GoBackendSession#MAX_CANDIDATES} addresses kept from the fresh resolution, otherwise the
 * record is forgotten, and a missing, unreadable or unwritable record never blocks a tunnel. Each
 * record is one file holding {@code <IPv4>\n}, named by {@link #fileName}.
 *
 * <p>A pass that cleared the session check can still be written after a newer UP has read or
 * deleted the record. This window is accepted because it affects only the hint: every UP filters
 * the record against its own fresh DNS answer.
 *
 * <p>{@code android.util.AtomicFile} is not used because the JVM tests run without framework
 * classes and {@code :tunnel} has no {@code androidx.core} dependency.
 */
@NonNullForAll
final class GoBackendLastGood {
    private final File directory;
    // File name -> the address this store last read or wrote there, to skip rewriting it.
    private final Map<String, Inet4Address> known = new HashMap<>();

    GoBackendLastGood(final File directory) {
        this.directory = directory;
    }

    /** sha256Hex(key.toHex() + "|" + endpoint.getHost() + ":" + endpoint.getPort()). */
    static String fileName(final Key key, final InetEndpoint endpoint) {
        final byte[] digest;
        try {
            digest = MessageDigest.getInstance("SHA-256").digest((key.toHex() + '|' + endpoint.getHost() + ':'
                    + endpoint.getPort()).getBytes(StandardCharsets.UTF_8));
        } catch (final NoSuchAlgorithmException impossible) {
            // Every Java and Android platform must provide SHA-256.
            throw new IllegalStateException(impossible);
        }
        final StringBuilder hex = new StringBuilder(digest.length * 2);
        for (final byte b : digest)
            hex.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        return hex.toString();
    }

    /**
     * Returns shuffled with the remembered address first if shuffled contains it (others keep order);
     * otherwise deletes any record and returns shuffled unchanged. I/O errors and unreadable content count
     * as no record (an unreadable file is also deleted). Never throws.
     */
    synchronized List<Inet4Address> orderAtStartup(final Key key, final InetEndpoint endpoint,
                                                   final List<Inet4Address> shuffled) {
        final String name = fileName(key, endpoint);
        final File record = new File(directory, name);
        final Inet4Address remembered = read(record);
        if (remembered == null || !shuffled.contains(remembered)) {
            known.remove(name);
            // A failed delete leaves a record the next UP judges again; it never blocks this one.
            record.delete();
            return shuffled;
        }
        known.put(name, remembered);
        final List<Inet4Address> ordered = new ArrayList<>(shuffled.size());
        ordered.add(remembered);
        for (final Inet4Address address : shuffled) {
            if (!address.equals(remembered))
                ordered.add(address);
        }
        return ordered;
    }

    /** Writes address unless it equals what this store last read or wrote for that record. Atomic replace. */
    synchronized void remember(final Key key, final InetEndpoint endpoint, final Inet4Address address)
            throws IOException {
        final String name = fileName(key, endpoint);
        if (address.equals(known.get(name)))
            return;
        if (!directory.mkdirs() && !directory.isDirectory())
            throw new IOException("Cannot create directory " + directory);
        final File temp = File.createTempFile(name, ".tmp", directory);
        boolean replaced = false;
        try {
            try (FileOutputStream out = new FileOutputStream(temp)) {
                out.write((address.getHostAddress() + "\n").getBytes(StandardCharsets.US_ASCII));
                out.getFD().sync();
            }
            if (!temp.renameTo(new File(directory, name)))
                throw new IOException("Cannot replace " + name + " in " + directory);
            replaced = true;
        } finally {
            if (!replaced)
                temp.delete();
        }
        known.put(name, address);
    }

    /** Reads a record's IPv4 address, or null when it is absent, unreadable or not numeric IPv4. */
    @Nullable
    private static Inet4Address read(final File record) {
        final String line;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(record), StandardCharsets.US_ASCII))) {
            line = reader.readLine();
        } catch (final IOException noRecord) {
            return null;
        }
        if (line == null)
            return null;
        try {
            final InetAddress address = InetAddresses.parse(line);
            return address instanceof Inet4Address ipv4 ? ipv4 : null;
        } catch (final ParseException unreadable) {
            return null;
        }
    }
}

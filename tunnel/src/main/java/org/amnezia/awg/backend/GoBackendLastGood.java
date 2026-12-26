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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.function.Consumer;

import androidx.annotation.Nullable;

/**
 * Remembers, per peer key and configured {@code host:port}, the last address that passed a probe,
 * so the next UP can try it first. It is a hint: the address counts only if it is among the up to
 * {@link GoBackendSession#MAX_CANDIDATES} addresses kept from the fresh resolution, otherwise the
 * record is forgotten, and a missing, unreadable or unwritable record never blocks a tunnel. Each
 * record is one file holding {@code <IPv4>\n}, named by {@link #fileName}.
 *
 * <p>Passes are saved off the caller's thread: {@link #save} only queues, and one writer thread
 * writes the latest queued pass per record, so all writes are serialized. Only reads are
 * independent per record: each record has its own lock, so a startup read of one record never
 * waits on another record's write, while a read and a write of the same record exclude each
 * other. A startup read prefers the record's queued pass to the file and writes nothing.
 *
 * <p>A pass claimed by a poll that races its session's close can still be written after a newer
 * UP has read or deleted the record; see "Accepted limits" in
 * {@code docs/superpowers/specs/2026-12-25-endpoint-rotation-diagnostics-design.md}.
 *
 * <p>{@code android.util.AtomicFile} is not used because the JVM tests run without framework
 * classes and {@code :tunnel} has no {@code androidx.core} dependency.
 */
@NonNullForAll
final class GoBackendLastGood {
    private record Pass(Key key, InetEndpoint endpoint, Inet4Address address, Consumer<Exception> onFailure) { }

    private final File directory;
    private final Executor writer;
    private final Map<String, Object> recordLocks = new ConcurrentHashMap<>();
    // File name -> the latest pass not yet written. Guarded by itself and never held across I/O.
    private final Map<String, Pass> pending = new HashMap<>();

    /** The writer runs queued writes in order on one thread; the backend owns it. */
    GoBackendLastGood(final File directory, final Executor writer) {
        this.directory = directory;
        this.writer = writer;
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
     * Queues {@code address} as the record's latest pass and returns without I/O. Only the latest
     * queued pass per record is written; {@code onFailure} runs on the writer with the I/O or
     * unchecked failure, so no failure escapes the writer.
     */
    void save(final Key key, final InetEndpoint endpoint, final Inet4Address address,
              final Consumer<Exception> onFailure) {
        final String name = fileName(key, endpoint);
        final Pass pass = new Pass(key, endpoint, address, onFailure);
        synchronized (pending) {
            if (pending.put(name, pass) != null)
                return;
        }
        try {
            writer.execute(() -> writePending(name));
        } catch (final RuntimeException | Error e) {
            synchronized (pending) {
                pending.remove(name, pass);
            }
            throw e;
        }
    }

    /**
     * Returns shuffled with the remembered address first if shuffled contains it (others keep order);
     * otherwise forgets the record (deletes its file and drops its queued pass) and returns shuffled
     * unchanged. The record's queued pass, if any, is the remembered address in preference to the
     * file; a kept pass stays queued for the writer, so this UP-path call never writes. I/O errors and unreadable content count as no record (an
     * unreadable file is also deleted). Never throws.
     */
    List<Inet4Address> orderAtStartup(final Key key, final InetEndpoint endpoint, final List<Inet4Address> shuffled) {
        final String name = fileName(key, endpoint);
        final File record = new File(directory, name);
        synchronized (recordLock(name)) {
            final Pass queued;
            synchronized (pending) {
                queued = pending.get(name);
            }
            final Inet4Address remembered = queued != null ? queued.address() : read(record);
            if (remembered == null || !shuffled.contains(remembered)) {
                if (queued != null) {
                    synchronized (pending) {
                        pending.remove(name, queued);
                    }
                }
                // A failed delete leaves a record the next UP judges again; it never blocks this one.
                record.delete();
                return shuffled;
            }
            return order(remembered, shuffled);
        }
    }

    private static List<Inet4Address> order(final Inet4Address remembered, final List<Inet4Address> shuffled) {
        final List<Inet4Address> ordered = new ArrayList<>(shuffled.size());
        ordered.add(remembered);
        for (final Inet4Address address : shuffled) {
            if (!address.equals(remembered))
                ordered.add(address);
        }
        return ordered;
    }

    /** Writes address unless the record already holds it. Atomic replace; blocks until durable. */
    void remember(final Key key, final InetEndpoint endpoint, final Inet4Address address) throws IOException {
        final String name = fileName(key, endpoint);
        synchronized (recordLock(name)) {
            if (!address.equals(read(new File(directory, name))))
                write(name, address);
        }
    }

    private Object recordLock(final String name) {
        return recordLocks.computeIfAbsent(name, unused -> new Object());
    }

    /** Writes the record's queued pass, if any, under the record lock. */
    private void writePending(final String name) {
        synchronized (recordLock(name)) {
            final Pass pass;
            synchronized (pending) {
                pass = pending.remove(name);
            }
            if (pass == null)
                return;
            try {
                remember(pass.key(), pass.endpoint(), pass.address());
            } catch (final IOException | RuntimeException e) {
                // An unchecked failure here must not kill the writer thread, and with it the process.
                pass.onFailure().accept(e);
            }
        }
    }

    private void write(final String name, final Inet4Address address) throws IOException {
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

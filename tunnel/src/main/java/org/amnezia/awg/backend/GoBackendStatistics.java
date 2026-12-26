/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;
import org.amnezia.awg.util.NonNullForAll;

import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

import androidx.annotation.Nullable;

/** Reads peer statistics and status from the native backend's UAPI snapshot. */
@NonNullForAll
final class GoBackendStatistics {
    private static final String HANDSHAKE_SECONDS = "last_handshake_time_sec";

    private GoBackendStatistics() { }

    /**
     * Reads each public-key block independently; malformed keys are not peers. A rotating peer's
     * applied endpoint and candidates come from {@code rotation}, one native snapshot, because
     * the UAPI read can predate a switch; other peers use the UAPI {@code endpoint}.
     */
    static Statistics parse(final String uapi, final Map<Key, GoBackendWire.PeerStatus> rotation,
                            final LongSupplier elapsedMillis, final BooleanSupplier current) {
        final Statistics stats = new Statistics(elapsedMillis, current);
        Key key = null;
        long rx = 0;
        long tx = 0;
        long handshake = 0;
        String endpoint = null;
        for (final String line : uapi.split("\n")) {
            final int separator = line.indexOf('=');
            if (separator < 0)
                continue;
            final String name = line.substring(0, separator);
            final String value = line.substring(separator + 1);
            if (name.equals("public_key")) {
                if (key != null)
                    add(stats, key, rx, tx, handshake, endpoint, rotation.get(key));
                rx = 0;
                tx = 0;
                handshake = 0;
                endpoint = null;
                try {
                    key = Key.fromHex(value);
                } catch (final KeyFormatException ignored) {
                    key = null;
                }
            } else if (key != null) {
                try {
                    switch (name) {
                        case "rx_bytes" -> rx = Long.parseLong(value);
                        case "tx_bytes" -> tx = Long.parseLong(value);
                        case HANDSHAKE_SECONDS -> handshake += Long.parseLong(value) * 1000;
                        case "last_handshake_time_nsec" -> handshake += Long.parseLong(value) / 1_000_000;
                        case "endpoint" -> endpoint = value.isEmpty() ? null : value;
                        default -> { }
                    }
                } catch (final NumberFormatException ignored) {
                    switch (name) {
                        case "rx_bytes" -> rx = 0;
                        case "tx_bytes" -> tx = 0;
                        default -> handshake = 0;
                    }
                }
            }
        }
        if (key != null)
            add(stats, key, rx, tx, handshake, endpoint, rotation.get(key));
        return stats;
    }

    private static void add(final Statistics stats, final Key key, final long rx, final long tx, final long handshake,
                            @Nullable final String endpoint, @Nullable final GoBackendWire.PeerStatus rotation) {
        if (rotation == null)
            stats.add(key, rx, tx, handshake, endpoint, List.of());
        else
            stats.add(key, rx, tx, handshake, rotation.applied(), rotation.candidates());
    }

    /** Reads the first handshake timestamp in seconds, or -1 if absent and -2 if unreadable. */
    static long firstHandshake(@Nullable final String uapi) {
        if (uapi == null)
            return -2;
        for (final String line : uapi.split("\n")) {
            if (line.startsWith(HANDSHAKE_SECONDS + '=')) {
                try {
                    return Long.parseLong(line.substring(HANDSHAKE_SECONDS.length() + 1));
                } catch (final NumberFormatException ignored) {
                    return -2;
                }
            }
        }
        return -1;
    }
}

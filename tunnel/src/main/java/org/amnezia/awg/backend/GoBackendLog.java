/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.util.NonNullForAll;

import androidx.annotation.Nullable;

/**
 * Log identity shared with amneziawg-go's device lines: one tag per tunnel and the device's own
 * peer name, so a peer's Go rotation lines and Java DNS lines read together in logcat.
 */
@NonNullForAll
final class GoBackendLog {
    private GoBackendLog() { }

    /** Rotation lines under a tunnel's own tag; production writes android.util.Log. */
    interface RotationLog {
        void info(String tag, String message);

        void warn(String tag, String message, @Nullable Throwable cause);
    }

    /** Returns the tag amneziawg-go logs this tunnel's device under. */
    static String tag(final String tunnelName) {
        return "AmneziaWG/" + tunnelName;
    }

    /**
     * Returns the name amneziawg-go's {@code Peer.String} prints for {@code key}:
     * {@code peer(XXXX…YYYY)}, base64 characters 0:4 and 39:43 of the 32 key bytes. Character
     * 43 is the {@code =} pad, which the device does not print.
     */
    static String peer(final Key key) {
        final String b64 = key.toBase64();
        return "peer(" + b64.substring(0, 4) + '…' + b64.substring(39, 43) + ')';
    }
}

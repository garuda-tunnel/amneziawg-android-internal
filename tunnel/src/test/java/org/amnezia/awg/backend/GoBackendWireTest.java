/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendWire.Request;
import org.amnezia.awg.backend.GoBackendWire.Result;
import org.amnezia.awg.config.InetEndpoint;
import org.amnezia.awg.crypto.Key;
import org.amnezia.awg.crypto.KeyFormatException;

import org.junit.Test;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import androidx.annotation.Nullable;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Pins the Java side of the libwg-go rotation wire format against a recording JNI fake. The Go
 * side of the same grammar is tested in {@code rotation/control_test.go}.
 */
public class GoBackendWireTest {
    private final Key peerA = Key.fromHex("01".repeat(32));
    private final Key peerB = Key.fromHex("02".repeat(32));

    public GoBackendWireTest() throws KeyFormatException { }

    /** The start spec is the probe source, then key, target, re-resolve flag and candidates per peer. */
    @Test
    public void startSpecCarriesSourceHeaderAndOnePeerRowEach() throws Exception {
        final RecordingNative jni = new RecordingNative();
        final Map<Key, GoBackendSession.PeerPlan> plans = new LinkedHashMap<>();
        plans.put(peerA, new GoBackendSession.PeerPlan(InetEndpoint.parse("vpn.example.com:51820"),
                ip(10, 0, 0, 2), List.of(ip(192, 0, 2, 1), ip(192, 0, 2, 2))));
        plans.put(peerB, new GoBackendSession.PeerPlan(InetEndpoint.parse("192.0.2.9:51821"),
                ip(10, 0, 0, 3), List.of(ip(192, 0, 2, 9))));

        assertEquals(Result.ACCEPTED, wire(jni).startRotation(7, ip(10, 0, 0, 1), plans));

        assertEquals("10.0.0.1\n"
                + peerA.toHex() + "\t10.0.0.2\t1\t192.0.2.1:51820,192.0.2.2:51820\n"
                + peerB.toHex() + "\t10.0.0.3\t0\t192.0.2.9:51821\n", jni.spec);
    }

    /**
     * Request rows decode to typed requests; every malformed row is reported and skipped, not fatal.
     * Only which rows are reported is pinned, not the wording or the number of warnings.
     */
    @Test
    public void pollDecodesRowsAndReportsEveryMalformedOne() {
        final RecordingNative jni = new RecordingNative();
        final List<String> warnings = new ArrayList<>();
        final List<String> valid = List.of(peerA.toHex() + "\t3", peerB.toHex() + "\t5");
        final List<String> malformed = List.of("not-a-key\t4", peerB.toHex() + "\tnan", "no-separator");
        jni.rows = valid.get(0) + '\n' + String.join("\n", malformed) + '\n' + valid.get(1) + '\n';

        final List<Request> requests = new GoBackendWire(jni, (message, cause) -> warnings.add(message)).pollRequests(7);

        assertEquals(List.of(new Request(peerA, 3), new Request(peerB, 5)), requests);
        for (final String row : malformed)
            assertTrue(row, warnings.stream().anyMatch(warning -> warning.contains(row)));
        for (final String row : valid)
            assertTrue(row, warnings.stream().noneMatch(warning -> warning.contains(row)));
    }

    /** An idle live handle claims nothing; a retired one reports that rotation is no longer live. */
    @Test
    public void pollDistinguishesIdleFromRetired() {
        final RecordingNative jni = new RecordingNative();
        jni.rows = "";
        assertEquals(List.of(), wire(jni).pollRequests(7));
        jni.rows = null;
        assertNull(wire(jni).pollRequests(7));
    }

    /** A resolution is the comma-joined list for the request's key and token. */
    @Test
    public void submitEncodesRequestAndEndpointList() {
        final RecordingNative jni = new RecordingNative();

        wire(jni).submit(7, new Request(peerA, 9), List.of("192.0.2.1:51820", "192.0.2.2:51820"));
        wire(jni).submit(7, new Request(peerB, 10), List.of());

        assertEquals(List.of(peerA.toHex() + " 9 192.0.2.1:51820,192.0.2.2:51820", peerB.toHex() + " 10 "),
                jni.submissions);
    }

    /** Every documented native code has one meaning; an undocumented code is a contract bug. */
    @Test
    public void nativeCodesMapToResults() {
        final RecordingNative jni = new RecordingNative();
        final GoBackendWire wire = wire(jni);
        final Map<Integer, Result> expected = Map.of(0, Result.ACCEPTED, 1, Result.STALE,
                -1, Result.NOT_LIVE, -2, Result.REJECTED);
        expected.forEach((code, result) -> {
            jni.result = code;
            assertEquals(result, wire.submit(7, new Request(peerA, 1), List.of()));
        });
        jni.result = 3;
        assertThrows(IllegalStateException.class, () -> wire.submit(7, new Request(peerA, 1), List.of()));
    }

    private static GoBackendWire wire(final RecordingNative jni) {
        return new GoBackendWire(jni, (message, cause) -> { throw new AssertionError(message, cause); });
    }

    private static Inet4Address ip(final int a, final int b, final int c, final int d) throws Exception {
        return (Inet4Address) InetAddress.getByAddress(new byte[]{(byte) a, (byte) b, (byte) c, (byte) d});
    }

    private static final class RecordingNative implements GoBackendSession.Native {
        private final List<String> submissions = new ArrayList<>();
        private String spec = "";
        @Nullable private String rows = "";
        private int result;

        @Override public void turnOff(final int handle) { throw new AssertionError("not a wire call"); }
        @Override @Nullable public String getConfig(final int handle) { throw new AssertionError("not a wire call"); }
        @Override public int startRotation(final int handle, final String spec) { this.spec = spec; return result; }
        @Override @Nullable public String pollRotationRequests(final int handle) { return rows; }
        @Override public void resetRotation(final int handle) { throw new AssertionError("not a wire call"); }

        @Override
        public int submitResolution(final int handle, final String key, final long token, final String endpoints) {
            submissions.add(key + ' ' + token + ' ' + endpoints);
            return result;
        }
    }
}

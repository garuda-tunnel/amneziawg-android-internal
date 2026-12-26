/* SPDX-License-Identifier: Apache-2.0 */

package org.amnezia.awg.backend;

import org.amnezia.awg.backend.GoBackendWire.PeerStatus;
import org.amnezia.awg.backend.GoBackendWire.Poll;
import org.amnezia.awg.backend.GoBackendWire.ProbePass;
import org.amnezia.awg.backend.GoBackendWire.Request;
import org.amnezia.awg.backend.GoBackendWire.Result;
import org.amnezia.awg.backend.Statistics.Candidate;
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

import static org.amnezia.awg.backend.Statistics.CandidateState.ACTIVE;
import static org.amnezia.awg.backend.Statistics.CandidateState.DEAD;
import static org.amnezia.awg.backend.Statistics.CandidateState.UNTRIED;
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
     * Request rows decode to typed requests; every malformed row, including a nonpositive ID, is
     * reported once and skipped, not fatal. The wording of the warnings is not pinned.
     */
    @Test
    public void pollDecodesRowsAndReportsEveryMalformedOne() {
        final RecordingNative jni = new RecordingNative();
        final List<String> warnings = new ArrayList<>();
        final List<String> valid = List.of("request\t" + peerA.toHex() + "\t3", "request\t" + peerB.toHex() + "\t5");
        final List<String> malformed = List.of("request\tnot-a-key\t4", "request\t" + peerB.toHex() + "\tnan",
                "request\t" + "03".repeat(32), "request\t" + peerB.toHex() + "\t6\textra", "no-separator",
                "pass\t" + peerA.toHex() + "\tnot-an-address:51820", "pass\t" + peerA.toHex() + "\t192.0.2.1:0",
                "pass\t" + peerA.toHex() + "\t192.0.2.01:51820", "request\t" + peerA.toHex() + "\t0",
                "request\t" + peerB.toHex() + "\t-3");
        jni.rows = valid.get(0) + '\n' + String.join("\n", malformed) + '\n' + valid.get(1) + '\n';

        final Poll poll = new GoBackendWire(jni, (message, cause) -> warnings.add(message)).poll(7);

        assertEquals(List.of(new Request(peerA, 3), new Request(peerB, 5)), poll.requests());
        assertEquals(List.of(), poll.passes());
        assertEquals(malformed.size(), warnings.size());
        for (final String row : malformed)
            assertTrue(row, warnings.stream().anyMatch(warning -> warning.contains(row)));
        for (final String row : valid)
            assertTrue(row, warnings.stream().noneMatch(warning -> warning.contains(row)));
    }

    /**
     * Both row types decode; a malformed row is reported with its text and the others still count.
     * A row type a newer native library adds must not cost Java the rows it does understand.
     */
    @Test
    public void pollSkipsUnknownRowTypeAndKeepsOthers() throws Exception {
        final RecordingNative jni = new RecordingNative();
        final List<String> warnings = new ArrayList<>();
        final String future = "future\t" + peerA.toHex() + "\tx";
        final String ipv6Pass = "pass\t" + peerB.toHex() + "\t[2001:db8::1]:51820";
        jni.rows = "request\t" + peerA.toHex() + "\t7\n" + future + '\n'
                + "pass\t" + peerB.toHex() + "\t192.0.2.9:51820\n" + ipv6Pass + '\n';

        final Poll poll = new GoBackendWire(jni, (message, cause) -> warnings.add(message)).poll(1);

        assertEquals(List.of(new Request(peerA, 7)), poll.requests());
        assertEquals(List.of(new ProbePass(peerB, (Inet4Address) InetAddress.getByName("192.0.2.9"))), poll.passes());
        assertEquals(2, warnings.size());
        assertTrue(warnings.get(0), warnings.get(0).contains(future));
        assertTrue(warnings.get(1), warnings.get(1).contains(ipv6Pass));
    }

    /** An idle live handle claims nothing; a retired one reports that rotation is no longer live. */
    @Test
    public void pollDistinguishesIdleFromRetired() {
        final RecordingNative jni = new RecordingNative();
        jni.rows = "";
        assertEquals(new Poll(List.of(), List.of()), wire(jni).poll(7));
        jni.rows = null;
        assertNull(wire(jni).poll(7));
    }

    /**
     * Status keeps engine order and maps each state word, because the details screen shows it as
     * is, and it carries the applied endpoint from the same native snapshot as the marks.
     */
    @Test
    public void statusDecodesAppliedEndpointAndOrderedCandidatesWithStates() {
        final RecordingNative jni = new RecordingNative();
        jni.status = peerA.toHex()
                + "\t192.0.2.2:51820\t192.0.2.2:51820=active,192.0.2.1:51820=dead,192.0.2.3:51820=untried\n";

        assertEquals(new PeerStatus("192.0.2.2:51820", List.of(new Candidate("192.0.2.2:51820", ACTIVE),
                new Candidate("192.0.2.1:51820", DEAD), new Candidate("192.0.2.3:51820", UNTRIED))),
                wire(jni).status(1).get(peerA));
    }

    /**
     * A status row with an unknown state word, a bad key or any field that is not a numeric
     * {@code IPv4:port} (the same endpoint rule as pass rows) is reported with its text and
     * skipped; the other peers' rows still decode. Showing part of a row would misstate the
     * engine's list.
     */
    @Test
    public void statusSkipsMalformedRowsAndKeepsOthers() {
        final RecordingNative jni = new RecordingNative();
        final List<String> warnings = new ArrayList<>();
        final List<String> malformed = List.of(
                peerA.toHex() + "\t192.0.2.1:51820\t192.0.2.1:51820=active,192.0.2.2:51820=probing",
                "not-a-key\t192.0.2.1:51820\t192.0.2.1:51820=dead", peerA.toHex() + "\t192.0.2.1:51820=dead",
                peerA.toHex() + "\t192.0.2.1:51820", peerA.toHex() + "\tnot-an-endpoint\t192.0.2.1:51820=dead",
                peerA.toHex() + "\t192.0.2.1:51820\tgarbage=active",
                peerA.toHex() + "\t192.0.2.1:51820\t192.0.2.1:51820=extra=dead",
                peerA.toHex() + "\t192.0.2.1:0\t192.0.2.1:51820=dead", peerA.toHex());
        jni.status = String.join("\n", malformed) + '\n' + peerB.toHex() + "\t192.0.2.9:51820\t192.0.2.9:51820=trying\n";

        final Map<Key, PeerStatus> status =
                new GoBackendWire(jni, (message, cause) -> warnings.add(message)).status(1);

        assertEquals(Map.of(peerB, new PeerStatus("192.0.2.9:51820",
                List.of(new Candidate("192.0.2.9:51820", Statistics.CandidateState.TRYING)))), status);
        assertEquals(malformed.size(), warnings.size());
        for (final String row : malformed)
            assertTrue(row, warnings.stream().anyMatch(warning -> warning.contains(row)));
    }

    /** A status read that races DOWN hits a retired handle and yields null, not a throw. */
    @Test
    public void statusOfRetiredHandleIsEmpty() {
        final RecordingNative jni = new RecordingNative();
        jni.status = null;
        assertNull(wire(jni).status(1));
        jni.status = "";
        assertEquals(Map.of(), wire(jni).status(1));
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
        @Nullable private String status = "";
        private int result;

        @Override public void turnOff(final int handle) { throw new AssertionError("not a wire call"); }
        @Override @Nullable public String getConfig(final int handle) { throw new AssertionError("not a wire call"); }
        @Override public int startRotation(final int handle, final String spec) { this.spec = spec; return result; }
        @Override @Nullable public String pollRotationRequests(final int handle) { return rows; }
        @Override @Nullable public String rotationStatus(final int handle) { return status; }
        @Override public void resetRotation(final int handle) { throw new AssertionError("not a wire call"); }

        @Override
        public int submitResolution(final int handle, final String key, final long token, final String endpoints) {
            submissions.add(key + ' ' + token + ' ' + endpoints);
            return result;
        }
    }
}

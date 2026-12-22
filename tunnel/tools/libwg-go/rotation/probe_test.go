/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// This file tests the IPv4 ICMP Echo probe codec of probe.go, whose
// functions are not exported, so it is part of package rotation.
//
// Every frame handed to parseEchoReply is assembled here byte by byte with a
// reference checksum (onesComplementSum) that is structurally different from
// internetChecksum: 32-bit words, both byte orders summed at once, folding
// deferred to the end. A request built by echoRequest is never the only input
// the parser is proven to accept, and no code of internetChecksum is reused.
//
// Not covered: sending or receiving a probe (Task 3, the TUN wrapper) and
// matching a reply to an outstanding probe.
//
// Run: cd tunnel/tools/libwg-go && go test ./rotation/ -run 'Test(InternetChecksum|Echo)'

package rotation

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// onesComplementSum returns the RFC 1071 one's-complement sum of b (not the
// checksum: the complement is the caller's business), computed in a shape
// deliberately unlike internetChecksum:
//
//   - four bytes at a time as 32-bit words, read both big-endian and
//     little-endian into two accumulators. RFC 1071 section 2 (B) says the
//     byte order only swaps the bytes of the result, so the two accumulators
//     must agree after each is folded and one is byte-swapped; they are
//     compared, and the routine panics if they do not. A mistake in pairing
//     bytes into 16-bit words cannot therefore hide in both lanes at once.
//   - carries are not folded until the end (RFC 1071 section 2 (C)(1)), and
//     then folded for as long as a carry remains: a wide accumulator can
//     hold a carry above bit 16 that a fixed number of fold steps would
//     silently truncate.
//   - an odd final octet is summed as the high byte of its word (equation
//     [2]) in the big-endian lane and as the low byte in the other.
func onesComplementSum(b []byte) uint16 {
	var big, little uint64
	for len(b) >= 4 {
		big += uint64(binary.BigEndian.Uint32(b))
		little += uint64(binary.LittleEndian.Uint32(b))
		b = b[4:]
	}
	switch len(b) {
	case 3:
		// f203 f4 -> big lane f203 + f4<<8, little lane 03f2 + f4<<16.
		big += uint64(binary.BigEndian.Uint16(b)) + uint64(b[2])<<8
		little += uint64(binary.LittleEndian.Uint16(b)) + uint64(b[2])<<16
	case 2:
		big += uint64(binary.BigEndian.Uint16(b))
		little += uint64(binary.LittleEndian.Uint16(b))
	case 1:
		big += uint64(b[0]) << 8
		little += uint64(b[0])
	}
	fold := func(v uint64) uint16 {
		for v>>16 != 0 {
			v = (v & 0xffff) + (v >> 16)
		}
		return uint16(v)
	}
	fromBig := fold(big)
	fromLittle := fold(little)
	if fromBig != fromLittle&0xff<<8|fromLittle>>8 {
		panic("onesComplementSum: byte orders disagree")
	}
	return fromBig
}

// setChecksums fills the IPv4 header checksum at header[10:12] and the ICMP
// checksum at icmp[2:4], each over bytes whose own checksum field is zero.
func setChecksums(header, icmp []byte) {
	binary.BigEndian.PutUint16(header[10:], 0)
	binary.BigEndian.PutUint16(header[10:], ^onesComplementSum(header))
	binary.BigEndian.PutUint16(icmp[2:], 0)
	binary.BigEndian.PutUint16(icmp[2:], ^onesComplementSum(icmp))
}

// TestOnesComplementSumIsRFC1071 pins the reference routine itself to the
// RFC 1071 section 3 worked example in every word split it uses (8, 6, 5, 7,
// 3, 1 bytes), so a broken oracle cannot quietly agree with a broken
// internetChecksum. Expected values are hand sums of 16-bit words with
// end-around carry; the vectors are the RFC bytes with whole words removed
// from the front, plus one vector that forces a carry the fold must chase to
// the end.
//
// Code: probe_test.go::onesComplementSum
func TestOnesComplementSumIsRFC1071(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want uint16
	}{
		// 0001 +' f203 +' f4f5 +' f6f7 = 2ddf0 -> ddf0 +' 2 = ddf2 (RFC).
		{"8 bytes", []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}, 0xddf2},
		// f203 +' f4f5 = 1e6f8 -> e6f8 +' 1 = e6f9; e6f9 +' f6f7 = 1ddf0 -> ddf0 +' 1 = ddf1.
		{"6 bytes", []byte{0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}, 0xddf1},
		// e6f9 +' f600 = 1dcf9 -> dcf9 +' 1 = dcfa.
		{"5 bytes (f6 padded)", []byte{0xf2, 0x03, 0xf4, 0xf5, 0xf6}, 0xdcfa},
		// f203 +' f400 = 2e603 -> e603 +' 1 = e604.
		{"3 bytes (f4 padded)", []byte{0xf2, 0x03, 0xf4}, 0xe604},
		// Single octet 01 as 0100 (equation [2]).
		{"1 byte", []byte{0x01}, 0x0100},
		// Three ffff words: 2fffd -> fffd +' 2 = ffff.
		{"6 bytes of ff", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0xffff},
		// Four 32-bit words 00000000 80000000 ffffffff 80000000: the raw
		// accumulator is 1_ffffffff. Folding twice leaves 1_0000, which the
		// 16-bit mask would turn into 0000; only folding until no carry
		// remains gives 0001. Regression for a fold that stopped early.
		{"16 bytes with a carry into bit 48", []byte{
			0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
			0xff, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
		}, 0x0001},
		// 4+3 split, f203 f4f5 f6f7 01 (last octet padded, equation [2]):
		// f203 +' f4f5 +' f6f7 = ddf1 (6-byte case above); ddf1 +' 0100 = def1.
		{"7 bytes (01 padded)", []byte{0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x01}, 0xdef1},
	}
	for _, c := range cases {
		if got := onesComplementSum(c.data); got != c.want {
			t.Errorf("%s: onesComplementSum(% x) = %#04x, want %#04x", c.name, c.data, got, c.want)
		}
	}
}

// TestInternetChecksumVectors pins internetChecksum to RFC 1071 section 3
// and to odd-length inputs.
//
// Validates: the one's-complement sum with end-around carry, and the padded
// final octet of an odd-length input (RFC 1071 equation [2]).
// Code: probe.go::internetChecksum
// Assertion: the checksum equals the published or hand-computed value, never
// a value derived from the implementation.
func TestInternetChecksumVectors(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want uint16
	}{
		// RFC 1071 section 3, "Normal Order": 0001 +' f203 +' f4f5 +' f6f7 = ddf2.
		{"RFC 1071 section 3", []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}, 0x220d},
		// Hand computation, equation [2]: the octet 01 is summed as 0100; its
		// complement is feff.
		{"single octet", []byte{0x01}, 0xfeff},
		// Hand computation: 3 x ffff = 2fffd, folded to ffff; the checksum
		// 0000 is what IP carries, with no UDP-style 0000 -> ffff substitution.
		{"all ones", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0x0000},
	}
	for _, c := range cases {
		if got := internetChecksum(c.data); got != c.want {
			t.Errorf("internetChecksum(% x) = %#04x, want %#04x (%s)", c.data, got, c.want, c.name)
		}
	}
}

// TestEchoRequestIsIPv4ICMP pins the wire layout echoRequest produces.
//
// Validates: a 20-byte IPv4 header (version 4, IHL 5, total length, TTL 64,
// protocol ICMP, source and destination in place, verifying checksum) and an
// Echo Request (type 8, code 0, verifying checksum) with the identifier, the
// low 16 bits of the serial as sequence and the 8-byte big-endian serial as
// payload (RFC 791, RFC 792).
// Code: probe.go::echoRequest
// Assertion: every field is at its RFC offset and both checksums verify with
// the reference routine (sum over the field included is ffff); serial 65536
// wraps the sequence to 0 without touching the payload.
func TestEchoRequestIsIPv4ICMP(t *testing.T) {
	source := netip.MustParseAddr("192.0.2.10")
	target := netip.MustParseAddr("198.51.100.20")

	request := echoRequest(source, target, 0x1234, 0x0102030405060708)
	if len(request) != 36 {
		t.Fatalf("request is %d bytes, want 36 (20 IPv4 + 8 ICMP + 8 serial)", len(request))
	}
	if request[0] != 0x45 {
		t.Errorf("IPv4 version/IHL = %#02x, want 0x45", request[0])
	}
	if got := binary.BigEndian.Uint16(request[2:]); got != 36 {
		t.Errorf("IPv4 total length = %d, want 36", got)
	}
	if request[8] != 64 {
		t.Errorf("IPv4 TTL = %d, want 64", request[8])
	}
	if request[9] != 1 {
		t.Errorf("IPv4 protocol = %d, want 1 (ICMP)", request[9])
	}
	if got := netip.AddrFrom4([4]byte(request[12:16])); got != source {
		t.Errorf("IPv4 source = %v, want %v", got, source)
	}
	if got := netip.AddrFrom4([4]byte(request[16:20])); got != target {
		t.Errorf("IPv4 destination = %v, want %v", got, target)
	}
	if got := onesComplementSum(request[:20]); got != 0xffff {
		t.Errorf("IPv4 header does not verify: one's-complement sum = %#04x, want ffff", got)
	}

	if request[20] != 8 || request[21] != 0 {
		t.Errorf("ICMP type/code = %d/%d, want 8/0 (Echo Request)", request[20], request[21])
	}
	if got := binary.BigEndian.Uint16(request[24:]); got != 0x1234 {
		t.Errorf("ICMP identifier = %#x, want 0x1234", got)
	}
	if got := binary.BigEndian.Uint16(request[26:]); got != 0x0708 {
		t.Errorf("ICMP sequence = %#x, want 0x0708 (low 16 bits of the serial)", got)
	}
	if got := binary.BigEndian.Uint64(request[28:]); got != 0x0102030405060708 {
		t.Errorf("payload serial = %#x, want 0x0102030405060708", got)
	}
	if got := onesComplementSum(request[20:]); got != 0xffff {
		t.Errorf("ICMP message does not verify: one's-complement sum = %#04x, want ffff", got)
	}

	wrapped := echoRequest(source, target, 0x1234, 65536)
	if got := binary.BigEndian.Uint16(wrapped[26:]); got != 0 {
		t.Errorf("ICMP sequence for serial 65536 = %d, want 0", got)
	}
	if got := binary.BigEndian.Uint64(wrapped[28:]); got != 65536 {
		t.Errorf("payload serial for serial 65536 = %d, want 65536", got)
	}
}

// echoReplyFrame is an IPv4 Echo Reply assembled independently of
// echoRequest, the way the replying host builds it from a request.
type echoReplyFrame struct {
	source, destination netip.Addr // of the reply: the request's target and source
	id, sequence        uint16
	serial              uint64 // echoed payload
	options             []byte // IPv4 options after the destination address
	extraPayload        int    // zero bytes after the serial, inside the declared datagram
	padding             int    // zero bytes after the datagram (link-layer padding)
	declaredLength      int    // IPv4 total length to declare; 0 means the natural length

	// mutate edits the header and the ICMP message before the checksums are
	// filled in, so a case changes one field and nothing else.
	mutate func(header, icmp []byte)
}

// build returns the frame with both checksums computed the way the sender
// would: the IPv4 checksum over the header, the ICMP checksum over the bytes
// from the ICMP header up to the declared total length. The message is always
// laid out in full, so a frame that declares less than the serial is a real
// truncation of an otherwise intact reply. The packet may carry padding bytes
// after the datagram that no checksum covers.
func (f echoReplyFrame) build() []byte {
	const icmpLen = 16 // Echo header plus the echoed serial
	headerLen := 20 + len(f.options)
	totalLen := headerLen + icmpLen + f.extraPayload
	if f.declaredLength != 0 {
		totalLen = f.declaredLength
	}
	packet := make([]byte, max(totalLen, headerLen+icmpLen)+f.padding)
	header, message := packet[:headerLen], packet[headerLen:headerLen+icmpLen]
	header[0] = byte(0x40 | headerLen/4)
	binary.BigEndian.PutUint16(header[2:], uint16(totalLen))
	header[8], header[9] = 64, 1
	source, destination := f.source.As4(), f.destination.As4()
	copy(header[12:16], source[:])
	copy(header[16:20], destination[:])
	copy(header[20:], f.options)
	message[0], message[1] = 0, 0 // Echo Reply
	binary.BigEndian.PutUint16(message[4:], f.id)
	binary.BigEndian.PutUint16(message[6:], f.sequence)
	binary.BigEndian.PutUint64(message[8:], f.serial)
	if f.mutate != nil {
		f.mutate(header, message)
	}
	setChecksums(header, packet[headerLen:totalLen])
	return packet
}

// flipBit returns packet with bit 0 of packet[offset] flipped, a corruption
// after the checksums were computed.
func flipBit(packet []byte, offset int) []byte {
	packet[offset] ^= 0x01
	return packet
}

// TestEchoReplyParsingRejectsMalformedFrames proves parseEchoReply accepts a
// complete, intact Echo Reply and nothing else.
//
// Validates: IPv4 version, IHL, total length (exact: header, 8-byte Echo
// header and 8-byte serial, nothing more inside the datagram), protocol,
// fragment flags and offset, both checksums (each corruptible on its own),
// ICMP type and code, and agreement of the ICMP sequence with the echoed
// serial, each checked before the identity is reported. Link-layer padding
// after the datagram is ignored, as the Linux IP receive path ignores it.
// Code: probe.go::parseEchoReply
// Assertion: only an intact reply yields ok and its identity; every
// malformed frame yields ok == false with zero values.
func TestEchoReplyParsingRejectsMalformedFrames(t *testing.T) {
	source := netip.MustParseAddr("198.51.100.20") // the probed address
	destination := netip.MustParseAddr("192.0.2.10")
	const id, serial = 0x1234, uint64(0x0102030405060708)

	// 0x0102030405060708 mod 2^16 is 0x0708: the wire sequence of serial 65536*n + 0x0708.
	frame := echoReplyFrame{source: source, destination: destination, id: id, sequence: 0x0708, serial: serial}
	withOptions := frame
	withOptions.options = []byte{0x94, 0x04, 0x00, 0x00} // router alert, observe
	withPadding := frame
	withPadding.padding = 6
	// One byte more than the 8-byte serial, checksum-valid and inside the
	// declared total length: a reply the probe never asked for.
	overlong := frame
	overlong.extraPayload = 1
	// Declared one byte short of the serial, with the ICMP checksum computed
	// over that short message: only the exact-length rule can reject it.
	truncated := frame
	truncated.declaredLength = 20 + 15
	mutated := func(mutate func(header, icmp []byte)) []byte {
		f := frame
		f.mutate = mutate
		return f.build()
	}

	cases := []struct {
		name   string
		packet []byte
		wantOK bool
	}{
		{"intact reply", frame.build(), true},
		{"reply with IPv4 options", withOptions.build(), true},
		{"padding after the datagram", withPadding.build(), true},
		{"don't fragment set", mutated(func(h, _ []byte) { h[6] |= 0x40 }), true},
		{"overlong payload inside the datagram", overlong.build(), false},
		{"shorter than an IPv4 header", frame.build()[:19], false},
		{"one byte", frame.build()[:1], false},
		{"empty", nil, false},
		{"shorter than IHL says", withOptions.build()[:22], false},
		{"shorter than the total length", frame.build()[:35], false},
		{"total length short of the serial", mutated(func(h, _ []byte) { binary.BigEndian.PutUint16(h[2:], 20+15) }), false},
		{"total length short of the serial, checksum-valid", truncated.build(), false},
		{"wrong IP version", mutated(func(h, _ []byte) { h[0] = 0x65 }), false},
		{"IHL below 5", mutated(func(h, _ []byte) { h[0] = 0x44 }), false},
		{"not ICMP", mutated(func(h, _ []byte) { h[9] = 6 }), false},
		{"more fragments set", mutated(func(h, _ []byte) { h[6] |= 0x20 }), false},
		{"fragment offset", mutated(func(h, _ []byte) { h[7] = 8 }), false},
		{"reserved flag set", mutated(func(h, _ []byte) { h[6] |= 0x80 }), false},
		{"corrupted header (TTL bit)", flipBit(frame.build(), 8), false},
		{"corrupted payload (last serial byte)", flipBit(frame.build(), 35), false},
		{"corrupted ICMP checksum field only", flipBit(frame.build(), 22), false},
		{"echo request, not a reply", mutated(func(_, m []byte) { m[0] = 8 }), false},
		{"nonzero code", mutated(func(_, m []byte) { m[1] = 1 }), false},
		{"sequence differs from the serial", mutated(func(_, m []byte) { m[6] ^= 0x01 }), false},
	}
	for _, c := range cases {
		gotSource, gotDestination, gotID, gotSerial, ok := parseEchoReply(c.packet)
		if ok != c.wantOK {
			t.Errorf("%s: parseEchoReply ok = %v, want %v", c.name, ok, c.wantOK)
		}
		if !c.wantOK {
			if ok || gotSource.IsValid() || gotDestination.IsValid() || gotID != 0 || gotSerial != 0 {
				t.Errorf("%s: rejected reply returned %v, %v, %#x, %#x; want zero values", c.name, gotSource, gotDestination, gotID, gotSerial)
			}
			continue
		}
		if gotSource != source || gotDestination != destination || gotID != id || gotSerial != serial {
			t.Errorf("%s: parseEchoReply = %v, %v, %#x, %#x; want %v, %v, %#x, %#x", c.name, gotSource, gotDestination, gotID, gotSerial, source, destination, id, serial)
		}
	}
}

// TestEchoReplySerialSurvivesSequenceWrap proves a reply is identified by the
// echoed serial, not by the 16-bit wire sequence.
//
// Validates: two probes 65536 apart share a wire sequence; their replies are
// both recognized and tell apart by the full serial, so a late reply to the
// retired probe can never pass for the current one.
// Code: probe.go::parseEchoReply
// Assertion: the parsed serials are the full 64-bit values and differ.
func TestEchoReplySerialSurvivesSequenceWrap(t *testing.T) {
	source := netip.MustParseAddr("198.51.100.20")
	destination := netip.MustParseAddr("192.0.2.10")
	const id, retiredSerial, currentSerial = 0x1234, uint64(7), uint64(7 + 65536)

	retired := echoReplyFrame{source: source, destination: destination, id: id, sequence: 7, serial: retiredSerial}.build()
	current := echoReplyFrame{source: source, destination: destination, id: id, sequence: 7, serial: currentSerial}.build()
	if a, b := binary.BigEndian.Uint16(retired[26:]), binary.BigEndian.Uint16(current[26:]); a != b {
		t.Fatalf("fixture: wire sequences %d and %d differ, want equal", a, b)
	}

	_, _, _, gotRetired, ok := parseEchoReply(retired)
	if !ok || gotRetired != retiredSerial {
		t.Errorf("reply to the retired probe = serial %d, ok %v; want %d, true", gotRetired, ok, retiredSerial)
	}
	_, _, _, gotCurrent, ok := parseEchoReply(current)
	if !ok || gotCurrent != currentSerial {
		t.Errorf("reply to the current probe = serial %d, ok %v; want %d, true", gotCurrent, ok, currentSerial)
	}
	if gotRetired == gotCurrent {
		t.Errorf("both replies parsed as serial %d; the full serial does not survive the sequence wrap", gotRetired)
	}
}

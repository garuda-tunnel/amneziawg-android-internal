/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package rotation

import (
	"encoding/binary"
	"net/netip"
)

// Sizes of the parts of a probe on the wire (RFC 791, RFC 792).
const (
	ipv4HeaderLen   = 20
	echoHeaderLen   = 8
	serialLen       = 8
	probeTTL        = 64
	protocolICMP    = 1
	icmpEchoReply   = 0
	icmpEchoRequest = 8
)

// internetChecksum returns the one's-complement checksum RFC 1071 defines
// over b: 16-bit big-endian words summed with end-around carry, an odd final
// octet padded with zero, and the sum complemented. A checksum over data that
// already carries it is 0.
func internetChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// echoRequest returns the IPv4 packet that probes target from source: an
// Echo Request (type 8, code 0) whose identifier is id, whose sequence is the
// low 16 bits of serial and whose payload is the 8-byte big-endian serial,
// with both checksums filled in. source and target must be IPv4 addresses;
// As4 panics for anything else.
func echoRequest(source, target netip.Addr, id uint16, serial uint64) []byte {
	packet := make([]byte, ipv4HeaderLen+echoHeaderLen+serialLen)
	header, icmp := packet[:ipv4HeaderLen], packet[ipv4HeaderLen:]

	header[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(header[2:], uint16(len(packet)))
	header[8] = probeTTL
	header[9] = protocolICMP
	source4, target4 := source.As4(), target.As4()
	copy(header[12:16], source4[:])
	copy(header[16:20], target4[:])

	icmp[0], icmp[1] = icmpEchoRequest, 0
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], uint16(serial))
	binary.BigEndian.PutUint64(icmp[8:], serial)

	binary.BigEndian.PutUint16(header[10:], internetChecksum(header))
	binary.BigEndian.PutUint16(icmp[2:], internetChecksum(icmp))
	return packet
}

// parseEchoReply reports whether packet is an intact IPv4 Echo Reply (type 0,
// code 0) and, if so, its identity: source (the replying address),
// destination (the address the reply was sent to, the probe's source),
// identifier and the echoed serial.
//
// Every header field is validated before the identity is read: IP version,
// IHL, total length (exactly IHL + Echo header + serial; bytes after the
// datagram, such as link-layer padding, are ignored), protocol, the fragment
// flags and offset, the IPv4 header checksum, the ICMP checksum, type, code
// and the agreement of the wire sequence with the serial. Anything else
// yields ok == false and zero values.
//
// It only identifies the reply. Whether that identity belongs to an
// outstanding probe is the caller's decision.
func parseEchoReply(packet []byte) (source, destination netip.Addr, id uint16, serial uint64, ok bool) {
	if len(packet) < ipv4HeaderLen {
		return
	}
	headerLen := int(packet[0]&0x0f) * 4
	if packet[0]>>4 != 4 || headerLen < ipv4HeaderLen || len(packet) < headerLen {
		return
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:]))
	if totalLen != headerLen+echoHeaderLen+serialLen || totalLen > len(packet) {
		return
	}
	// A fragment carries More Fragments or a fragment offset, and the reserved
	// flag must be zero (RFC 791; Linux drops such packets). Don't Fragment
	// is a legitimate reply and is allowed.
	if packet[9] != protocolICMP || packet[6]&0xa0 != 0 || packet[6]&0x1f != 0 || packet[7] != 0 {
		return
	}
	header, icmp := packet[:headerLen], packet[headerLen:totalLen]
	if internetChecksum(header) != 0 || internetChecksum(icmp) != 0 {
		return
	}
	if icmp[0] != icmpEchoReply || icmp[1] != 0 {
		return
	}
	id = binary.BigEndian.Uint16(icmp[4:])
	serial = binary.BigEndian.Uint64(icmp[8:])
	if binary.BigEndian.Uint16(icmp[6:]) != uint16(serial) {
		return netip.Addr{}, netip.Addr{}, 0, 0, false
	}
	return netip.AddrFrom4([4]byte(header[12:16])), netip.AddrFrom4([4]byte(header[16:20])), id, serial, true
}

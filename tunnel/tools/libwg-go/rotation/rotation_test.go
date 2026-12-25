/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Host integration tests for in-place ICMP rotation. The real devices exchange
// authenticated traffic over channel binds; neither JNI nor real UDP/NAT is used.
// Run: go test -race ./rotation -run 'TestRotation|TestSetEndpoint|TestPeerName|TestLastHandshake'
package rotation

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

const (
	watchdog        = 5 * time.Second
	firstPort       = bindtest.ChannelEndpoint(1)
	replacementPort = bindtest.ChannelEndpoint(3)
	clientPort      = bindtest.ChannelEndpoint(2)
	unreachable     = "127.0.0.1:9"
)

var (
	clientIP       = netip.MustParseAddr("198.51.100.1")
	responderIP    = netip.MustParseAddr("192.0.2.2")
	otherSourceIP  = netip.MustParseAddr("192.0.2.3")
	firstEndpoint  = netip.MustParseAddrPort(firstPort.DstToString())
	secondEndpoint = netip.MustParseAddrPort(replacementPort.DstToString())
)

type direction uint8

const (
	outbound direction = iota + 1
	inbound
)

// Both known aliases reach the same responder on bindtest's two lanes. The
// return cut models symmetric NAT: responder-to-client packets are dropped
// only while the client has the first alias selected.
type testPath struct {
	mu         sync.Mutex
	selected   netip.AddrPort
	cut        direction
	dropped    chan struct{}
	handshakes chan conn.Endpoint
}

type dropBind struct {
	conn.Bind
	path      *testPath
	direction direction
	sends     atomic.Uint64
}

func (b *dropBind) Send(bufs [][]byte, dst conn.Endpoint) error {
	b.sends.Add(1)
	b.path.mu.Lock()
	drop := b.path.cut == b.direction && (b.direction == outbound && dst == firstPort ||
		b.direction == inbound && b.path.selected == firstEndpoint)
	b.path.mu.Unlock()
	if b.direction == outbound {
		for _, packet := range bufs {
			if len(packet) >= 4 && binary.LittleEndian.Uint32(packet) == device.MessageInitiationType {
				select {
				case b.path.handshakes <- dst:
				default:
				}
			}
		}
	}
	if !drop {
		return b.Bind.Send(bufs, dst)
	}
	for _, packet := range bufs {
		// Only a payload is a barrier; native handshake and keepalive packets
		// are also silently cut, but cannot stand in for the probe.
		if len(packet) > device.MessageKeepaliveSize && binary.LittleEndian.Uint32(packet) == device.MessageTransportType {
			select {
			case b.path.dropped <- struct{}{}:
			default:
			}
		}
	}
	return nil
}

type countedTUN struct {
	tun.Device
	closes atomic.Int32
}

func (raw *countedTUN) Close() error {
	raw.closes.Add(1)
	return raw.Device.Close()
}

// Timer registration is an engine barrier independent of native scheduling.
// A healthy timer after a reply proves the engine accepted that reply.
type integrationClock struct {
	engineClock
	armed    chan time.Duration
	overflow atomic.Bool
}

func (c *integrationClock) NewTimer(d time.Duration) Timer {
	timer := c.engineClock.NewTimer(d)
	select {
	case c.armed <- d:
	default:
		c.overflow.Store(true)
	}
	return timer
}

func (c *integrationClock) expectTimer(t *testing.T, want time.Duration) {
	t.Helper()
	if got := await(t, c.armed, fmt.Sprintf("engine timer (%s)", want)); got != want {
		t.Fatalf("engine armed %v timer, want %v", got, want)
	}
}

func (c *integrationClock) advance(t *testing.T, d time.Duration) {
	t.Helper()
	c.setTime(t, c.Now().Add(d))
}

func (c *integrationClock) active() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

type testNode struct {
	tun *tuntest.ChannelTUN
	dev *device.Device
	key string
	ip  netip.Addr
}

type testPair struct {
	client, responder testNode
	clientBind        *dropBind
	raw               *countedTUN
	probe             *ProbeTUN
	path              *testPath
	clock             *integrationClock
}

func genTestPair(t *testing.T) *testPair {
	t.Helper()
	return genTestPairWithRekey(t, "")
}

func genTestPairWithRekey(t *testing.T, timeout string) *testPair {
	t.Helper()
	path := &testPath{selected: firstEndpoint, dropped: make(chan struct{}, 1), handshakes: make(chan conn.Endpoint, 32)}
	clock := &integrationClock{
		engineClock: engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)},
		armed:       make(chan time.Duration, 2),
	}
	binds := bindtest.NewChannelBinds()
	clientBind := &dropBind{Bind: binds[0], path: path, direction: outbound}
	responderBind := &dropBind{Bind: binds[1], path: path, direction: inbound}
	clientTUN, responderTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	raw := &countedTUN{Device: clientTUN.TUN()}
	wrapped, probe := WrapTUN(raw, true, 17, clock.Now)
	client := newTestNode(t, clientTUN, wrapped, clientBind, clientIP, "client")
	responder := newTestNode(t, responderTUN, responderTUN.TUN(), responderBind, responderIP, "responder")
	if timeout != "" {
		configure(t, client.dev, "rekey_timeout="+timeout+"\n")
	}
	configurePeer(t, client.dev, responder.key, firstPort, netip.PrefixFrom(responderIP, 32))
	// Like awgTurnOn, disable roaming after IpcSet creates the client peer.
	// The test bind reports the replacement alias even on the first path.
	client.dev.DisableSomeRoamingForBrokenMobileSemantics()
	configurePeer(t, responder.dev, client.key, clientPort, netip.PrefixFrom(clientIP, 32))
	return &testPair{client, responder, clientBind, raw, probe, path, clock}
}

// TestRotationColdStartTriesEachCandidateOnWire checks native initiation with
// no session keys, a blocked first address, and the same peer on the second.
func TestRotationColdStartTriesEachCandidateOnWire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := genTestPairWithRekey(t, "5")
		p.path.mu.Lock()
		p.path.cut = outbound
		p.path.mu.Unlock()
		p.start(t, p.probe.Probe)
		p.clock.expectTimer(t, 10*time.Second)
		if got := await(t, p.path.handshakes, "first candidate handshake"); got != firstPort {
			t.Fatalf("first initiation via %v, want %v", got, firstPort)
		}
		for i, step := range []time.Duration{10 * time.Second, 5 * time.Second, 5 * time.Second} {
			time.Sleep(step)
			p.clock.advance(t, step)
			next := 5 * time.Second
			if i == 2 {
				next = 10 * time.Second
			}
			p.clock.expectTimer(t, next)
		}
		p.expectEndpoint(t, secondEndpoint.String())
		// Keep the second trial active while each confirmation allows another
		// chance to initiate if the preceding address sent just before the switch.
		for _, step := range []time.Duration{10 * time.Second, 5 * time.Second} {
			time.Sleep(step)
			p.clock.advance(t, step)
			p.clock.expectTimer(t, 5*time.Second)
		}
		time.Sleep(5*time.Second - time.Nanosecond)
		synctest.Wait()
		for len(p.path.handshakes) != 0 {
			if <-p.path.handshakes == replacementPort {
				return
			}
		}
		t.Fatal("second candidate received no initiation before its third miss")
	})
}

func newTestNode(t *testing.T, raw *tuntest.ChannelTUN, nic tun.Device, bind conn.Bind, ip netip.Addr, name string) testNode {
	t.Helper()
	dev := device.NewDevice(nic, bind, device.NewLogger(device.LogLevelSilent, name+": "))
	t.Cleanup(dev.Close)
	privateKey, publicKey := testKeys(t)
	configure(t, dev, "private_key="+privateKey+"\n")
	if err := dev.Up(); err != nil {
		t.Fatalf("bringing up %s: %v", name, err)
	}
	return testNode{raw, dev, publicKey, ip}
}

func testKeys(t *testing.T) (privateKey, publicKey string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating test identity: %v", err)
	}
	return hex.EncodeToString(key.Bytes()), hex.EncodeToString(key.PublicKey().Bytes())
}

func configure(t *testing.T, dev *device.Device, config string) {
	t.Helper()
	if err := dev.IpcSet(config); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}
}

func configurePeer(t *testing.T, dev *device.Device, key string, port bindtest.ChannelEndpoint, allowed netip.Prefix) {
	t.Helper()
	configure(t, dev, fmt.Sprintf("public_key=%s\nendpoint=%s\nallowed_ip=%s\n", key, port.DstToString(), allowed))
}

func (p *testPair) start(t *testing.T, probe ProbeFunc) *Session {
	t.Helper()
	session, err := Start(p.clock, p.client.ip, []PeerConfig{{
		PublicKeyHex: p.responder.key, Target: p.responder.ip, Candidates: []netip.AddrPort{firstEndpoint, secondEndpoint},
	}}, probe, func(key string, addr netip.AddrPort) error {
		if err := SetEndpoint(p.client.dev, key, addr.String()); err != nil {
			return err
		}
		p.path.mu.Lock()
		p.path.selected = addr
		p.path.mu.Unlock()
		return nil
	}, noHandshake, Log{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.Stop()
		if p.clock.overflow.Load() {
			t.Error("test did not drain engine timer registrations")
		}
	})
	return session
}

func await[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case got, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed waiting for %s", what)
		}
		return got
	case <-time.After(watchdog):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func (n testNode) send(t *testing.T, packet []byte) {
	t.Helper()
	select {
	case n.tun.Outbound <- packet:
	case <-time.After(watchdog):
		t.Fatalf("device at %s did not read from its TUN", n.ip)
	}
}

func (n testNode) expectPacket(t *testing.T, want []byte) {
	t.Helper()
	if got := await(t, n.tun.Inbound, "application packet at "+n.ip.String()); !bytes.Equal(got, want) {
		t.Fatalf("packet at %s = %x, want %x", n.ip, got, want)
	}
}

func ping(t *testing.T, from, to testNode) {
	t.Helper()
	packet := pingPacket(to.ip, from.ip)
	from.send(t, packet)
	to.expectPacket(t, packet)
}

func pingPacket(dst, src netip.Addr) []byte {
	packet := tuntest.Ping(dst, src)
	setChecksums(packet[:20], packet[20:])
	return packet
}

func (p *testPair) request(t *testing.T) []byte {
	t.Helper()
	packet := await(t, p.responder.tun.Inbound, "probe Echo Request at the real responder")
	client, responder := p.client.ip.As4(), p.responder.ip.As4()
	if len(packet) < 28 || packet[0] != 0x45 || packet[9] != 1 || packet[20] != 8 || packet[21] != 0 ||
		!bytes.Equal(packet[12:16], client[:]) || !bytes.Equal(packet[16:20], responder[:]) ||
		onesComplementSum(packet[:20]) != 0xffff || onesComplementSum(packet[20:]) != 0xffff {
		t.Fatalf("not an intact IPv4 Echo Request from %s to %s: %x", p.client.ip, p.responder.ip, packet)
	}
	return packet
}

// echoResponse preserves the request's identifier, sequence and data exactly.
func echoResponse(request []byte, source netip.Addr) []byte {
	packet := bytes.Clone(request)
	src := source.As4()
	copy(packet[12:16], src[:])
	copy(packet[16:20], request[12:16])
	packet[20] = 0
	setChecksums(packet[:20], packet[20:])
	return packet
}

func (p *testPair) acceptProbe(t *testing.T, timeout time.Duration) {
	t.Helper()
	p.clock.expectTimer(t, timeout)
	p.responder.send(t, echoResponse(p.request(t), p.responder.ip))
	p.clock.expectTimer(t, 30*time.Second)
}

func mustIpcGet(t *testing.T, dev *device.Device) string {
	t.Helper()
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	return config
}

func peerValue(t *testing.T, config, pubKey, field string) string {
	t.Helper()
	var peer string
	for line := range strings.SplitSeq(config, "\n") {
		if key, ok := strings.CutPrefix(line, "public_key="); ok {
			peer = key
		}
		if value, ok := strings.CutPrefix(line, field+"="); ok && peer == pubKey {
			return value
		}
	}
	t.Fatalf("peer %s has no %s in IpcGet", pubKey, field)
	return ""
}

func (p *testPair) expectEndpoint(t *testing.T, want string) {
	t.Helper()
	if got := peerValue(t, mustIpcGet(t, p.client.dev), p.responder.key, "endpoint"); got != want {
		t.Fatalf("endpoint = %q, want %q", got, want)
	}
}

func (p *testPair) handshake(t *testing.T) [2]string {
	t.Helper()
	config := mustIpcGet(t, p.client.dev)
	stamp := [2]string{peerValue(t, config, p.responder.key, "last_handshake_time_sec"),
		peerValue(t, config, p.responder.key, "last_handshake_time_nsec")}
	if stamp == [2]string{"0", "0"} {
		t.Fatal("no established handshake")
	}
	return stamp
}

func (p *testPair) peer(t *testing.T) *device.Peer {
	t.Helper()
	var key device.NoisePublicKey
	if err := key.FromHex(p.responder.key); err != nil {
		t.Fatal(err)
	}
	peer := p.client.dev.LookupPeer(key)
	if peer == nil {
		t.Fatal("client lost its configured peer")
	}
	return peer
}

// TestPeerNameMatchesDevicePeerString pins the log identity to the one the
// device itself prints, so rotation and device lines of a peer correlate.
func TestPeerNameMatchesDevicePeerString(t *testing.T) {
	p := genTestPair(t)
	if got, want := peerName(p.responder.key), p.peer(t).String(); got != want {
		t.Fatalf("peerName = %q, device prints %q", got, want)
	}
	if got := peerName("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"); got != "peer(AAEC…dHh8)" {
		t.Fatalf("vector: %q", got)
	}
	if got := peerName("not-a-key"); got != "not-a-key" {
		t.Fatalf("invalid key became %q", got)
	}
	// A short key is valid hex, so only the length check stands between it
	// and a panic on the device's fixed base64 positions.
	for _, short := range []string{"", "00", "000102030405060708090a0b0c0d0e0f"} {
		if got := peerName(short); got != short {
			t.Fatalf("short key %q became %q", short, got)
		}
	}
}

// TestLastHandshakeReadsTheDevice pins the UAPI fields the switch reason relies
// on: "no handshake" must read as the zero time, never as the Unix epoch.
func TestLastHandshakeReadsTheDevice(t *testing.T) {
	p := genTestPair(t)
	dev, key := p.client.dev, p.responder.key
	if got, err := LastHandshake(dev, key); err != nil || !got.IsZero() {
		t.Fatalf("before any traffic LastHandshake = (%v, %v), want (zero, nil)", got, err)
	}
	start := time.Now()
	ping(t, p.client, p.responder)
	latest, err := LastHandshake(dev, key)
	if err != nil || latest.IsZero() || latest.Before(start) {
		t.Fatalf("after a handshake LastHandshake = (%v, %v), want a time at or after %v", latest, err, start)
	}
	// The device prints keys in lowercase; the match must canonicalise, so
	// an uppercase spelling of the same key finds the peer as well.
	if got, err := LastHandshake(dev, strings.ToUpper(key)); err != nil || !got.Equal(latest) {
		t.Fatalf("uppercase key LastHandshake = (%v, %v), want (%v, nil)", got, err, latest)
	}
	if _, err := LastHandshake(dev, strings.Repeat("0", 64)); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("unknown key returned %v, want ErrUnknownPeer", err)
	}
	if _, err := LastHandshake(dev, "not-a-key"); err == nil || errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("non-hex key returned %v, want a decode error before the device lookup", err)
	}
}

// TestRotationProbeTraversesPeerAndHealthyIdleNeedsNoKeepalive verifies real
// replies stay out of the app TUN and keep an otherwise idle endpoint healthy.
func TestRotationProbeTraversesPeerAndHealthyIdleNeedsNoKeepalive(t *testing.T) {
	p := genTestPair(t)
	for _, side := range []testNode{p.client, p.responder} {
		// The pinned UAPI omits this field when persistent keepalive is off.
		if strings.Contains(mustIpcGet(t, side.dev), "\npersistent_keepalive_interval=") {
			t.Fatalf("test requires no persistent keepalive on %s", side.ip)
		}
	}
	p.start(t, p.probe.Probe)
	p.acceptProbe(t, 10*time.Second)
	for range 4 {
		p.clock.advance(t, 30*time.Second)
		p.acceptProbe(t, 5*time.Second)
		p.expectEndpoint(t, firstEndpoint.String())
	}
	// A later, ordinary packet from the same peer must be the first thing
	// delivered to the app TUN. Its ordered receive also catches a leaked reply
	// if the engine got its reply before the wrapper tried to forward it.
	ping(t, p.responder, p.client)
}

// TestRotationMovesAfterDirectionalPathFailure proves both directions matter
// and the replacement carries authenticated traffic with the original session.
func TestRotationMovesAfterDirectionalPathFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		cut  direction
	}{{"outbound", outbound}, {"inbound", inbound}} {
		t.Run(tc.name, func(t *testing.T) {
			p := genTestPair(t)
			p.start(t, p.probe.Probe)
			p.acceptProbe(t, 10*time.Second)
			peerBefore, handshakeBefore := p.peer(t), p.handshake(t)

			p.path.mu.Lock()
			p.path.cut = tc.cut
			p.path.mu.Unlock()
			p.clock.advance(t, 30*time.Second)
			for misses := 0; misses < 3; misses++ {
				p.clock.expectTimer(t, 5*time.Second)
				if tc.cut == inbound {
					p.responder.send(t, echoResponse(p.request(t), p.responder.ip))
				}
				await(t, p.path.dropped, "one-direction probe payload drop")
				p.expectEndpoint(t, firstEndpoint.String())
				p.clock.advance(t, 5*time.Second)
			}
			p.acceptProbe(t, 10*time.Second)
			p.expectEndpoint(t, secondEndpoint.String())
			ping(t, p.client, p.responder)
			ping(t, p.responder, p.client)
			if p.peer(t) != peerBefore || p.handshake(t) != handshakeBefore {
				t.Fatal("failover did not retain the established peer and handshake")
			}
		})
	}
}

// TestRotationRejectsEchoFromWrongPeerOrWrongSource proves even a reply with
// an exact live ticket cannot rescue an endpoint unless it has the right origin.
func TestRotationRejectsEchoFromWrongPeerOrWrongSource(t *testing.T) {
	for _, wrongPeer := range []bool{true, false} {
		name := "wrong source"
		if wrongPeer {
			name = "wrong peer"
		}
		t.Run(name, func(t *testing.T) {
			p := genTestPair(t)
			privateKey, alternateKey := testKeys(t)
			if wrongPeer {
				configurePeer(t, p.client.dev, alternateKey, firstPort, netip.PrefixFrom(p.responder.ip, 24).Masked())
			} else {
				configurePeer(t, p.client.dev, p.responder.key, firstPort, netip.PrefixFrom(otherSourceIP, 32))
			}
			p.start(t, p.probe.Probe)
			p.clock.expectTimer(t, 10*time.Second)
			request := p.request(t)
			if wrongPeer {
				configure(t, p.responder.dev, "private_key="+privateKey+"\n")
				p.responder.send(t, echoResponse(request, p.responder.ip))
				// The alternate key can authenticate and deliver its own
				// source while the forged reply's live ticket remains pending.
				control := pingPacket(p.client.ip, otherSourceIP)
				p.responder.send(t, control)
				p.client.expectPacket(t, control)
				if got := peerValue(t, mustIpcGet(t, p.client.dev), alternateKey, "endpoint"); got != firstEndpoint.String() {
					t.Fatalf("alternate peer roamed to %s, want %s", got, firstEndpoint)
				}
			} else {
				forged := echoResponse(request, otherSourceIP)
				p.responder.send(t, forged)
				// This source is allowed and the exact packet must reach the
				// app, not be consumed as a probe reply.
				p.client.expectPacket(t, forged)
			}
			p.clock.advance(t, 10*time.Second)
			for range 2 {
				p.clock.expectTimer(t, 5*time.Second)
				p.expectEndpoint(t, firstEndpoint.String())
				p.clock.advance(t, 5*time.Second)
			}
			p.clock.expectTimer(t, 10*time.Second)
			p.expectEndpoint(t, secondEndpoint.String())
		})
	}
}

// TestSetEndpointDoesNotInitiateAndRejectsBadApply isolates the endpoint
// lever from native sends and verifies a failed update leaves the last good value.
func TestSetEndpointDoesNotInitiateAndRejectsBadApply(t *testing.T) {
	p := genTestPair(t)
	// The peer has never initiated a handshake and no packet is staged, so
	// the native rate limit cannot hide a forced initiation by SetEndpoint.
	before := p.clientBind.sends.Load()
	if err := SetEndpoint(p.client.dev, p.responder.key, unreachable); err != nil {
		t.Errorf("applying a valid unreachable endpoint returned %v, want nil", err)
	}
	if got := p.clientBind.sends.Load() - before; got != 0 {
		t.Errorf("idle SetEndpoint caused %d native sends, want 0", got)
	}
	p.expectEndpoint(t, unreachable)
	if err := SetEndpoint(p.client.dev, p.responder.key, "not-an-ip:9"); err == nil {
		t.Error("invalid endpoint was accepted")
	}
	p.expectEndpoint(t, unreachable)
}

// TestSetEndpointKeepsPeerAndSession ensures traffic can continue immediately
// after an update without recreating the peer or re-establishing its session.
func TestSetEndpointKeepsPeerAndSession(t *testing.T) {
	p := genTestPair(t)
	ping(t, p.client, p.responder)
	peerBefore, handshakeBefore := p.peer(t), p.handshake(t)
	if err := SetEndpoint(p.client.dev, p.responder.key, secondEndpoint.String()); err != nil {
		t.Fatal(err)
	}
	p.expectEndpoint(t, secondEndpoint.String())
	ping(t, p.client, p.responder)
	ping(t, p.responder, p.client)
	if p.peer(t) != peerBefore || p.handshake(t) != handshakeBefore {
		t.Fatal("SetEndpoint did not retain the established peer and handshake")
	}
}

// TestSetEndpointConcurrentIpcGet exercises the UI statistics read path while
// the real device applies endpoint updates. Run with -race to check synchronization.
func TestSetEndpointConcurrentIpcGet(t *testing.T) {
	p := genTestPair(t)
	dev, key := p.client.dev, p.responder.key
	endpoints := [2]string{firstEndpoint.String(), secondEndpoint.String()}
	const iterations = 128

	var writer sync.WaitGroup
	writer.Add(1)
	defer writer.Wait()
	go func() {
		defer writer.Done()
		for i := range iterations {
			if err := SetEndpoint(dev, key, endpoints[i%len(endpoints)]); err != nil {
				t.Errorf("SetEndpoint at iteration %d: %v", i, err)
				return
			}
		}
	}()
	for range iterations {
		endpoint := peerValue(t, mustIpcGet(t, dev), key, "endpoint")
		if endpoint != endpoints[0] && endpoint != endpoints[1] {
			t.Fatalf("IpcGet returned endpoint %q, want one of %v", endpoint, endpoints)
		}
	}
	writer.Wait()
	p.expectEndpoint(t, endpoints[1])
}

// TestSetEndpointKeepsRoamingDisabled ensures authenticated traffic cannot
// overwrite the selected endpoint of a peer configured before roaming was disabled.
func TestSetEndpointKeepsRoamingDisabled(t *testing.T) {
	p := genTestPair(t)
	ping(t, p.client, p.responder)
	if err := SetEndpoint(p.client.dev, p.responder.key, unreachable); err != nil {
		t.Fatal(err)
	}
	p.expectEndpoint(t, unreachable)
	// The responder still reaches the client. Its authenticated traffic
	// reports a source endpoint different from the one now selected.
	ping(t, p.responder, p.client)
	p.expectEndpoint(t, unreachable)
}

// TestSetEndpointRejectsMultilineEndpoint prevents arguments from introducing
// extra UAPI fields and mutating unrelated configuration.
func TestSetEndpointRejectsMultilineEndpoint(t *testing.T) {
	p := genTestPair(t)
	dev, key := p.client.dev, p.responder.key
	before := mustIpcGet(t, dev)
	for _, c := range []struct{ key, endpoint string }{
		{key, unreachable + "\nreplace_peers=true"},
		{key, unreachable + "\r"},
		{key + "\nendpoint=" + unreachable, unreachable},
	} {
		if err := SetEndpoint(dev, c.key, c.endpoint); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("SetEndpoint with multiline input returned %v, want ErrInvalidArgument", err)
		}
	}
	if mustIpcGet(t, dev) != before {
		t.Fatal("IpcGet changed after rejected multiline calls")
	}
}

// TestSetEndpointUnknownPeerFails prevents an update for a stale peer key
// from creating an unintended peer.
func TestSetEndpointUnknownPeerFails(t *testing.T) {
	p := genTestPair(t)
	_, unknown := testKeys(t)
	dev := p.client.dev
	before := mustIpcGet(t, dev)
	if err := SetEndpoint(dev, unknown, firstEndpoint.String()); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("SetEndpoint with an unknown key returned %v, want ErrUnknownPeer", err)
	}
	if mustIpcGet(t, dev) != before {
		t.Fatal("a rejected unknown peer changed the device configuration")
	}
}

// TestRotationTeardownJoinsBeforeDeviceClose keeps a real probe in flight and
// verifies the worker retires it before the device shuts down the TUN.
func TestRotationTeardownJoinsBeforeDeviceClose(t *testing.T) {
	p := genTestPair(t)
	var outstanding atomic.Int32
	session := p.start(t, func(src, dst netip.Addr) (<-chan ProbeReply, func(), error) {
		replies, cancel, err := p.probe.Probe(src, dst)
		if err != nil {
			return nil, nil, err
		}
		outstanding.Add(1)
		return replies, func() {
			cancel()
			outstanding.Add(-1)
		}, nil
	})
	p.clock.expectTimer(t, 10*time.Second)
	p.request(t) // No reply: Stop must retire this probe, not wait for its deadline.
	if outstanding.Load() != 1 || p.clock.active() != 1 {
		t.Fatal("teardown did not start with a live probe and deadline")
	}
	done := make(chan error, 1)
	go func() {
		session.Stop()
		// Observe the join before the device or its TUN is closed.
		if outstanding.Load() != 0 || p.clock.active() != 0 || p.raw.closes.Load() != 0 {
			done <- errors.New("session did not quiesce before device shutdown")
			return
		}
		if err := p.probe.StopPump(); err != nil {
			done <- err
			return
		}
		p.client.dev.Close()
		done <- nil
	}()
	if err := await(t, done, "session stop and device close"); err != nil {
		t.Fatal(err)
	}
	if outstanding.Load() != 0 || p.clock.active() != 0 || p.raw.closes.Load() != 1 {
		t.Fatalf("after teardown: %d live probes, %d active timers, %d raw TUN closes; want 0, 0, 1",
			outstanding.Load(), p.clock.active(), p.raw.closes.Load())
	}
}

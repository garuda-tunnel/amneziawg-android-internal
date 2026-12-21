/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Package rotation_test pins the amneziawg-go guarantees that SetEndpoint relies
// on, using two devices wired back to back through conn/bindtest and tun/tuntest
// (the pattern of device_test.go in amneziawg-go; its helpers are unexported, so
// the minimal setup is copied here).
//
// Not covered: the JNI export and the real UDP socket path. The former is only
// compiled by the Android build, the latter needs two hosts.
//
// Run: cd tunnel/tools/libwg-go && go test ./rotation/
package rotation_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"golang.org/x/crypto/curve25519"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
)

// testPair is a pair of devices that connect to each other: each has the other's
// public key as its only peer, allowed IPs 1.0.0.1/32 and 1.0.0.2/32.
type testPair [2]struct {
	tun  *tuntest.ChannelTUN
	dev  *device.Device
	gate *gatedBind // pair[from].gate lets a test cut what device `from` sends
	ip   netip.Addr
}

// genTestPair builds two devices over channel binds, brings them up and sets each
// peer's endpoint to the other's port. No traffic has flowed yet; use ping to
// force a handshake. pubKeys[i] is the hex public key of the peer configured on
// device i, i.e. of device i^1.
func genTestPair(t *testing.T) (pair testPair, pubKeys [2]string) {
	t.Helper()
	binds := bindtest.NewChannelBinds()
	for i := range pair {
		p := &pair[i]
		p.tun = tuntest.NewChannelTUN()
		p.gate = newGatedBind(binds[i])
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		p.dev = device.NewDevice(p.tun.TUN(), p.gate, device.NewLogger(device.LogLevelError, fmt.Sprintf("dev%d: ", i)))
		t.Cleanup(p.dev.Close)
		cfg := "private_key=" + genPrivateKeyHex(t) + "\nlisten_port=0\nreplace_peers=true\n"
		if err := p.dev.IpcSet(cfg); err != nil {
			t.Fatalf("configuring device %d: %v", i, err)
		}
		if err := p.dev.Up(); err != nil {
			t.Fatalf("bringing up device %d: %v", i, err)
		}
	}
	for i := range pair {
		// One peer: the other device, reached at its port, allowed to use its IP.
		pubKeys[i] = publicKeyHex(t, pair[i^1].dev)
		port, ok := uapiDeviceValue(t, pair[i^1].dev, "listen_port")
		if !ok {
			t.Fatalf("device %d has no listen_port", i^1)
		}
		cfg := "public_key=" + pubKeys[i] + "\nprotocol_version=1\nreplace_allowed_ips=true\nallowed_ip=" +
			netip.PrefixFrom(pair[i^1].ip, 32).String() + "\nendpoint=127.0.0.1:" + port + "\n"
		if err := pair[i].dev.IpcSet(cfg); err != nil {
			t.Fatalf("configuring peer of device %d: %v", i, err)
		}
	}
	return pair, pubKeys
}

// genPrivateKeyHex returns a fresh private key in the hex form IpcSet accepts.
func genPrivateKeyHex(t *testing.T) string {
	t.Helper()
	var key device.NoisePrivateKey
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("generating private key: %v", err)
	}
	return hex.EncodeToString(key[:])
}

// publicKeyHex returns a device's own public key, derived the way
// device.NoisePrivateKey.publicKey does (IpcSet clamps the private key).
func publicKeyHex(t *testing.T, dev *device.Device) string {
	t.Helper()
	var key device.NoisePrivateKey
	privateKeyHex, ok := uapiDeviceValue(t, dev, "private_key")
	if !ok {
		t.Fatal("device has no private_key")
	}
	if err := key.FromHex(privateKeyHex); err != nil {
		t.Fatalf("decoding private_key: %v", err)
	}
	pub, err := curve25519.X25519(key[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("deriving public key: %v", err)
	}
	return hex.EncodeToString(pub)
}

// uapiDeviceValue returns the value of the device-level line "key=value" in
// dev's IpcGet output, and whether it is present at all.
func uapiDeviceValue(t *testing.T, dev *device.Device, key string) (string, bool) {
	t.Helper()
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	for line := range strings.SplitSeq(config, "\n") {
		if after, ok := strings.CutPrefix(line, key+"="); ok {
			return after, true
		}
	}
	return "", false
}

// gatedBind is a conn.Bind whose Send blocks while the gate is closed. It lets a
// test cut one direction of a bindtest pair (what one device sends) without
// touching what it receives, decryption or its TUN.
//
// A running device keeps sending on its own schedule (keepalives, handshake
// retries), so the gate is toggled concurrently with Send: the state lives
// behind a mutex and Send waits on the channel it read, outside the lock.
type gatedBind struct {
	conn.Bind
	mu   sync.Mutex
	gate chan struct{} // closed = open
}

func newGatedBind(inner conn.Bind) *gatedBind {
	g := &gatedBind{Bind: inner, gate: make(chan struct{})}
	close(g.gate)
	return g
}

// block closes the gate: sends that start afterwards block until open. A send
// that already read the open gate proceeds.
func (g *gatedBind) block() {
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-g.gate: // open
		g.gate = make(chan struct{})
	default:
	}
}

// open lets blocked and future sends through. A no-op if already open.
func (g *gatedBind) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-g.gate: // already open
	default:
		close(g.gate)
	}
}

func (g *gatedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	g.mu.Lock()
	gate := g.gate
	g.mu.Unlock()
	<-gate
	return g.Bind.Send(bufs, ep)
}

// TestGatedBindConcurrentToggle exercises the gate the way a running device
// does: senders call Send while the gate is closed and reopened. Every sender
// makes a fixed number of calls so the test cannot pass by never sending (a
// fast toggler on a single processor would otherwise finish first). The race
// detector fails it if the gate state is not synchronized.
func TestGatedBindConcurrentToggle(t *testing.T) {
	g := newGatedBind(bindtest.NewChannelBinds()[0])
	const senders, sends, toggles = 4, 200, 200
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(senders + 1)
	for range senders {
		go func() {
			defer wg.Done()
			<-start
			for range sends {
				// The bind rejects the endpoint; only the gate's behaviour matters.
				_ = g.Send([][]byte{{0}}, bindtest.ChannelEndpoint(0))
			}
		}()
	}
	go func() {
		defer wg.Done()
		<-start
		for range toggles {
			g.block()
			g.open()
		}
	}()
	close(start)
	wg.Wait()
}

// sendPing writes one ICMP echo from pair[from] to pair[from^1] into the TUN,
// failing if the device does not read it in time.
func sendPing(t *testing.T, pair testPair, from int) {
	t.Helper()
	select {
	case pair[from].tun.Outbound <- tuntest.Ping(pair[from^1].ip, pair[from].ip):
	case <-time.After(5 * time.Second):
		t.Fatalf("device %d did not read the ping from its TUN", from)
	}
}

// recvPing waits for the ping sent by pair[from] to arrive at pair[from^1]'s TUN
// and checks it is exactly that packet. A ChannelTUN is a raw pipe, so the far
// end receives the bytes the near end sent, with no reply generated.
func recvPing(t *testing.T, pair testPair, from int) {
	t.Helper()
	msg := tuntest.Ping(pair[from^1].ip, pair[from].ip)
	select {
	case recv := <-pair[from^1].tun.Inbound:
		if !bytes.Equal(recv, msg) {
			t.Fatalf("ping %d -> %d did not transit correctly", from, from^1)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("ping %d -> %d did not transit", from, from^1)
	}
}

// ping sends one ICMP echo from pair[from] to pair[from^1] and waits for it.
func ping(t *testing.T, pair testPair, from int) {
	t.Helper()
	sendPing(t, pair, from)
	recvPing(t, pair, from)
}

// uapiValue returns the value of the last line "key=value" of the peer block
// that starts with public_key=pubKeyHex in dev's IpcGet output.
func uapiValue(t *testing.T, dev *device.Device, pubKeyHex, key string) string {
	t.Helper()
	return uapiValueFromConfig(t, mustIpcGet(t, dev), pubKeyHex, key)
}

// uapiValueFromConfig reads a peer value from a single UAPI snapshot.
func uapiValueFromConfig(t *testing.T, config, pubKeyHex, key string) string {
	t.Helper()
	value := ""
	peer := ""
	for line := range strings.SplitSeq(config, "\n") {
		if after, ok := strings.CutPrefix(line, "public_key="); ok {
			peer = after
		}
		if peer == pubKeyHex {
			if after, ok := strings.CutPrefix(line, key+"="); ok {
				value = after
			}
		}
	}
	if value == "" {
		t.Fatalf("peer %s has no %s in:\n%s", pubKeyHex, key, config)
	}
	return value
}

// peerCount returns the number of peers listed by dev's IpcGet.
func peerCount(t *testing.T, dev *device.Device) int {
	t.Helper()
	return strings.Count(mustIpcGet(t, dev), "public_key=")
}

func mustIpcGet(t *testing.T, dev *device.Device) string {
	t.Helper()
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	return config
}

// awaitHandshake blocks until the peer's last_handshake_time_sec is newer than
// beforeSec, failing if that has not happened by deadline.
func awaitHandshake(t *testing.T, dev *device.Device, pubKeyHex string, beforeSec int64, deadline time.Time) {
	t.Helper()
	for time.Now().Before(deadline) {
		sec, err := strconv.ParseInt(uapiValue(t, dev, pubKeyHex, "last_handshake_time_sec"), 10, 64)
		if err != nil {
			t.Fatalf("parsing last_handshake_time_sec: %v", err)
		}
		if sec > beforeSec {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no new handshake with peer %s within %v of SetEndpoint", pubKeyHex, 5*time.Second)
}

func TestSetEndpointKeepsPeerAndSession(t *testing.T) {
	pair, pubKeys := genTestPair(t)
	dev0, pk1 := pair[0].dev, pubKeys[0]
	ping(t, pair, 0)
	peerBefore := dev0.LookupPeer(mustKey(t, pk1))

	// SendHandshakeInitiation refuses to repeat itself within RekeyTimeout
	// (device/send.go), and the ping just did a handshake. Wait that out so the
	// call under test really has to send one; a rotation happens long after
	// the previous handshake in practice (RekeyAfterTime is 120 s).
	time.Sleep(5*time.Second + time.Second)
	before, err := strconv.ParseInt(uapiValue(t, dev0, pk1, "last_handshake_time_sec"), 10, 64)
	if err != nil {
		t.Fatalf("parsing last_handshake_time_sec: %v", err)
	}

	// Cut what dev1 sends: no handshake response can reach dev0, so dev0
	// cannot get a new session until the gate is opened again.
	pair[1].gate.block()
	defer pair[1].gate.open()

	// bindtest routes ports 1 and 3 through distinct channels to dev1.
	previousEndpoint := uapiValue(t, dev0, pk1, "endpoint")
	newEndpoint := "127.0.0.1:1"
	if previousEndpoint == newEndpoint {
		newEndpoint = "127.0.0.1:3"
	}
	deadline := time.Now().Add(5 * time.Second)
	if err := rotation.SetEndpoint(dev0, pk1, newEndpoint); err != nil {
		t.Fatalf("SetEndpoint: %v", err)
	}

	if got := uapiValue(t, dev0, pk1, "endpoint"); got == previousEndpoint {
		t.Fatalf("endpoint did not change: %q", got)
	}
	if got := dev0.LookupPeer(mustKey(t, pk1)); got != peerBefore {
		t.Fatal("SetEndpoint recreated the peer: LookupPeer returned a different *Peer")
	}
	// The packet must be delivered with the keypair of the first handshake: the
	// response to the initiation just sent is blocked, so if SetEndpoint had
	// dropped the session this ping would only be staged, never delivered.
	sendPing(t, pair, 0)
	recvPing(t, pair, 0)

	// Release the response: the handshake SetEndpoint started completes.
	pair[1].gate.open()
	awaitHandshake(t, dev0, pk1, before, deadline)
}

func TestSetEndpointKeepsRoamingDisabled(t *testing.T) {
	pair, pubKeys := genTestPair(t)
	dev0, pk1 := pair[0].dev, pubKeys[0]
	// awgTurnOn calls this after IpcSet, while the peer already has an endpoint.
	dev0.DisableSomeRoamingForBrokenMobileSemantics()
	ping(t, pair, 0)
	// Wait out RekeyTimeout so the initiation is really attempted below.
	time.Sleep(5*time.Second + time.Second)

	// bindtest routes by port only: 1 and 2 are the two devices' addresses and
	// 3 and 4 are what received packets report, so port 9 reaches nothing and
	// the bind rejects the initiation with os.ErrInvalid. That error is
	// reported, and the endpoint stays applied: the update is not rolled back.
	unreachable := "127.0.0.1:9"
	if err := rotation.SetEndpoint(dev0, pk1, unreachable); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("SetEndpoint returned %v, want os.ErrInvalid from the bind", err)
	}
	if got := uapiValue(t, dev0, pk1, "endpoint"); got != unreachable {
		t.Fatalf("endpoint after SetEndpoint is %q, want %q", got, unreachable)
	}

	// dev1 still reaches dev0 (it has dev0's live address) and sends to it. The
	// packet arrives with a source endpoint (127.0.0.1:3) that differs from the
	// configured one; with roaming on, dev0 would adopt it.
	ping(t, pair, 1)
	if got := uapiValue(t, dev0, pk1, "endpoint"); got != unreachable {
		t.Fatalf("roaming re-enabled by SetEndpoint: endpoint is %q, want %q", got, unreachable)
	}
}

func TestSetEndpointRejectsMultilineEndpoint(t *testing.T) {
	pair, pubKeys := genTestPair(t)
	dev0, pk1 := pair[0].dev, pubKeys[0]
	before := mustIpcGet(t, dev0)
	cases := []struct{ name, publicKeyHex, endpoint string }{
		{"newline in endpoint", pk1, "127.0.0.1:9\nreplace_peers=true"},
		{"CR in endpoint", pk1, "127.0.0.1:9\r"},
		{"newline in public key", pk1[:64] + "\nendpoint=127.0.0.1:9", "127.0.0.1:9"},
	}
	for _, c := range cases {
		err := rotation.SetEndpoint(dev0, c.publicKeyHex, c.endpoint)
		if err == nil || errors.Is(err, rotation.ErrUnknownPeer) {
			t.Errorf("%s: SetEndpoint returned %v, want a validation error", c.name, err)
		}
	}
	if after := mustIpcGet(t, dev0); after != before {
		t.Fatalf("IpcGet changed after rejected calls:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestSetEndpointUnknownPeerFails(t *testing.T) {
	pair, pubKeys := genTestPair(t)
	dev0 := pair[0].dev
	var unknown device.NoisePublicKey
	if _, err := rand.Read(unknown[:]); err != nil {
		t.Fatalf("generating random key: %v", err)
	}
	err := rotation.SetEndpoint(dev0, hex.EncodeToString(unknown[:]), "127.0.0.1:1")
	if !errors.Is(err, rotation.ErrUnknownPeer) {
		t.Fatalf("SetEndpoint with an unknown peer returned %v, want ErrUnknownPeer", err)
	}
	if got := peerCount(t, dev0); got != 1 {
		t.Fatalf("IpcGet lists %d peers after SetEndpoint on an unknown key, want 1 (the configured %s)", got, pubKeys[0])
	}
}

// mustKey decodes a hex public key, failing the test if it is malformed.
func mustKey(t *testing.T, pubKeyHex string) device.NoisePublicKey {
	t.Helper()
	var key device.NoisePublicKey
	if err := key.FromHex(pubKeyHex); err != nil {
		t.Fatalf("decoding public key %q: %v", pubKeyHex, err)
	}
	return key
}

// TestHealthyIdleHandshakeAge exercises the short UAPI timing overrides with
// server keepalives suppressing the client's longer persistent keepalive timer.
func TestHealthyIdleHandshakeAge(t *testing.T) {
	const rekeyAfter, rejectAfter, clientKeepalive = 1, 14, 2
	pair, pubKeys := genTestPair(t)
	for i := range pair {
		cfg := "rekey_after_time=1\nreject_after_time=14\nkeepalive_timeout=1\nrekey_timeout=1\n"
		if err := pair[i].dev.IpcSet(cfg); err != nil {
			t.Fatalf("device %d timings: %v", i, err)
		}
	}
	ping(t, pair, 0)
	for i, interval := range []int{clientKeepalive, 1} {
		cfg := fmt.Sprintf("public_key=%s\npersistent_keepalive_interval=%d\n", pubKeys[i], interval)
		if err := pair[i].dev.IpcSet(cfg); err != nil {
			t.Fatalf("device %d keepalive: %v", i, err)
		}
	}
	start := time.Now()
	deadline := start.Add((rejectAfter + 2) * time.Second)
	limit := (max(rekeyAfter, rejectAfter) + 3*clientKeepalive) * time.Second
	var oldest time.Duration
	var first, last int64
	for time.Now().Before(deadline) {
		config := mustIpcGet(t, pair[0].dev)
		sec, err := strconv.ParseInt(uapiValueFromConfig(t, config, pubKeys[0], "last_handshake_time_sec"), 10, 64)
		if err != nil || sec == 0 {
			t.Fatalf("invalid handshake seconds %d: %v", sec, err)
		}
		nsec, err := strconv.ParseInt(uapiValueFromConfig(t, config, pubKeys[0], "last_handshake_time_nsec"), 10, 64)
		if err != nil {
			t.Fatalf("invalid handshake nanoseconds: %v", err)
		}
		stamp := time.Unix(sec, nsec)
		if first == 0 {
			first = stamp.UnixNano()
		}
		last = stamp.UnixNano()
		age := time.Since(stamp)
		oldest = max(oldest, age)
		if age > limit {
			t.Fatalf("handshake age %v exceeds %v", age, limit)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if last == first {
		t.Fatal("idle link did not re-handshake during the observation window")
	}
	if oldest <= (rekeyAfter+3*clientKeepalive)*time.Second {
		t.Fatalf("idle scenario did not exceed the old threshold: oldest %v", oldest)
	}
}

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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"golang.org/x/crypto/curve25519"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
)

// testPair is a pair of devices that connect to each other: each has the other's
// public key as its only peer, allowed IPs 1.0.0.1/32 and 1.0.0.2/32.
type testPair [2]struct {
	tun *tuntest.ChannelTUN
	dev *device.Device
	ip  netip.Addr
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
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		p.dev = device.NewDevice(p.tun.TUN(), binds[i], device.NewLogger(device.LogLevelError, fmt.Sprintf("dev%d: ", i)))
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

// ping sends one ICMP echo from pair[from] to pair[from^1] and waits for it to
// arrive there. A ChannelTUN is a raw pipe, so the far end receives exactly
// the packet the near end sent, with no reply generated.
func ping(t *testing.T, pair testPair, from int) {
	t.Helper()
	msg := tuntest.Ping(pair[from^1].ip, pair[from].ip)
	pair[from].tun.Outbound <- msg
	select {
	case recv := <-pair[from^1].tun.Inbound:
		if !bytes.Equal(recv, msg) {
			t.Fatalf("ping %d -> %d did not transit correctly", from, from^1)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("ping %d -> %d did not transit", from, from^1)
	}
}

// uapiValue returns the value of the last line "key=value" of the peer block
// that starts with public_key=pubKeyHex in dev's IpcGet output.
func uapiValue(t *testing.T, dev *device.Device, pubKeyHex, key string) string {
	t.Helper()
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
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
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	return strings.Count(config, "public_key=")
}

// awaitHandshake blocks until the peer's last_handshake_time_sec is newer than
// beforeSec or the deadline passes.
func awaitHandshake(t *testing.T, dev *device.Device, pubKeyHex string, beforeSec int64) int64 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sec, err := strconv.ParseInt(uapiValue(t, dev, pubKeyHex, "last_handshake_time_sec"), 10, 64)
		if err != nil {
			t.Fatalf("parsing last_handshake_time_sec: %v", err)
		}
		if sec > beforeSec {
			return sec
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no new handshake with peer %s within 5s of SetEndpoint", pubKeyHex)
	return 0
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

	// The same endpoint: the change under test is the handshake, not the address.
	sameEndpoint := uapiValue(t, dev0, pk1, "endpoint")
	if err := rotation.SetEndpoint(dev0, pk1, sameEndpoint); err != nil {
		t.Fatalf("SetEndpoint: %v", err)
	}

	if got := dev0.LookupPeer(mustKey(t, pk1)); got != peerBefore {
		t.Fatal("SetEndpoint recreated the peer: LookupPeer returned a different *Peer")
	}
	// Key material is kept, so this packet goes out encrypted with the current
	// session without waiting for the handshake that SetEndpoint just started.
	ping(t, pair, 0)
	awaitHandshake(t, dev0, pk1, before)
}

func TestSetEndpointKeepsRoamingDisabled(t *testing.T) {
	pair, pubKeys := genTestPair(t)
	dev0, pk1 := pair[0].dev, pubKeys[0]
	// awgTurnOn calls this after IpcSet, while the peer already has an endpoint.
	dev0.DisableSomeRoamingForBrokenMobileSemantics()
	ping(t, pair, 0)

	// A bindtest endpoint is just a port; nothing listens on this one.
	deadEndpoint := "127.0.0.1:1"
	if err := rotation.SetEndpoint(dev0, pk1, deadEndpoint); err != nil {
		t.Fatalf("SetEndpoint: %v", err)
	}

	// dev1 still reaches dev0 (it has dev0's live address) and sends to it. The
	// packet arrives with a source endpoint that differs from deadEndpoint; with
	// roaming on, dev0 would adopt it and drop the configured endpoint.
	ping(t, pair, 1)
	if got := uapiValue(t, dev0, pk1, "endpoint"); got != deadEndpoint {
		t.Fatalf("roaming re-enabled by SetEndpoint: endpoint is %q, want %q", got, deadEndpoint)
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

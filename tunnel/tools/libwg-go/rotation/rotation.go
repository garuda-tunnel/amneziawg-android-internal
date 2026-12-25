/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Package rotation probes paths through peers and switches their endpoints in
// place on a running device.
//
// SetEndpoint and LastHandshake rely on the following amneziawg-go behavior at
// the pinned version (v3.1.20260814), exercised by rotation_test.go:
//   - IpcSet with an existing peer's public_key looks it up via LookupPeer and
//     does not recreate it (device/uapi.go, handlePublicKeyLine); endpoint=
//     only replaces peer.endpoint.val, keys and session are kept
//     (device/uapi.go, handlePeerLine).
//   - Roaming stays disabled after an endpoint change: disableRoaming is set
//     by Device.DisableSomeRoamingForBrokenMobileSemantics (device/mobilequirks.go,
//     called from awgTurnOn after configuring peers) and only re-evaluated for
//     newly created peers (device/uapi.go, handlePostConfig).
//   - SetEndpoint is safe alongside IpcGet (the UI statistics read path).
//     In the pinned device/uapi.go, device.ipcMutex serializes reads against
//     writes; the test checks behavior, not the choice of lock.
//   - IpcGet prints every peer as a public_key line followed by its
//     last_handshake_time_sec and last_handshake_time_nsec, both always present
//     and 0 before the first handshake (device/uapi.go, IpcGetOperation).
package rotation

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// ErrUnknownPeer is returned when the device has no peer with the given public
// key. It is distinct from the IpcSet error class so callers can tell a
// misrouted call from a malformed endpoint.
var ErrUnknownPeer = errors.New("no such peer")

// ErrInvalidArgument is returned when publicKeyHex or endpoint contains a line
// break. Both are spliced into a line-oriented UAPI string, where a newline
// would start a new key or peer section.
var ErrInvalidArgument = errors.New("public key or endpoint contains a line break")

// SetEndpoint applies endpoint to an existing peer without replacing its keys
// or session. It does not request a handshake; traffic drives handshakes as
// usual. A successful update does not imply the endpoint is reachable.
//
// publicKeyHex is the peer's hexadecimal public key. endpoint must be a
// resolved IP:port. An unknown peer returns ErrUnknownPeer; update_only=true
// prevents the UAPI operation from creating one.
func SetEndpoint(dev *device.Device, publicKeyHex string, endpoint string) error {
	if strings.ContainsAny(publicKeyHex, "\r\n") || strings.ContainsAny(endpoint, "\r\n") {
		return ErrInvalidArgument
	}
	var key device.NoisePublicKey
	if err := key.FromHex(publicKeyHex); err != nil {
		return fmt.Errorf("public key %q: %w", publicKeyHex, err)
	}
	if dev.LookupPeer(key) == nil {
		return ErrUnknownPeer
	}
	if err := dev.IpcSet("public_key=" + publicKeyHex + "\nupdate_only=true\nendpoint=" + endpoint + "\n"); err != nil {
		return fmt.Errorf("setting endpoint of peer %s to %q: %w", publicKeyHex, endpoint, err)
	}
	return nil
}

// LastHandshake is the production HandshakeTime: it reads the device's UAPI
// state once and returns when the peer last completed a handshake. Both UAPI
// values 0 mean no handshake yet and give the zero time, not the Unix epoch.
// The key is accepted in either hex case and matched in the device's own
// lowercase spelling; an unknown peer returns ErrUnknownPeer. The layout it
// parses is pinned in the package comment.
func LastHandshake(dev *device.Device, publicKeyHex string) (time.Time, error) {
	var key device.NoisePublicKey
	if err := key.FromHex(publicKeyHex); err != nil {
		return time.Time{}, fmt.Errorf("public key %q: %w", publicKeyHex, err)
	}
	canonical := hex.EncodeToString(key[:])
	config, err := dev.IpcGet()
	if err != nil {
		return time.Time{}, fmt.Errorf("reading device state for peer %s: %w", canonical, err)
	}
	var sec, nsec int64
	found := false
	for line := range strings.SplitSeq(config, "\n") {
		gotKey, isKey := strings.CutPrefix(line, "public_key=")
		if isKey {
			if found {
				break
			}
			found = gotKey == canonical
			continue
		}
		if !found {
			continue
		}
		if value, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			sec, err = strconv.ParseInt(value, 10, 64)
		} else if value, ok := strings.CutPrefix(line, "last_handshake_time_nsec="); ok {
			nsec, err = strconv.ParseInt(value, 10, 64)
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("peer %s handshake time: %w", canonical, err)
		}
	}
	if !found {
		return time.Time{}, fmt.Errorf("%w: %s", ErrUnknownPeer, canonical)
	}
	if sec == 0 && nsec == 0 {
		return time.Time{}, nil
	}
	return time.Unix(sec, nsec), nil
}

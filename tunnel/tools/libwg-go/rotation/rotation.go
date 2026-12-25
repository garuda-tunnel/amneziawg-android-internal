/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Package rotation probes paths through peers and switches their endpoints in
// place on a running device.
//
// SetEndpoint relies on the following amneziawg-go behavior at the pinned
// version (v3.1.20260814), exercised by rotation_test.go:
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
package rotation

import (
	"errors"
	"fmt"
	"strings"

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

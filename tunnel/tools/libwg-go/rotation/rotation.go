/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Package rotation switches a peer's endpoint in place on a running device.
//
// SetEndpoint relies on guarantees amneziawg-go gives at the pinned version
// (v3.1.20260814); rotation_test.go pins them so that a version bump that
// breaks one fails here and not in the field:
//   - IpcSet with an existing peer's public_key looks it up via LookupPeer and
//     does not recreate it (device/uapi.go, handlePublicKeyLine); endpoint=
//     only replaces peer.endpoint.val, keys and session are kept
//     (device/uapi.go, handlePeerLine).
//   - Roaming stays disabled after an endpoint change: disableRoaming is set
//     by Device.DisableSomeRoamingForBrokenMobileSemantics (device/mobilequirks.go,
//     called from awgTurnOn) and only re-evaluated for newly created peers
//     (device/uapi.go, handlePostConfig).
//   - (*Peer).SendHandshakeInitiation(isRetry bool) is exported (device/send.go).
//   - IpcGet and IpcSetOperation are serialized by device.ipcMutex, so this is
//     safe to call concurrently with UI statistics reads.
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

// SetEndpoint applies endpoint to the peer with public key publicKeyHex and
// requests a handshake initiation with the new address. The peer's keys and
// session are retained (this is the state the update preserves, not a
// delivery guarantee for queued traffic).
//
// endpoint must be a resolved IP:port; amneziawg-go does not resolve names.
//
// The initiation is best-effort: SendHandshakeInitiation sends nothing if the
// peer's previous initiation is younger than RekeyTimeout, and neither a retry
// nor the delivery of any packet is guaranteed. If the initiation cannot be
// sent, its error is returned; the endpoint update stays applied. An unknown
// peer fails with ErrUnknownPeer and changes nothing: the UAPI update carries
// update_only=true, so IpcSet cannot create it.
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
	peer := dev.LookupPeer(key)
	if peer == nil {
		return ErrUnknownPeer
	}
	if err := peer.SendHandshakeInitiation(false); err != nil {
		return fmt.Errorf("sending handshake initiation to peer %s: %w", publicKeyHex, err)
	}
	return nil
}

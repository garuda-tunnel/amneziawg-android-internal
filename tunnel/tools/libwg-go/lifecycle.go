/* SPDX-License-Identifier: Apache-2.0 */

package main

import (
	"net"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
)

// Consume pinned UAPI's terminal errors even if device activation fails.
func startDevice(uapi net.Listener, handleClient func(net.Conn), up func() error) error {
	if uapi != nil {
		go func() {
			for {
				client, err := uapi.Accept()
				if err != nil {
					return
				}
				go handleClient(client)
			}
		}()
	}
	return up()
}

// A TUN read error can shut the device down independently of awgTurnOff.
func watchDeviceClose(closed <-chan struct{}, control *rotation.Control, retire func()) {
	<-closed
	if control != nil {
		// The handle's normal cleanup also calls Stop and reports its stored result.
		_ = control.Stop()
	}
	retire()
}

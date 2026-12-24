/* SPDX-License-Identifier: Apache-2.0 */

package main

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

type fatalReadTUN struct {
	tun.Device
	fail <-chan struct{}
}

func (f fatalReadTUN) Read(_ [][]byte, _ []int, _ int) (int, error) {
	<-f.fail
	return 0, io.ErrUnexpectedEOF
}

// A failed read, not explicit shutdown, must stop rotation before retiring the handle.
func TestDeviceSelfCloseStopsRotationBeforeRetiringHandle(t *testing.T) {
	fail := make(chan struct{})
	wrapped, probe := rotation.WrapTUN(fatalReadTUN{tuntest.NewChannelTUN().TUN(), fail}, true, 1, time.Now)
	dev := device.NewDevice(wrapped, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	control := rotation.NewControl(rotation.SystemClock{}, probe.Probe, probe.StopPump,
		func(string, netip.AddrPort) error { return nil }, rotation.Log{})
	defer control.Stop()
	defer dev.Close()
	spec := "192.0.2.1\n" + strings.Repeat("01", 32) + "\t192.0.2.2\t0\t198.51.100.1:51820\n"
	if err := control.Start(spec); err != nil {
		t.Fatal(err)
	}
	_, live := control.Poll()
	if !live {
		t.Fatal("rotation did not start")
	}

	stillLive := make(chan bool, 1)
	go watchDeviceClose(dev.Wait(), control, func() {
		_, live := control.Poll()
		stillLive <- live
	})
	close(fail)
	select {
	case live := <-stillLive:
		if live {
			t.Fatal("retired a self-closed device while rotation still reported live")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("terminal TUN error did not retire the handle")
	}
}

type waitingListener struct {
	net.Listener
	called chan struct{}
}

func (l waitingListener) Accept() (net.Conn, error) {
	close(l.called)
	return nil, net.ErrClosed
}

// Activation failure must not leave the UAPI listener without an Accept consumer.
func TestFailedDeviceStartupAlreadyHasUAPIAcceptConsumer(t *testing.T) {
	l := waitingListener{called: make(chan struct{})}
	upFailure := errors.New("could not bring up test device")
	err := startDevice(l, func(net.Conn) {}, func() error {
		select {
		case <-l.called:
			return upFailure
		case <-time.After(time.Second):
			return errors.New("device activation reached failure without an Accept consumer")
		}
	})
	if !errors.Is(err, upFailure) {
		t.Fatalf("startup returned %v, want original activation error after starting Accept", err)
	}
}

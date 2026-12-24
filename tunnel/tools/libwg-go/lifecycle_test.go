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
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"golang.org/x/sys/unix"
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
	err := startDevice(&uapiServer{Listener: l}, func(net.Conn) {}, func() error {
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

// Listener shutdown must release a handler blocked on an accepted idle client.
func TestUAPICloseReleasesIdleHandler(t *testing.T) {
	listener, err := net.Listen("unix", t.TempDir()+"/uapi")
	if err != nil {
		t.Fatal(err)
	}
	server := &uapiServer{Listener: listener}
	defer server.Close()
	handling := make(chan struct{})
	done := make(chan error, 1)
	err = startDevice(server, func(client net.Conn) {
		defer client.Close()
		close(handling)
		_, err := client.Read(make([]byte, 1))
		done <- err
	}, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case <-handling:
	case <-time.After(time.Second):
		t.Fatal("idle client was not accepted")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("handler returned %v, want closed connection", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the UAPI left an accepted handler blocked")
	}
}

// Binds without descriptor access still report that there are no sockets to protect.
func TestProtectWindowWithoutDescriptorAccess(t *testing.T) {
	bind := &protectableBind{Bind: bindtest.NewChannelBinds()[0]}
	v4, v6 := 0, 0
	bind.withSocketFDs(func(a, b int) { v4, v6 = a, b })
	if v4 != -1 || v6 != -1 {
		t.Fatalf("got descriptors %d, %d; want neither", v4, v6)
	}
}

// A protection window exposes live bind sockets and excludes both lifecycle writers.
func TestProtectWindowPinsSocketDescriptors(t *testing.T) {
	for _, closeBind := range []bool{true, false} {
		name := "Open"
		if closeBind {
			name = "Close"
		}
		t.Run(name, func(t *testing.T) {
			bind := &protectableBind{Bind: conn.NewStdNetBind()}
			_, port, err := bind.Open(0)
			if err != nil {
				t.Fatal(err)
			}
			defer bind.Close()

			entered := make(chan struct{})
			verifyFDs := make(chan struct{})
			checked := make(chan bool, 1)
			go bind.withSocketFDs(func(v4, v6 int) {
				close(entered)
				<-verifyFDs
				live := false
				for _, fd := range []int{v4, v6} {
					if fd < 0 {
						continue
					}
					var actual int
					socket, _ := unix.Getsockname(fd)
					switch addr := socket.(type) {
					case *unix.SockaddrInet4:
						actual = addr.Port
					case *unix.SockaddrInet6:
						actual = addr.Port
					}
					if actual != int(port) {
						checked <- false
						return
					}
					live = true
				}
				checked <- live
			})
			<-entered
			attempted := make(chan struct{})
			finished := make(chan error, 1)
			go func() {
				close(attempted)
				if closeBind {
					finished <- bind.Close()
				} else {
					_, _, err := bind.Open(0)
					finished <- err
				}
			}()
			<-attempted
			early := false
			select {
			case <-finished:
				early = true
			case <-time.After(25 * time.Millisecond):
			}
			close(verifyFDs)
			if !<-checked {
				t.Error("protection did not see the live bind socket(s)")
			}
			if early {
				t.Fatalf("%s completed inside the protection window", name)
			}
			select {
			case err := <-finished:
				if closeBind && err != nil || !closeBind && !errors.Is(err, conn.ErrBindAlreadyOpen) {
					t.Fatalf("%s after protection returned %v", name, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s stayed blocked after protection returned", name)
			}
		})
	}
}

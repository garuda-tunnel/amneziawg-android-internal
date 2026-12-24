/* SPDX-License-Identifier: Apache-2.0 */

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

const shutdownWait = time.Second

var errTunnelShutdownTimeout = fmt.Errorf("timed out after %v waiting for tunnel teardown", shutdownWait)

// TunnelHandle owns the resources of one native tunnel.
type TunnelHandle struct {
	device  *device.Device
	bind    *protectableBind
	uapi    *uapiServer
	control *rotation.Control
	workers *sync.WaitGroup
}

// close shuts the UAPI listener, rotation and device down, then joins the
// handle's workers. After shutdownWait it returns errTunnelShutdownTimeout and
// leaves only work stuck inside amneziawg-go running.
func (h TunnelHandle) close() error {
	timer := time.NewTimer(shutdownWait)
	defer timer.Stop()
	done := make(chan error, 1)
	go func() {
		var err error
		if h.uapi != nil {
			err = h.uapi.Close()
		}
		if h.control != nil {
			err = errors.Join(err, h.control.Stop())
		}
		h.device.Close()
		h.workers.Wait()
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return errTunnelShutdownTimeout
	}
}

// config returns the device's UAPI configuration, or false if it failed or
// teardown has closed the device. Device.Close closes Wait before releasing the
// IPC lock, so a read that waited behind Close sees it.
func (h TunnelHandle) config() (string, bool) {
	settings, err := h.device.IpcGet()
	select {
	case <-h.device.Wait():
		return "", false
	default:
		return settings, err == nil
	}
}

// uapiServer closes handed-off connections too; see ../../../docs/workarounds.md#accepted-uapi-connection-teardown.
type uapiServer struct {
	net.Listener
	mu      sync.Mutex
	closed  bool
	clients map[net.Conn]struct{}
}

// uapiListenerWorkers is the number of pinned ipc.UAPIListener workers; each
// sends exactly one terminal error, and the accept worker queues connections
// before its own. Consuming both errors leaves neither blocked on a full channel.
const uapiListenerWorkers = 2

func (s *uapiServer) serve(workers *sync.WaitGroup, handleClient func(net.Conn)) {
	for terminal := 0; terminal < uapiListenerWorkers; {
		client, err := s.Accept()
		if err != nil {
			terminal++
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = client.Close()
			continue
		}
		if s.clients == nil {
			s.clients = make(map[net.Conn]struct{})
		}
		s.clients[client] = struct{}{}
		s.mu.Unlock()
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() {
				s.mu.Lock()
				delete(s.clients, client)
				s.mu.Unlock()
			}()
			handleClient(client)
		}()
	}
}

func (s *uapiServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	clients := s.clients
	s.clients = nil
	s.mu.Unlock()
	for client := range clients {
		// A returning handler may already have closed its socket.
		_ = client.Close()
	}
	// Pinned Close can race its own inotify worker to the cancel pipe; that is not a teardown failure.
	if err := s.Listener.Close(); !errors.Is(err, os.ErrClosed) {
		return err
	}
	return nil
}

// protectableBind pins sockets through JNI protection; see ../../../docs/workarounds.md#android-socket-protection-lifetime.
type protectableBind struct {
	conn.Bind
	mu   sync.RWMutex
	open bool
}

func (b *protectableBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fns, actualPort, err := b.Bind.Open(port)
	if err == nil {
		b.open = true
	}
	return fns, actualPort, err
}

func (b *protectableBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.open = false
	return b.Bind.Close()
}

func (b *protectableBind) withSocketFDs(protect func(int, int)) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	sockets, ok := b.Bind.(conn.PeekLookAtSocketFd)
	if !b.open || !ok {
		protect(-1, -1)
		return
	}
	protect(peekSocketFD(sockets.PeekLookAtSocketFd4), peekSocketFD(sockets.PeekLookAtSocketFd6))
}

// peekSocketFD returns -1 for a family the open bind lacks: the pinned getter
// dereferences its nil socket, and the bind API cannot tell which family opened.
func peekSocketFD(peek func() (int, error)) (fd int) {
	defer func() {
		if r := recover(); r != nil {
			// Only the nil-socket dereference is expected; any other panic is a real bug.
			if _, ok := r.(runtime.Error); !ok {
				panic(r)
			}
			fd = -1
		}
	}()
	fd, _ = peek()
	return fd
}

// Consume pinned UAPI's terminal errors even if device activation fails.
func (h TunnelHandle) startDevice(handleClient func(net.Conn), up func() error) error {
	uapi := h.uapi
	if uapi != nil {
		h.workers.Add(1)
		go func() {
			defer h.workers.Done()
			uapi.serve(h.workers, handleClient)
		}()
	}
	return up()
}

// A TUN read error can shut the device down independently of awgTurnOff.
func (h TunnelHandle) watchDeviceClose(detach func() bool, reportClose func(error)) {
	h.workers.Add(1)
	go func() {
		defer h.workers.Done()
		<-h.device.Wait()
		if h.control != nil {
			// Normal cleanup also calls Stop and reports its stored result.
			_ = h.control.Stop()
		}
		if detach() {
			// The closer joins this watcher, so it must run outside it.
			go func() { reportClose(h.close()) }()
		}
	}()
}

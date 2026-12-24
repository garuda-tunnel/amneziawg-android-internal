/* SPDX-License-Identifier: Apache-2.0 */

package main

import (
	"net"
	"sync"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// uapiServer closes handed-off connections too; see ../../../docs/workarounds.md#accepted-uapi-connection-teardown.
type uapiServer struct {
	net.Listener
	mu      sync.Mutex
	closed  bool
	clients map[net.Conn]struct{}
}

func (s *uapiServer) serve(handleClient func(net.Conn)) {
	for {
		client, err := s.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = client.Close()
			return
		}
		if s.clients == nil {
			s.clients = make(map[net.Conn]struct{})
		}
		s.clients[client] = struct{}{}
		s.mu.Unlock()
		go func() {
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
	return s.Listener.Close()
}

// protectableBind pins sockets through JNI protection; see ../../../docs/workarounds.md#android-socket-protection-lifetime.
type protectableBind struct {
	conn.Bind
	mu sync.RWMutex
}

func (b *protectableBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Bind.Open(port)
}

func (b *protectableBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Bind.Close()
}

func (b *protectableBind) withSocketFDs(protect func(int, int)) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	sockets, ok := b.Bind.(conn.PeekLookAtSocketFd)
	if !ok {
		protect(-1, -1)
		return
	}
	v4, _ := sockets.PeekLookAtSocketFd4()
	v6, _ := sockets.PeekLookAtSocketFd6()
	protect(v4, v6)
}

// Consume pinned UAPI's terminal errors even if device activation fails.
func startDevice(uapi *uapiServer, handleClient func(net.Conn), up func() error) error {
	if uapi != nil {
		go uapi.serve(handleClient)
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

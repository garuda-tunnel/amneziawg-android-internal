/* SPDX-License-Identifier: Apache-2.0 */

package main

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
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
	baseline := runtime.NumGoroutine()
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
	closed := make(chan error, 1)
	handle := TunnelHandle{device: dev, control: control, workers: new(sync.WaitGroup)}
	handle.watchDeviceClose(func() bool {
		_, live := control.Poll()
		stillLive <- live
		return true
	}, func(err error) { closed <- err })
	close(fail)
	select {
	case live := <-stillLive:
		if live {
			t.Fatal("retired a self-closed device while rotation still reported live")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("terminal TUN error did not retire the handle")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("self-close did not join workers: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("self-close did not complete")
	}
	assertNoHandleWorkers(t)
	assertGoroutinesExit(t, baseline)
}

type waitingListener struct {
	net.Listener
	called chan struct{}
}

func (l waitingListener) Accept() (net.Conn, error) {
	select {
	case <-l.called:
	default:
		close(l.called)
	}
	return nil, net.ErrClosed
}

// Activation failure must not leave the UAPI listener without an Accept consumer.
func TestFailedDeviceStartupAlreadyHasUAPIAcceptConsumer(t *testing.T) {
	l := waitingListener{called: make(chan struct{})}
	upFailure := errors.New("could not bring up test device")
	handle := TunnelHandle{uapi: &uapiServer{Listener: l}, workers: new(sync.WaitGroup)}
	err := handle.startDevice(func(net.Conn) {}, func() error {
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
	handle.workers.Wait()
}

// Listener shutdown must release a handler blocked on an accepted idle client.
func TestUAPICloseReleasesIdleHandler(t *testing.T) {
	baseline := runtime.NumGoroutine()
	listener := pinnedUAPI(t)
	handle := newUAPITestHandle(t, listener, 0)
	handling := make(chan struct{})
	done := make(chan error, 1)
	err := handle.startDevice(func(client net.Conn) {
		defer client.Close()
		close(handling)
		_, err := client.Read(make([]byte, 1))
		done <- err
		time.Sleep(workerHold)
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
	closed := make(chan error, 1)
	go func() { closed <- handle.close() }()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("handler returned %v, want closed connection", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the UAPI left an accepted handler blocked")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handle did not close after the handler returned")
	}
	assertNoHandleWorkers(t)
	assertGoroutinesExit(t, baseline)
}

// Binds without descriptor access still report that there are no sockets to protect.
func TestProtectWindowWithoutDescriptorAccess(t *testing.T) {
	bind := &protectableBind{Bind: bindtest.NewChannelBinds()[0]}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	v4, v6 := 0, 0
	bind.withSocketFDs(func(a, b int) { v4, v6 = a, b })
	if v4 != -1 || v6 != -1 {
		t.Fatalf("got descriptors %d, %d; want neither", v4, v6)
	}
}

// If terminal teardown closes the real bind first, Go must not peek nil UDP connections.
func TestProtectAfterBindCloseReportsNoSockets(t *testing.T) {
	bind := &protectableBind{Bind: conn.NewStdNetBind()}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	v4, v6 := 0, 0
	bind.withSocketFDs(func(a, b int) { v4, v6 = a, b })
	if v4 != -1 || v6 != -1 {
		t.Fatalf("got descriptors %d, %d after Close; want neither", v4, v6)
	}
}

// Hold the first connection returned by pinned Accept until hold after the server has marked itself closed.
type handoffListener struct {
	net.Listener
	accepted chan struct{}
	release  chan struct{}
	hold     time.Duration
}

func (l handoffListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	select {
	case <-l.accepted:
	default:
		if err == nil {
			close(l.accepted)
			<-l.release
		}
	}
	return c, err
}

func (l handoffListener) Close() error {
	err := l.Listener.Close()
	time.AfterFunc(l.hold, func() { close(l.release) })
	return err
}

func pinnedUAPI(t *testing.T) net.Listener {
	t.Helper()
	name := filepath.Join(t.TempDir(), "u")
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: name + ".sock", Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	socket.SetUnlinkOnClose(false)
	file, err := socket.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// The host gate uses -X to set ipc.socketDirectory to empty for absolute test paths.
	listener, err := ipc.UAPIListen(name, file)
	if err != nil {
		t.Fatalf("pinned UAPIListen (requires the host gate's socketDirectory linker flag): %v", err)
	}
	return listener
}

// workerHold keeps one test worker busy after shutdown starts while the others
// exit at once, so a close that does not join that worker returns while it runs.
// Each WaitGroup pair has a test that holds only its worker: the handler in
// TestUAPICloseReleasesIdleHandler, the accept loop in
// TestHandleCloseJoinsUAPIHandoff and the watcher in
// TestHandleCloseDrainsQueuedUAPIClients.
const workerHold = 200 * time.Millisecond

var handleWorkerFrame = regexp.MustCompile(`\(\*uapiServer\)\.serve(\.func\d+)?\(|TunnelHandle\.(startDevice|watchDeviceClose)\.func1\(`)

// assertNoHandleWorkers fails if a goroutine still runs the UAPI accept loop, a
// handler or the device-close watcher. The retry, far below workerHold, only lets
// joined workers finish returning after WaitGroup.Done.
func assertNoHandleWorkers(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(20 * time.Millisecond); ; {
		stacks := buf[:runtime.Stack(buf, true)]
		if !handleWorkerFrame.Match(stacks) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a handle worker outlived close:\n%s", stacks)
		}
		time.Sleep(time.Millisecond)
	}
}

func assertGoroutinesExit(t *testing.T, baseline int) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); runtime.NumGoroutine() > baseline; {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("goroutines after close: %d, baseline: %d\n%s", runtime.NumGoroutine(), baseline, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(time.Millisecond)
	}
}

// newUAPITestHandle starts a watcher that runs watcherHold past device close.
func newUAPITestHandle(t *testing.T, listener net.Listener, watcherHold time.Duration) TunnelHandle {
	t.Helper()
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0],
		device.NewLogger(device.LogLevelSilent, ""))
	handle := TunnelHandle{device: dev, uapi: &uapiServer{Listener: listener}, workers: new(sync.WaitGroup)}
	t.Cleanup(dev.Close)
	t.Cleanup(func() { _ = handle.uapi.Close() })
	handle.watchDeviceClose(func() bool {
		time.Sleep(watcherHold)
		return false
	}, func(error) { t.Error("external close did not own teardown") })
	return handle
}

// Abandoning the pinned listener after a late handoff would strand its second error producer.
func TestHandleCloseJoinsUAPIHandoff(t *testing.T) {
	baseline := runtime.NumGoroutine()
	listener := handoffListener{pinnedUAPI(t), make(chan struct{}), make(chan struct{}), workerHold}
	handle := newUAPITestHandle(t, listener, 0)
	if err := handle.startDevice(func(net.Conn) { t.Error("started a handler after Close") }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case <-listener.accepted:
	case <-time.After(time.Second):
		t.Fatal("pinned listener did not hand off the client")
	}
	if err := handle.close(); err != nil {
		t.Fatal(err)
	}
	assertNoHandleWorkers(t)
	assertGoroutinesExit(t, baseline)
}

// waitPinnedAcceptBlocked waits until the pinned listener's accept worker blocks on its full connection queue.
func waitPinnedAcceptBlocked(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(time.Second); ; {
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(g, "[chan send") && strings.Contains(g, "ipc.UAPIListen.func2") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("pinned accept worker did not queue the clients")
		}
		time.Sleep(time.Millisecond)
	}
}

// Stopping at the first terminal error would strand the pinned accept worker on its full queue.
func TestHandleCloseDrainsQueuedUAPIClients(t *testing.T) {
	baseline := runtime.NumGoroutine()
	listener := handoffListener{pinnedUAPI(t), make(chan struct{}), make(chan struct{}), 0}
	handle := newUAPITestHandle(t, listener, workerHold)
	if err := handle.startDevice(func(net.Conn) { t.Error("started a handler after Close") }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// One client is held in the handoff, one fills the queue and one blocks the pinned worker.
	for range 3 {
		client, err := net.Dial("unix", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
	}
	select {
	case <-listener.accepted:
	case <-time.After(time.Second):
		t.Fatal("pinned listener did not hand off the client")
	}
	waitPinnedAcceptBlocked(t)
	if err := handle.close(); err != nil {
		t.Fatal(err)
	}
	assertNoHandleWorkers(t)
	assertGoroutinesExit(t, baseline)
}

// A StdNetBind family that did not open has a nil socket that its getter dereferences.
func TestPeekSocketFDReportsUnopenedFamily(t *testing.T) {
	sockets, ok := conn.NewStdNetBind().(conn.PeekLookAtSocketFd)
	if !ok {
		t.Fatal("StdNetBind no longer exposes descriptors")
	}
	for name, peek := range map[string]func() (int, error){"IPv4": sockets.PeekLookAtSocketFd4, "IPv6": sockets.PeekLookAtSocketFd6} {
		if fd := peekSocketFD(peek); fd != -1 {
			t.Errorf("%s: got descriptor %d for an unopened family; want -1", name, fd)
		}
	}
}

// Only the nil-socket runtime error is a missing family; other panics must surface.
func TestPeekSocketFDPropagatesUnexpectedPanic(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("peekSocketFD swallowed a non-runtime panic")
		}
	}()
	peekSocketFD(func() (int, error) { panic("unexpected getter failure") })
}

// peekCountingBind counts descriptor getter calls on a channel bind.
type peekCountingBind struct {
	conn.Bind
	calls *int
}

func (b peekCountingBind) PeekLookAtSocketFd4() (int, error) { *b.calls++; return -1, nil }
func (b peekCountingBind) PeekLookAtSocketFd6() (int, error) { *b.calls++; return -1, nil }

// A closed bind must report no sockets without reaching the getters, whose
// recover would otherwise hide a missing open-state check.
func TestProtectClosedBindSkipsGetters(t *testing.T) {
	calls := 0
	bind := &protectableBind{Bind: peekCountingBind{bindtest.NewChannelBinds()[0], &calls}}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	v4, v6 := 0, 0
	bind.withSocketFDs(func(a, b int) { v4, v6 = a, b })
	if v4 != -1 || v6 != -1 || calls != 0 {
		t.Fatalf("got descriptors %d, %d and %d getter calls after Close; want -1, -1 and none", v4, v6, calls)
	}
}

type acceptResult struct {
	conn net.Conn
	err  error
}

// scriptedListener returns scripted Accept results in order.
type scriptedListener struct {
	net.Listener
	t       *testing.T
	results []acceptResult
	calls   int
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.calls++
	if l.calls > len(l.results) {
		l.t.Error("Accept called after both terminal errors")
		return nil, net.ErrClosed
	}
	r := l.results[l.calls-1]
	return r.conn, r.err
}

func (l *scriptedListener) Close() error { return nil }

// A connection queued between the pinned listener's two terminal errors must
// not end the drain, and after Close it is closed instead of handed off.
func TestServeAfterCloseDrainsBothTerminalErrors(t *testing.T) {
	late, peer := net.Pipe()
	defer peer.Close()
	listener := &scriptedListener{t: t, results: []acceptResult{{err: net.ErrClosed}, {conn: late}, {err: net.ErrClosed}}}
	server := &uapiServer{Listener: listener}
	// net.Pipe rejects deadlines once either end is closed.
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	server.serve(new(sync.WaitGroup), func(net.Conn) { t.Error("handed off a connection after Close") })
	if listener.calls != 3 {
		t.Fatalf("serve called Accept %d times; want 3, through the second terminal error", listener.calls)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("late connection read returned %v, want EOF after serve closed it", err)
	}
}

type closeErrListener struct {
	net.Listener
	err error
}

func (l closeErrListener) Close() error { return l.err }

// Pinned listener Close can lose its cancel pipe to its own inotify worker;
// that race must not be reported as a teardown failure, unlike other errors.
func TestUAPICloseIgnoresPinnedCancelPipeRace(t *testing.T) {
	cancelRace := &os.PathError{Op: "write", Path: "|1", Err: os.ErrClosed}
	if err := (&uapiServer{Listener: closeErrListener{err: cancelRace}}).Close(); err != nil {
		t.Fatalf("cancel-pipe race reported as %v", err)
	}
	other := errors.New("inotify close failed")
	if err := (&uapiServer{Listener: closeErrListener{err: other}}).Close(); !errors.Is(err, other) {
		t.Fatalf("listener close returned %v, want %v", err, other)
	}
}

// A configuration read that waited behind teardown must not report the closed device.
func TestConfigAfterDeviceCloseReportsMissing(t *testing.T) {
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0],
		device.NewLogger(device.LogLevelSilent, ""))
	handle := TunnelHandle{device: dev}
	if _, ok := handle.config(); !ok {
		t.Fatal("live device reported no configuration")
	}
	dev.Close()
	if settings, ok := handle.config(); ok {
		t.Fatalf("closed device returned configuration %q", settings)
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

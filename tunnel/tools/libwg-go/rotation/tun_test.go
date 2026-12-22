/* SPDX-License-Identifier: Apache-2.0 */

// The fake TUN tests idle injection, reply interception, batching and shutdown.
package rotation

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type fakeBatch struct {
	packets [][]byte
	err     error
}
type fakeTUN struct {
	tun.Device
	entered  chan struct{}
	closed   chan struct{}
	incoming chan fakeBatch
	once     sync.Once
	mu       sync.Mutex
	writes   [][]byte
	offset   int
	closes   int
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{entered: make(chan struct{}, 1), closed: make(chan struct{}), incoming: make(chan fakeBatch)}
}
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case f.entered <- struct{}{}:
	default:
	}
	select {
	case b := <-f.incoming:
		for i, p := range b.packets {
			sizes[i] = copy(bufs[i][offset:], p)
		}
		return len(b.packets), b.err
	case <-f.closed:
		return 0, os.ErrClosed
	}
}
func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offset = offset
	for _, b := range bufs {
		f.writes = append(f.writes, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}
func (f *fakeTUN) Close() error {
	f.once.Do(func() { f.mu.Lock(); f.closes++; f.mu.Unlock(); close(f.closed) })
	return nil
}
func (f *fakeTUN) BatchSize() int { return 2 }

var testSource = netip.MustParseAddr("192.0.2.1")
var testTarget = netip.MustParseAddr("198.51.100.1")

func reply(source, target netip.Addr, id uint16, serial uint64) []byte {
	b := make([]byte, 36)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 36)
	b[8] = 64
	b[9] = 1
	s, d := source.As4(), target.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[24:], id)
	binary.BigEndian.PutUint16(b[26:], uint16(serial))
	binary.BigEndian.PutUint64(b[28:], serial)
	setChecksums(b[:20], b[20:])
	return b
}
func emit(t *testing.T, p *ProbeTUN) {
	t.Helper()
	b := [][]byte{make([]byte, 100), make([]byte, 100)}
	sizes := make([]int, 2)
	n, err := p.Read(b, sizes, 4)
	if err != nil || n != 1 {
		t.Fatalf("read: %d %v", n, err)
	}
}

// TestProbeWakesIdleRead protects probe delivery when the underlying TUN is idle.
func TestProbeWakesIdleRead(t *testing.T) {
	raw := newFakeTUN()
	wrapped, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	<-raw.entered
	_, cancel, err := p.Probe(testSource, testTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	bufs := [][]byte{make([]byte, 100), make([]byte, 100)}
	sizes := make([]int, 2)
	n, err := wrapped.Read(bufs, sizes, 4)
	if err != nil || n != 1 {
		t.Fatalf("read: %d %v", n, err)
	}
	if !bytes.Equal(bufs[0][4:4+sizes[0]], echoRequest(testSource, testTarget, 123, 1)) {
		t.Fatal("wrong probe")
	}
}

// TestTUNPreservesMixedWriteBatch protects application packets around a reply.
func TestTUNPreservesMixedWriteBatch(t *testing.T) {
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, func() time.Time { return time.Unix(10, 0) })
	defer p.Close()
	replies, cancel, err := p.Probe(testSource, testTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	emit(t, p)
	first := []byte{7, 8}
	last := []byte{9, 10}
	batch := [][]byte{append([]byte{0, 0}, first...), append([]byte{0, 0}, reply(testTarget, testSource, 123, 1)...), append([]byte{0, 0}, last...)}
	before := append([][]byte(nil), batch...)
	n, err := p.Write(batch, 2)
	if n != 2 || err != nil {
		t.Fatalf("write %d %v", n, err)
	}
	if !reflect.DeepEqual(raw.writes, [][]byte{first, last}) || raw.offset != 2 || !reflect.DeepEqual(before, batch) {
		t.Fatal("batch or offset changed")
	}
	select {
	case got := <-replies:
		if !got.At.Equal(time.Unix(10, 0)) {
			t.Fatal(got)
		}
	default:
		t.Fatal("missing reply")
	}
}

// TestUnmatchedAndRetiredRepliesDoNotCompleteProbe rejects stale and foreign replies.
func TestUnmatchedAndRetiredRepliesDoNotCompleteProbe(t *testing.T) {
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	replies, cancel, err := p.Probe(testSource, testTarget)
	if err != nil {
		t.Fatal(err)
	}
	emit(t, p)
	wrong := [][]byte{reply(netip.MustParseAddr("198.51.100.2"), testSource, 123, 1), reply(testTarget, netip.MustParseAddr("192.0.2.2"), 123, 1), reply(testTarget, testSource, 124, 1), reply(testTarget, testSource, 123, 2), reply(testTarget, testSource, 123, 65537)}
	if _, err = p.Write(wrong, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replies:
		t.Fatal("wrong reply accepted")
	default:
	}
	cancel()
	if _, err = p.Write([][]byte{reply(testTarget, testSource, 123, 1)}, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replies:
		t.Fatal("retired reply accepted")
	default:
	}
	if len(raw.writes) != 6 {
		t.Fatalf("forwarded %d", len(raw.writes))
	}
}

// TestTUNPreservesReadBatchAndClose keeps recoverable data and parks shutdown reads.
func TestTUNPreservesReadBatchAndClose(t *testing.T) {
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, time.Now)
	<-raw.entered
	go func() { raw.incoming <- fakeBatch{[][]byte{{1, 2}, {3, 4, 5}}, tun.ErrTooManySegments} }()
	bufs := [][]byte{make([]byte, 100), make([]byte, 100)}
	sizes := make([]int, 2)
	n, err := p.Read(bufs, sizes, 3)
	if n != 2 || !errors.Is(err, tun.ErrTooManySegments) || !reflect.DeepEqual(sizes, []int{2, 3}) || !bytes.Equal(bufs[0][3:5], []byte{1, 2}) || !bytes.Equal(bufs[1][3:6], []byte{3, 4, 5}) {
		t.Fatalf("batch %d %v %v", n, err, sizes)
	}
	<-raw.entered
	if err = p.StopPump(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := p.Read(bufs, sizes, 3); done <- err }()
	select {
	case <-done:
		t.Fatal("reader returned before close")
	default:
	}
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	if err = p.Close(); err != nil || raw.closes != 1 {
		t.Fatalf("close %d %v", raw.closes, err)
	}
}

// TestDisabledTUNReturnsOriginal ensures ordinary tunnels start no pump.
func TestDisabledTUNReturnsOriginal(t *testing.T) {
	raw := newFakeTUN()
	wrapped, p := WrapTUN(raw, false, 0, time.Now)
	if wrapped != raw || p != nil {
		t.Fatal("disabled wrapper changed TUN")
	}
}

// TestTUNQueuedAndCanceledProbesRejectReplies ensures only emitted probes match.
func TestTUNQueuedAndCanceledProbesRejectReplies(t *testing.T) {
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	replies, cancel, err := p.Probe(testSource, testTarget)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Write([][]byte{reply(testTarget, testSource, 123, 1)}, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replies:
		t.Fatal("unsent probe accepted reply")
	default:
	}
	cancel()
	replies2, cancel2, err := p.Probe(testSource, testTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel2()
	emit(t, p)
	if _, err = p.Write([][]byte{reply(testTarget, testSource, 123, 2)}, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replies2:
	default:
		t.Fatal("replacement probe not emitted")
	}
}

// TestTUNUnexpectedReadErrorPropagates prevents masking spontaneous TUN failures.
func TestTUNUnexpectedReadErrorPropagates(t *testing.T) {
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	<-raw.entered
	failure := errors.New("read failed")
	go func() { raw.incoming <- fakeBatch{err: failure} }()
	_, err := p.Read([][]byte{make([]byte, 100), make([]byte, 100)}, make([]int, 2), 0)
	if !errors.Is(err, failure) {
		t.Fatalf("read error %v", err)
	}
}

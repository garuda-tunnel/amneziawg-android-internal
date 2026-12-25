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
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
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
	f.mu.Lock()
	f.closes++
	f.mu.Unlock()
	f.once.Do(func() { close(f.closed) })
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
	synctest.Test(t, func(t *testing.T) {
		raw := newFakeTUN()
		wrapped, p := WrapTUN(raw, true, 123, time.Now)
		defer p.Close()
		<-raw.entered
		bufs := [][]byte{make([]byte, 100), make([]byte, 100)}
		sizes := make([]int, 2)
		type result struct {
			n   int
			err error
		}
		done := make(chan result, 1)
		go func() { n, err := wrapped.Read(bufs, sizes, 4); done <- result{n, err} }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("idle read returned before probe")
		default:
		}
		_, cancel, err := p.Probe(testSource, testTarget)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		synctest.Wait()
		select {
		case got := <-done:
			if got.err != nil || got.n != 1 {
				t.Fatalf("read: %d %v", got.n, got.err)
			}
		default:
			t.Fatal("probe did not wake blocked read")
		}
		if !bytes.Equal(bufs[0][4:4+sizes[0]], echoRequest(testSource, testTarget, 123, 1)) {
			t.Fatal("wrong probe")
		}
	})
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
	synctest.Test(t, func(t *testing.T) {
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
		synctest.Wait()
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
	})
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

// TestTUNShortBatchRetainsPackets prevents overflow from discarding queued traffic.
func TestTUNShortBatchRetainsPackets(t *testing.T) {
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	<-raw.entered
	go func() { raw.incoming <- fakeBatch{packets: [][]byte{{1, 2}, {3, 4, 5}}} }()
	bufs := [][]byte{make([]byte, 20)}
	sizes := make([]int, 1)
	n, err := p.Read(bufs, sizes, 2)
	if n != 1 || !errors.Is(err, tun.ErrTooManySegments) || sizes[0] != 2 || !bytes.Equal(bufs[0][2:4], []byte{1, 2}) {
		t.Fatalf("first read %d %v %v %v", n, err, sizes, bufs)
	}
	n, err = p.Read(bufs, sizes, 2)
	if n != 1 || err != nil || sizes[0] != 3 || !bytes.Equal(bufs[0][2:5], []byte{3, 4, 5}) {
		t.Fatalf("second read %d %v %v %v", n, err, sizes, bufs)
	}
}

// TestTUNPumpAllocatesWellBelowOnePacketPerRead guards steady-state throughput.
func TestTUNPumpAllocatesWellBelowOnePacketPerRead(t *testing.T) {
	const reads = 1024
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	<-raw.entered // Exclude setup and the pump's first allocation.
	stopFeeding := make(chan struct{})
	defer close(stopFeeding)
	go func() {
		batch := fakeBatch{packets: [][]byte{{1}}}
		for {
			select {
			case raw.incoming <- batch:
			case <-stopFeeding:
				return
			}
		}
	}()
	bufs := [][]byte{make([]byte, 100), make([]byte, 100)}
	sizes := make([]int, len(bufs))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range reads {
		if n, err := p.Read(bufs, sizes, 0); n != 1 || err != nil || bufs[0][0] != 1 {
			t.Fatalf("read = %d, %v, data %x", n, err, bufs[0][0])
		}
	}
	runtime.ReadMemStats(&after)
	if avg := (after.TotalAlloc - before.TotalAlloc) / reads; avg >= device.MaxMessageSize/4 {
		t.Fatalf("allocated %d bytes/read; want < %d", avg, device.MaxMessageSize/4)
	}
}

// TestTUNFairWhenBothSourcesReady bounds consecutive deliveries to one source.
func TestTUNFairWhenBothSourcesReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw := newFakeTUN()
		_, p := WrapTUN(raw, true, 123, time.Now)
		defer p.Close()
		_, cancel, err := p.Probe(testSource, testTarget)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		emit(t, p)
		for i := 1; i <= 20; i++ {
			target := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
			_, cancel, err := p.Probe(testSource, target)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			go func() { raw.incoming <- fakeBatch{packets: [][]byte{{0x42}}} }()
			synctest.Wait()
			bufs := [][]byte{make([]byte, 100), make([]byte, 100)}
			sizes := make([]int, 2)
			n, err := p.Read(bufs, sizes, 0)
			if n != 1 || err != nil || bufs[0][0] != 0x42 {
				t.Fatalf("raw source not served in next read: %d %v %x", n, err, bufs[0][0])
			}
			n, err = p.Read(bufs, sizes, 0)
			if n != 1 || err != nil || bufs[0][0] != 0x45 {
				t.Fatalf("probe not served after raw: %d %v %x", n, err, bufs[0][0])
			}
		}
	})
}

// TestTUNFairProbeAfterRaw prevents sustained raw traffic from delaying probes.
func TestTUNFairProbeAfterRaw(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw := newFakeTUN()
		_, p := WrapTUN(raw, true, 123, time.Now)
		defer p.Close()
		go func() { raw.incoming <- fakeBatch{packets: [][]byte{{0x42}}} }()
		bufs := [][]byte{make([]byte, 100), make([]byte, 100)}
		sizes := make([]int, 2)
		if n, err := p.Read(bufs, sizes, 0); n != 1 || err != nil {
			t.Fatalf("initial raw read: %d %v", n, err)
		}
		for i := 1; i <= 20; i++ {
			target := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
			_, cancel, err := p.Probe(testSource, target)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			go func() { raw.incoming <- fakeBatch{packets: [][]byte{{0x42}}} }()
			synctest.Wait()
			n, err := p.Read(bufs, sizes, 0)
			if n != 1 || err != nil || bufs[0][0] != 0x45 {
				t.Fatalf("probe not served in next read: %d %v %x", n, err, bufs[0][0])
			}
			n, err = p.Read(bufs, sizes, 0)
			if n != 1 || err != nil || bufs[0][0] != 0x42 {
				t.Fatalf("raw not served after probe: %d %v %x", n, err, bufs[0][0])
			}
		}
	})
}

// TestTUNCanceledWakeYieldsPendingRaw guards against cancellation starving a raw tail.
func TestTUNCanceledWakeYieldsPendingRaw(t *testing.T) {
	raw := newFakeTUN()
	_, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	go func() { raw.incoming <- fakeBatch{packets: [][]byte{{1}, {2}}} }()
	bufs := [][]byte{make([]byte, 100)}
	sizes := make([]int, 1)
	n, err := p.Read(bufs, sizes, 0)
	if n != 1 || !errors.Is(err, tun.ErrTooManySegments) || bufs[0][0] != 1 {
		t.Fatalf("first raw packet: %d %v %x", n, err, bufs[0][0])
	}
	_, cancel, err := p.Probe(testSource, testTarget)
	if err != nil {
		t.Fatal(err)
	}
	<-p.wake // The reader claimed the wake just before the ticket was cancelled.
	cancel()
	if _, emitted, err := p.readProbe(bufs[0]); emitted || err != nil {
		t.Fatalf("cancelled wake emitted a probe: %t %v", emitted, err)
	}
	// A new wake is now ready, but the cancelled turn must yield to the raw tail.
	_, cancelNext, err := p.Probe(testSource, testTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelNext()
	n, err = p.Read(bufs, sizes, 0)
	if n != 1 || err != nil || bufs[0][0] != 2 {
		t.Fatalf("pending raw packet lost its turn: %d %v %x", n, err, bufs[0][0])
	}
}

// sliceTUN records the batch slice it receives, to check pass-through.
type sliceTUN struct {
	*fakeTUN
	got [][]byte
}

func (s *sliceTUN) Write(bufs [][]byte, offset int) (int, error) {
	s.got = bufs
	return len(bufs), nil
}

// TestTUNPassesBatchWithoutReplyUntouched keeps ordinary traffic off the probe
// lock: a batch that cannot hold an outstanding reply reaches the device as
// the caller's slice, even while a prober holds the lock. A reply-shaped
// packet that matches no ticket is forwarded the same way.
func TestTUNPassesBatchWithoutReplyUntouched(t *testing.T) {
	raw := &sliceTUN{fakeTUN: newFakeTUN()}
	_, p := WrapTUN(raw, true, 123, time.Now)
	defer p.Close()
	ordinary := [][]byte{{0x45, 0, 0, 20}, reply(testTarget, testSource, 124, 1)}
	p.mu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := p.Write(ordinary, 0)
		done <- err
	}()
	select {
	case err := <-done:
		p.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		p.mu.Unlock()
		t.Fatal("a batch without a possible reply waited for the probe lock")
	}
	unmatched := append(ordinary, reply(testTarget, testSource, 123, 1))
	for _, batch := range [][][]byte{ordinary, unmatched} {
		raw.got = nil
		if n, err := p.Write(batch, 0); n != len(batch) || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
		if len(raw.got) != len(batch) || &raw.got[0] != &batch[0] {
			t.Fatalf("device got a rebuilt batch of %d packets; want the caller's %d", len(raw.got), len(batch))
		}
	}
}

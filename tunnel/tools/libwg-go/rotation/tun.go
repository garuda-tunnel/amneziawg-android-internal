/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// ProbeReply records the reception time of a matching probe reply.
type ProbeReply struct{ At time.Time }

// ProbeFunc starts a probe; its cancel function is safe to call concurrently and repeatedly.
type ProbeFunc func(source, target netip.Addr) (replies <-chan ProbeReply, cancel func(), err error)

type probeTicket struct {
	source, target netip.Addr
	serial         uint64
	sent           bool
	replies        chan ProbeReply
}
type tunBatch struct {
	bufs  [][]byte
	sizes []int
	n     int
	err   error
	done  chan struct{}
}

// ProbeTUN multiplexes probes with TUN traffic. Its methods are safe for concurrent use.
// StopPump must precede device shutdown; Close completes shutdown and releases readers.
type ProbeTUN struct {
	tun.Device
	id          uint16
	now         func() time.Time
	mu          sync.Mutex
	tickets     map[netip.Addr]*probeTicket
	queue       []*probeTicket
	serial      uint64
	stopping    bool
	wake        chan struct{}
	stop        chan struct{}
	closed      chan struct{}
	batches     chan tunBatch
	pumpDone    chan struct{}
	stopOnce    sync.Once
	closeOnce   sync.Once
	stopErr     error
	pending     *tunBatch
	next        int
	preferProbe bool
}

// WrapTUN returns inner unchanged when disabled; otherwise it starts a read pump.
// The returned ProbeTUN owns inner and must be closed after stopping its pump.
func WrapTUN(inner tun.Device, enabled bool, id uint16, now func() time.Time) (tun.Device, *ProbeTUN) {
	if !enabled {
		return inner, nil
	}
	p := &ProbeTUN{Device: inner, id: id, now: now, tickets: make(map[netip.Addr]*probeTicket), wake: make(chan struct{}, 1), stop: make(chan struct{}), closed: make(chan struct{}), batches: make(chan tunBatch), pumpDone: make(chan struct{})}
	go p.pump()
	return p, p
}

func (p *ProbeTUN) pump() {
	defer close(p.pumpDone)
	b := tunBatch{bufs: make([][]byte, p.BatchSize()), sizes: make([]int, p.BatchSize())}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, device.MaxMessageSize)
	}
	for {
		b.done = make(chan struct{})
		b.n, b.err = p.Device.Read(b.bufs, b.sizes, 0)
		select {
		case p.batches <- b:
		case <-p.stop:
			return
		}
		select {
		case <-b.done:
		case <-p.stop:
			return
		}
		if b.err != nil && !errors.Is(b.err, tun.ErrTooManySegments) {
			return
		}
	}
}

// Probe registers one IPv4 probe per target. The buffered reply is sent at most once;
// cancel retires it even if not yet emitted. Calls are safe concurrently with shutdown.
func (p *ProbeTUN) Probe(source, target netip.Addr) (<-chan ProbeReply, func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopping {
		return nil, nil, os.ErrClosed
	}
	if !source.Is4() || !target.Is4() {
		return nil, nil, errors.New("probe addresses must be IPv4")
	}
	if _, ok := p.tickets[target]; ok {
		return nil, nil, errors.New("probe already outstanding for target")
	}
	if p.serial == ^uint64(0) {
		return nil, nil, errors.New("probe serial exhausted")
	}
	p.serial++
	ticket := &probeTicket{source: source, target: target, serial: p.serial, replies: make(chan ProbeReply, 1)}
	p.tickets[target] = ticket
	p.queue = append(p.queue, ticket)
	select {
	case p.wake <- struct{}{}:
	default:
	}
	cancel := func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.tickets[target] == ticket {
			delete(p.tickets, target)
		}
		for i, q := range p.queue {
			if q == ticket {
				p.queue = append(p.queue[:i], p.queue[i+1:]...)
				break
			}
		}
	}
	return ticket.replies, cancel, nil
}

// Read returns an injected probe or an owned batch from the underlying TUN.
// During StopPump it blocks until Close; only one device-facing reader is supported.
func (p *ProbeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, tun.ErrTooManySegments
	}
	for {
		p.mu.Lock()
		stopped := p.stopping
		p.mu.Unlock()
		if stopped {
			<-p.closed
			return 0, os.ErrClosed
		}
		probe := false
		if p.preferProbe {
			select {
			case <-p.wake:
				probe = true
			default:
			}
		}
		if !probe && p.pending == nil && !p.preferProbe {
			select {
			case b := <-p.batches:
				p.pending = &b
			default:
			}
		}
		if !probe && p.pending == nil {
			select {
			case <-p.stop:
				<-p.closed
				return 0, os.ErrClosed
			case b := <-p.batches:
				p.pending = &b
			case <-p.wake:
				probe = true
			}
		}
		if probe && !p.preferProbe && p.pending == nil {
			select {
			case b := <-p.batches:
				p.pending = &b
				select {
				case p.wake <- struct{}{}:
				default:
				}
				probe = false
			default:
			}
		} else if !probe && p.preferProbe {
			select {
			case <-p.wake:
				probe = true
			default:
			}
		}
		p.mu.Lock()
		stopped = p.stopping
		p.mu.Unlock()
		if stopped {
			<-p.closed
			return 0, os.ErrClosed
		}
		if probe {
			size, emitted, err := p.readProbe(bufs[0][offset:])
			if err != nil {
				return 0, err
			}
			if !emitted {
				continue
			}
			sizes[0] = size
			return 1, nil
		}
		b := p.pending
		count := min(b.n-p.next, len(bufs), len(sizes))
		for i := 0; i < count; i++ {
			sizes[i] = copy(bufs[i][offset:], b.bufs[p.next+i][:b.sizes[p.next+i]])
		}
		p.next += count
		p.preferProbe = true
		if p.next < b.n {
			return count, tun.ErrTooManySegments
		}
		p.pending = nil
		p.next = 0
		close(b.done)
		return count, b.err
	}
}

// readProbe consumes a claimed wake's turn, even if cancellation removed its packet.
func (p *ProbeTUN) readProbe(buf []byte) (int, bool, error) {
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		<-p.closed
		return 0, false, os.ErrClosed
	}
	defer p.mu.Unlock()
	p.preferProbe = false
	if len(p.queue) == 0 {
		return 0, false, nil
	}
	ticket := p.queue[0]
	p.queue = p.queue[1:]
	ticket.sent = true
	if len(p.queue) > 0 {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
	return copy(buf, echoRequest(ticket.source, ticket.target, p.id, ticket.serial)), true, nil
}

// Write removes current emitted probe replies and forwards other packets in order.
// A batch without such a reply reaches the device as the caller's slice.
// It is safe to call concurrently with Probe, cancellation, and shutdown.
func (p *ProbeTUN) Write(bufs [][]byte, offset int) (int, error) {
	var kept [][]byte // nil until a reply is consumed
	for i, buf := range bufs {
		switch {
		case p.consumeReply(buf[offset:]):
			if kept == nil {
				kept = append(make([][]byte, 0, len(bufs)), bufs[:i]...)
			}
		case kept != nil:
			kept = append(kept, buf)
		}
	}
	if kept == nil {
		kept = bufs
	}
	if len(kept) == 0 {
		return 0, nil
	}
	return p.Device.Write(kept, offset)
}

// consumeReply delivers packet if it answers an emitted probe that is still
// outstanding. Only a parsed echo reply with this session's identifier takes
// the probe lock.
func (p *ProbeTUN) consumeReply(packet []byte) bool {
	source, dest, id, serial, ok := parseEchoReply(packet)
	if !ok || id != p.id {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ticket := p.tickets[source]
	if ticket == nil || !ticket.sent || ticket.source != dest || ticket.serial != serial {
		return false
	}
	delete(p.tickets, source)
	ticket.replies <- ProbeReply{At: p.now()}
	return true
}

// StopPump quiesces the reader, closes the underlying TUN once and joins the pump.
// It is idempotent and safe to call concurrently; Read remains parked until Close.
func (p *ProbeTUN) StopPump() error {
	p.stopOnce.Do(func() {
		p.mu.Lock()
		p.stopping = true
		close(p.stop)
		p.mu.Unlock()
		p.stopErr = p.Device.Close()
		<-p.pumpDone
	})
	return p.stopErr
}

// Close stops the pump and releases parked readers. It is concurrent-safe and idempotent.
func (p *ProbeTUN) Close() error {
	err := p.StopPump()
	p.closeOnce.Do(func() { close(p.closed) })
	return err
}

/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	healthyInterval = 30 * time.Second
	probeTimeout    = 5 * time.Second
	trialTimeout    = 10 * time.Second
	maxMisses       = 3
	initialBackoff  = 5 * time.Second
	maxBackoff      = 60 * time.Second
)

type rotationPeer struct {
	session *Session
	key     string
	target  netip.Addr
	resolve bool
	reset   chan struct{}

	// The worker owns its scan and applied endpoint. Candidate lists shared
	// with request methods are immutable once committed under requestMu.
	applied          netip.AddrPort
	backoff          time.Duration
	failureReason    string
	warnedProbeStart bool
	requestMu        sync.Mutex
	candidates       []netip.AddrPort
	pending          *peerResolution
}

func (p *rotationPeer) run() {
	s := p.session
	interrupted := false
	p.failureReason = "probe failure"
	for !s.stopped() {
		candidates, retryApplied := p.nextScan(interrupted)
		// Every early continue is due to a reset or stop.
		interrupted = true
		start, count := 0, len(candidates)
		if retryApplied {
			if !p.probeAddress() {
				continue
			}
			p.failureReason = "probe failure"
			if i := slices.Index(candidates, p.applied); i >= 0 {
				start, count = i+1, count-1
			}
		}
		if !p.scan(candidates, start, count) || !p.ready() {
			continue
		}
		if s.log.Warnf != nil {
			s.log.Warnf("rotation peer %s failed a full candidate round", p.key)
		}
		if p.resolve && !p.awaitResolution() {
			continue
		}
		p.backoff = min(maxBackoff, max(initialBackoff, 2*p.backoff))
		interrupted = !p.waitUntil(s.clock.Now().Add(p.backoff))
	}
}

func (p *rotationPeer) nextScan(interrupted bool) ([]netip.AddrPort, bool) {
	p.requestMu.Lock()
	defer p.requestMu.Unlock()
	select {
	case <-p.reset:
		interrupted = true
	default:
	}
	return p.candidates, interrupted
}

func (p *rotationPeer) ready() bool {
	return !p.session.stopped() && len(p.reset) == 0
}

func (p *rotationPeer) scan(candidates []netip.AddrPort, start, count int) bool {
	s := p.session
	for step := range count {
		if !p.ready() {
			return false
		}
		candidate := candidates[(start+step)%len(candidates)]
		if candidate != p.applied {
			if err := s.apply(p.key, candidate); err != nil {
				if s.log.Warnf != nil {
					s.log.Warnf("rotation peer %s update to %v failed: %v", p.key, candidate, err)
				}
				p.failureReason = "update failure"
				continue
			}
			if s.log.Infof != nil {
				s.log.Infof("rotation peer %s switched from %v to %v: %s", p.key, p.applied, candidate, p.failureReason)
			}
			p.applied = candidate
			p.warnedProbeStart = false
		}
		if !p.probeAddress() {
			return false
		}
		p.failureReason = "probe failure"
	}
	return true
}

// The first trial probe has a 10s deadline followed by 5s confirmations.
// A success returns to the healthy schedule; a miss starts confirmation without an idle gap.
// The return value is true after three misses and false after a reset or stop.
func (p *rotationPeer) probeAddress() bool {
	s := p.session
	timeout := trialTimeout
	for misses := 0; misses < maxMisses; {
		if !p.ready() {
			return false
		}
		sent := s.clock.Now()
		outcome := p.probeOnce(sent.Add(timeout))
		if outcome == probeInterrupted || !p.ready() {
			return false
		}
		timeout = probeTimeout
		if outcome == probeMissed {
			misses++
			continue
		}
		misses = 0
		p.backoff = 0
		if !p.waitUntil(sent.Add(healthyInterval)) {
			return false
		}
	}
	return true
}

func (p *rotationPeer) waitUntil(deadline time.Time) bool {
	s := p.session
	timer := s.clock.NewTimer(deadline.Sub(s.clock.Now()))
	defer timer.Stop()
	select {
	case <-s.stop:
	case <-p.reset:
	case <-timer.C():
		return p.ready()
	}
	return false
}

type probeOutcome uint8

const (
	probeMissed probeOutcome = iota
	probeReplied
	probeInterrupted
)

func (p *rotationPeer) probeOnce(deadline time.Time) probeOutcome {
	s := p.session
	replies, cancel, err := s.probe(s.source, p.target)
	if err != nil {
		// Keep the normal miss deadline for a local start error, but warn
		// only once while this endpoint stays applied.
		if !p.warnedProbeStart && s.log.Warnf != nil {
			s.log.Warnf("rotation peer %s could not start probe via %v: %v", p.key, p.applied, err)
			p.warnedProbeStart = true
		}
		replies = nil
	}
	timer := s.clock.NewTimer(deadline.Sub(s.clock.Now()))
	defer timer.Stop()
	var reply ProbeReply
	var ok, expired, interrupted bool
	select {
	case <-s.stop:
		interrupted = true
	case <-p.reset:
		interrupted = true
	case reply, ok = <-replies:
	case <-timer.C():
		expired = true
	}
	if cancel != nil {
		cancel()
	}
	if interrupted {
		return probeInterrupted
	}
	if expired {
		// Retire before draining: the TUN serializes retirement with delivery.
		// A reply stamped before the deadline wins even if the timer became ready first.
		select {
		case reply, ok = <-replies:
		default:
		}
	}
	if ok && reply.At.Before(deadline) {
		return probeReplied
	}
	return probeMissed
}

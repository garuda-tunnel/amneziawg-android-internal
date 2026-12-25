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

// roundStart says which endpoint a candidate round probes first.
type roundStart uint8

const (
	// startAtFirst probes the candidates in list order from the first.
	startAtFirst roundStart = iota
	// retryApplied probes the applied endpoint first, then the candidates
	// after it: a reset or stop interrupted probing before a verdict on it.
	retryApplied
)

// scanEnd says why probing stopped.
type scanEnd uint8

const (
	// scanFailed: every probed address missed three consecutive probes.
	scanFailed scanEnd = iota
	// scanInterrupted: a reset or stop ended probing before a verdict.
	scanInterrupted
)

func (p *rotationPeer) run() {
	start := startAtFirst
	p.failureReason = "probe failure"
	for !p.session.stopped() {
		candidates, roundStart := p.nextScan(start)
		start = p.round(candidates, roundStart)
	}
}

// nextScan returns the committed candidates and turns a pending reset into a
// retry of the applied endpoint.
func (p *rotationPeer) nextScan(start roundStart) ([]netip.AddrPort, roundStart) {
	p.requestMu.Lock()
	defer p.requestMu.Unlock()
	select {
	case <-p.reset:
		start = retryApplied
	default:
	}
	return p.candidates, start
}

// round probes candidates as start says and returns where the next round
// starts. Only a round that failed every candidate and then waited out its
// backoff starts the next one at the first candidate.
func (p *rotationPeer) round(candidates []netip.AddrPort, start roundStart) roundStart {
	s := p.session
	first, count := 0, len(candidates)
	if start == retryApplied {
		if p.probeAddress() == scanInterrupted {
			return retryApplied
		}
		p.failureReason = "probe failure"
		if i := slices.Index(candidates, p.applied); i >= 0 {
			first, count = i+1, count-1
		}
	}
	if p.scan(candidates, first, count) == scanInterrupted || !p.ready() {
		return retryApplied
	}
	if s.log.Warnf != nil {
		s.log.Warnf("rotation peer %s failed a full candidate round", p.key)
	}
	if p.resolve && !p.awaitResolution() {
		return retryApplied
	}
	p.backoff = min(maxBackoff, max(initialBackoff, 2*p.backoff))
	if !p.waitUntil(s.clock.Now().Add(p.backoff)) {
		return retryApplied
	}
	return startAtFirst
}

func (p *rotationPeer) ready() bool {
	return !p.session.stopped() && len(p.reset) == 0
}

func (p *rotationPeer) scan(candidates []netip.AddrPort, start, count int) scanEnd {
	s := p.session
	for step := range count {
		if !p.ready() {
			return scanInterrupted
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
		if p.probeAddress() == scanInterrupted {
			return scanInterrupted
		}
		p.failureReason = "probe failure"
	}
	return scanFailed
}

// The first trial probe has a 10s deadline followed by 5s confirmations.
// A success returns to the healthy schedule; a miss starts confirmation without an idle gap.
// It returns scanFailed after three consecutive misses.
func (p *rotationPeer) probeAddress() scanEnd {
	s := p.session
	timeout := trialTimeout
	for misses := 0; misses < maxMisses; {
		if !p.ready() {
			return scanInterrupted
		}
		sent := s.clock.Now()
		outcome := p.probeOnce(sent.Add(timeout))
		if outcome == probeInterrupted || !p.ready() {
			return scanInterrupted
		}
		timeout = probeTimeout
		if outcome == probeMissed {
			misses++
			continue
		}
		misses = 0
		p.backoff = 0
		if !p.waitUntil(sent.Add(healthyInterval)) {
			return scanInterrupted
		}
	}
	return scanFailed
}

// waitUntil reports whether deadline passed without a reset or stop.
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

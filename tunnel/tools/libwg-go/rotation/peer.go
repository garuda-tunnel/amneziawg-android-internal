/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"encoding/base64"
	"encoding/hex"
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

// logPrefix opens every rotation line, in the device's own "peer(…) - …" style,
// so a peer's rotation and device lines sort together under one log tag.
const logPrefix = "%s - Rotation: "

// peerName returns the identity the device prints for a public key:
// peer(XXXX…YYYY), base64 characters 0:4 and 39:43 of the 32 key bytes.
// Anything but 32 bytes of hex is returned unchanged, since the device
// has no peer to name for it.
func peerName(publicKeyHex string) string {
	key, err := hex.DecodeString(publicKeyHex)
	if err != nil || len(key) != 32 {
		return publicKeyHex
	}
	b64 := base64.StdEncoding.EncodeToString(key)
	return "peer(" + b64[0:4] + "…" + b64[39:43] + ")"
}

type rotationPeer struct {
	session *Session
	key     string
	// name is the log identity of key, as the device prints it.
	name    string
	target  netip.Addr
	resolve bool
	reset   chan struct{}

	// The worker owns its scan, applied endpoint and candidate list: a list
	// is immutable once committed, so the worker reads it without a lock.
	applied          netip.AddrPort
	backoff          time.Duration
	failedRounds     int
	failureReason    switchReason
	warnedProbeStart bool
	// requestMu guards the fields below, the per-peer state shared with the
	// request methods PollResolutionRequests, SubmitResolution, Reset,
	// CandidateStatus and PollProbePasses. None of them waits on peer I/O,
	// so the lock is held only to copy or write these fields, never across
	// apply, a probe or a handshake read.
	requestMu   sync.Mutex
	candidates  []netip.AddrPort
	pending     *peerResolution
	marks       map[netip.AddrPort]CandidateState
	lastPassed  netip.AddrPort
	passPending bool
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

// switchReason says why one address was left for the next.
type switchReason uint8

const (
	// reasonNoHandshake: the peer completed no handshake on this address
	// since its trial began. The zero value: any handshake time that is not
	// after the trial start, including none at all, reads as this.
	reasonNoHandshake switchReason = iota
	// reasonHandshakeMissed: a handshake completed on this address since its
	// trial began, so the path carried WireGuard.
	reasonHandshakeMissed
	// reasonUpdateFailed: the endpoint update failed, so it was never probed.
	reasonUpdateFailed
	// reasonUnreadable: the handshake time could not be read, so the two
	// probe cases cannot be told apart.
	reasonUnreadable
)

func (r switchReason) String() string {
	switch r {
	case reasonHandshakeMissed:
		return "handshake completed but probes missed"
	case reasonUpdateFailed:
		return "endpoint update failed"
	case reasonUnreadable:
		return "probes missed, handshake time unreadable"
	}
	return "no handshake since the trial began"
}

func (p *rotationPeer) run() {
	start := startAtFirst
	for !p.session.stopped() {
		candidates, next := p.nextScan(start)
		start = p.round(candidates, next)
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
	p.clearMarks()
	first, count := 0, len(candidates)
	if start == retryApplied {
		if p.probeAddress() == scanInterrupted {
			return retryApplied
		}
		if i := slices.Index(candidates, p.applied); i >= 0 {
			first, count = i+1, count-1
		}
	}
	if p.scan(candidates, first, count) == scanInterrupted || !p.ready() {
		return retryApplied
	}
	p.failedRounds++
	next := min(maxBackoff, max(initialBackoff, 2*p.backoff))
	if s.log.Warnf != nil {
		s.log.Warnf(logPrefix+"candidate round %d failed; backoff %v before the next round", p.name, p.failedRounds, next)
	}
	if p.resolve && !p.awaitResolution() {
		return retryApplied
	}
	p.backoff = next
	if !p.waitUntil(s.clock.Now().Add(p.backoff)) {
		return retryApplied
	}
	return startAtFirst
}

func (p *rotationPeer) ready() bool {
	return !p.session.stopped() && len(p.reset) == 0
}

// clearMarks forgets the previous round's verdicts. round calls it first,
// before any apply or probe, so an update failure in the new round gets its
// own DEAD. It never runs on list arrival: a resolution during backoff must
// leave the failed round's verdicts visible.
func (p *rotationPeer) clearMarks() {
	p.requestMu.Lock()
	clear(p.marks)
	p.requestMu.Unlock()
}

// mark records a verdict-bearing state for address: Trying, Active or Dead.
// Only a new round forgets marks; none is ever written back to Untried.
// Start allocates the map, so it is never nil here.
func (p *rotationPeer) mark(address netip.AddrPort, state CandidateState) {
	p.requestMu.Lock()
	p.marks[address] = state
	p.requestMu.Unlock()
}

// recordPass notes a replied probe on address and raises the pass flag when
// the address changed since the peer's last pass, so an unclaimed pass on the
// same address stays one event however many healthy probes follow it.
func (p *rotationPeer) recordPass(address netip.AddrPort) {
	p.requestMu.Lock()
	if address != p.lastPassed {
		p.lastPassed = address
		p.passPending = true
	}
	p.requestMu.Unlock()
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
					s.log.Warnf(logPrefix+"update to %v failed: %v", p.name, candidate, err)
				}
				p.failureReason = reasonUpdateFailed
				p.mark(candidate, Dead)
				continue
			}
			if s.log.Infof != nil {
				s.log.Infof(logPrefix+"switched from %v to %v: %s", p.name, p.applied, candidate, p.failureReason)
			}
			p.applied = candidate
			p.warnedProbeStart = false
		}
		if p.probeAddress() == scanInterrupted {
			return scanInterrupted
		}
	}
	return scanFailed
}

// The first trial probe has a 10s deadline followed by 5s confirmations.
// A success returns to the healthy schedule; a miss starts confirmation
// without an idle gap. It returns scanFailed after three consecutive misses
// and records why in failureReason, from one read of the handshake time: a
// handshake completed on this address since its trial began means the path
// carried WireGuard. The address is Trying for the trial, Active on a reply,
// Trying again on a miss, and Dead at the verdict.
func (p *rotationPeer) probeAddress() scanEnd {
	s := p.session
	applied := p.applied
	p.mark(applied, Trying)
	trialStart := s.clock.Now()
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
			p.mark(applied, Trying)
			continue
		}
		misses = 0
		p.backoff = 0
		p.failedRounds = 0
		p.mark(applied, Active)
		p.recordPass(applied)
		if !p.waitUntil(sent.Add(healthyInterval)) {
			return scanInterrupted
		}
	}
	p.mark(applied, Dead)
	p.failureReason = reasonNoHandshake
	if t, err := s.handshake(p.key); err != nil {
		p.failureReason = reasonUnreadable
	} else if t.After(trialStart) {
		p.failureReason = reasonHandshakeMissed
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
			s.log.Warnf(logPrefix+"could not start probe via %v: %v", p.name, p.applied, err)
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

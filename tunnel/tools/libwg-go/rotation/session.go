/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// MaxCandidates is the maximum number of IPv4 endpoints in one scan.
const MaxCandidates = 16

// ApplyEndpoint changes only the named peer's endpoint. On error the prior
// endpoint must remain applied. Calls for different peers may run concurrently.
type ApplyEndpoint func(publicKeyHex string, endpoint netip.AddrPort) error

// HandshakeTime reports when the device last completed a handshake with the
// peer. A zero time.Time means no handshake yet. Calls for different peers may
// run concurrently. Returned times must use the session Clock's time base, the
// same requirement ProbeReply timestamps have, since the worker compares them
// with the trial start. The device's stamp has no monotonic reading, so in
// production that comparison uses the wall clock.
type HandshakeTime func(publicKeyHex string) (time.Time, error)

// PeerConfig describes one rotating peer. The first candidate must already be
// applied. Start snapshots Candidates; callers may reuse the slice after Start.
type PeerConfig struct {
	PublicKeyHex string
	Target       netip.Addr
	Candidates   []netip.AddrPort
	Resolve      bool
}

// ResolveRequest identifies one attempt to refresh a peer's candidates. The
// token is single-use and expires 8 seconds after the request is issued.
type ResolveRequest struct {
	PublicKeyHex string
	ID           int64
}

// CandidateState is what the rotation engine has established about one
// candidate address of a rotating peer.
type CandidateState uint8

const (
	// Untried: no trial has verdicted on the address, which includes an
	// address a fresh resolution list added. The zero value: a missing mark.
	Untried CandidateState = iota
	// Trying: the address is on trial and has no verdict yet.
	Trying
	// Active: a probe on the address was replied to.
	Active
	// Dead: a trial on the address failed, or its endpoint update did.
	Dead
)

// String returns the state's lower-case marker text.
func (s CandidateState) String() string {
	switch s {
	case Trying:
		return "trying"
	case Active:
		return "active"
	case Dead:
		return "dead"
	}
	return "untried"
}

// CandidateStatus is one committed candidate with its state, in list order.
type CandidateStatus struct {
	Endpoint netip.AddrPort
	State    CandidateState
}

// ProbePass reports that a probe on Endpoint was replied to, for a peer whose
// last pass, if any, was on a different address. It is the offer to store
// Endpoint as the peer's last-good address.
type ProbePass struct {
	PublicKeyHex string
	Endpoint     netip.AddrPort
}

// Clock supplies the session's time base and must support concurrent use.
// ProbeReply timestamps must use the same time base.
type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}

// Timer fires once after its duration. Its owning worker stops it on exit
// from the wait, whether or not the timer fired.
type Timer interface {
	C() <-chan time.Time
	Stop()
}

// SystemClock uses real time and is safe to share between sessions.
type SystemClock struct{}

// Now returns the current time, including the monotonic clock reading.
func (SystemClock) Now() time.Time { return time.Now() }

// NewTimer returns a single-use timer owned by the caller.
func (SystemClock) NewTimer(d time.Duration) Timer { return systemTimer{time.NewTimer(d)} }

type systemTimer struct{ timer *time.Timer }

func (t systemTimer) C() <-chan time.Time { return t.timer.C }
func (t systemTimer) Stop()               { t.timer.Stop() }

// Log reports switches and failures. Either callback may be nil; non-nil
// callbacks may run concurrently and must not wait on session shutdown.
type Log struct{ Infof, Warnf func(string, ...any) }

// Session owns the workers for one tunnel. Its methods are safe for concurrent use.
type Session struct {
	clock     Clock
	source    netip.Addr
	probe     ProbeFunc
	apply     ApplyEndpoint
	handshake HandshakeTime
	log       Log
	peers     map[string]*rotationPeer
	stop      chan struct{}
	stopOnce  sync.Once
	workers   sync.WaitGroup
}

// Start validates the configuration and starts one worker per peer. Probe,
// apply and handshake must support concurrent calls across peers. The caller
// must stop the returned session before shutting down the underlying TUN or
// device. On error, no worker is started.
func Start(clock Clock, source netip.Addr, peers []PeerConfig, probe ProbeFunc, apply ApplyEndpoint, handshake HandshakeTime, log Log) (*Session, error) {
	if clock == nil || probe == nil || apply == nil || handshake == nil || !source.Is4() {
		return nil, errors.New("rotation requires a clock, IPv4 source, probe, endpoint updater and handshake reader")
	}
	s := &Session{
		clock: clock, source: source,
		probe: probe, apply: apply, handshake: handshake, log: log, stop: make(chan struct{}),
		peers: make(map[string]*rotationPeer, len(peers)),
	}
	targets := make(map[netip.Addr]bool, len(peers))
	for _, p := range peers {
		if p.PublicKeyHex == "" || s.peers[p.PublicKeyHex] != nil || !p.Target.Is4() || targets[p.Target] {
			return nil, fmt.Errorf("invalid or duplicate rotation peer or target: %q, %v", p.PublicKeyHex, p.Target)
		}
		if len(p.Candidates) == 0 || !p.Candidates[0].Addr().Is4() {
			return nil, fmt.Errorf("rotation peer %q requires an applied IPv4 candidate", p.PublicKeyHex)
		}
		targets[p.Target] = true
		s.peers[p.PublicKeyHex] = &rotationPeer{
			session: s, key: p.PublicKeyHex, name: peerName(p.PublicKeyHex), target: p.Target, resolve: p.Resolve,
			applied: p.Candidates[0], candidates: copyCandidates(p.Candidates), reset: make(chan struct{}, 1),
			// The applied endpoint is on trial from the first probe, so no
			// previous session's verdict can leak into this one.
			marks: map[netip.AddrPort]CandidateState{p.Candidates[0]: Trying},
		}
	}
	for _, p := range s.peers {
		s.workers.Go(p.run)
	}
	return s, nil
}

// PollResolutionRequests claims and returns the live, unclaimed requests.
// Concurrent polls cannot claim the same request. It never waits on peer I/O.
func (s *Session) PollResolutionRequests() []ResolveRequest {
	var requests []ResolveRequest
	for _, p := range s.peers {
		p.requestMu.Lock()
		r := p.pending
		if r != nil && !r.claimed && !s.stopped() && s.clock.Now().Before(r.deadline) {
			r.claimed = true
			requests = append(requests, r.request)
		}
		p.requestMu.Unlock()
	}
	return requests
}

// SubmitResolution acknowledges a matching live request only once and commits
// a private copy of up to MaxCandidates unique IPv4 endpoints, in input order.
// An empty result keeps the existing list. It never waits on peer I/O.
func (s *Session) SubmitResolution(request ResolveRequest, addresses []netip.AddrPort) bool {
	p := s.peers[request.PublicKeyHex]
	if p == nil || s.stopped() {
		return false
	}
	candidates := copyCandidates(addresses)
	p.requestMu.Lock()
	defer p.requestMu.Unlock()
	r := p.pending
	if r == nil || r.request != request || s.stopped() || !s.clock.Now().Before(r.deadline) {
		return false
	}
	if len(candidates) != 0 {
		p.candidates = candidates
	}
	p.pending = nil
	close(r.done)
	return true
}

// CandidateStatus returns, per peer key, the committed candidates in order
// with their states. A candidate with no mark is Untried. It never waits on
// peer I/O: requestMu is held only to copy the list and look up each mark.
func (s *Session) CandidateStatus() map[string][]CandidateStatus {
	status := make(map[string][]CandidateStatus, len(s.peers))
	for key, p := range s.peers {
		p.requestMu.Lock()
		candidates := make([]CandidateStatus, 0, len(p.candidates))
		for _, endpoint := range p.candidates {
			candidates = append(candidates, CandidateStatus{endpoint, p.marks[endpoint]})
		}
		p.requestMu.Unlock()
		status[key] = candidates
	}
	return status
}

// PollProbePasses claims each peer's pending pass, at most one per peer: the
// latest address to pass while unclaimed. It returns nil after Stop, so a
// retired session cannot offer a record to write. It never waits on peer I/O.
func (s *Session) PollProbePasses() []ProbePass {
	var passes []ProbePass
	for key, p := range s.peers {
		p.requestMu.Lock()
		if p.passPending && !s.stopped() {
			p.passPending = false
			passes = append(passes, ProbePass{PublicKeyHex: key, Endpoint: p.lastPassed})
		}
		p.requestMu.Unlock()
	}
	return passes
}

// Reset retires unresolved tokens and coalesces network-change notifications.
// Each worker starts a fresh trial of its applied endpoint; committed lists
// survive the reset. Reset never waits on peer I/O and is inert after Stop.
func (s *Session) Reset() {
	for _, p := range s.peers {
		p.requestMu.Lock()
		if !s.stopped() {
			p.pending = nil
			select {
			case p.reset <- struct{}{}:
			default:
			}
		}
		p.requestMu.Unlock()
	}
}

// Stop signals every worker before joining any of them. It is idempotent.
// An in-flight endpoint update or handshake read may delay the join.
func (s *Session) Stop() {
	s.stopOnce.Do(func() { close(s.stop) })
	s.workers.Wait()
}

func (s *Session) stopped() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

const resolutionExpiry = 8 * time.Second

// IDs are not recycled between sessions, even for the same public key.
var nextResolutionID atomic.Int64

type peerResolution struct {
	request  ResolveRequest
	deadline time.Time
	done     chan struct{}
	claimed  bool
}

// awaitResolution reports whether the request was answered or expired without
// a reset or stop. requestMu protects token publication, claiming and list
// commits, the candidate marks and the pending pass. The timer and every
// blocking operation run without the lock.
func (p *rotationPeer) awaitResolution() bool {
	s := p.session
	p.requestMu.Lock()
	if !p.ready() {
		p.requestMu.Unlock()
		return false
	}
	r := &peerResolution{
		request:  ResolveRequest{PublicKeyHex: p.key, ID: nextResolutionID.Add(1)},
		deadline: s.clock.Now().Add(resolutionExpiry),
		done:     make(chan struct{}),
	}
	p.pending = r
	p.requestMu.Unlock()

	timer := s.clock.NewTimer(r.deadline.Sub(s.clock.Now()))
	defer timer.Stop()
	interrupted := false
	select {
	case <-s.stop:
		interrupted = true
	case <-p.reset:
		interrupted = true
	case <-r.done:
	case <-timer.C():
	}

	p.requestMu.Lock()
	// SubmitResolution and Reset retire the token under this lock: one still pending was never answered.
	unanswered := p.pending == r
	if unanswered {
		p.pending = nil
	}
	p.requestMu.Unlock()
	if interrupted || !p.ready() {
		return false
	}
	// Java reports an empty answer; a request nobody answered is ours to report.
	if unanswered && s.log.Warnf != nil {
		s.log.Warnf(logPrefix+"resolution request got no answer; kept previous list", p.name)
	}
	return true
}

func copyCandidates(addresses []netip.AddrPort) []netip.AddrPort {
	candidates := make([]netip.AddrPort, 0, min(len(addresses), MaxCandidates))
	seen := make(map[netip.AddrPort]bool, cap(candidates))
	for _, addr := range addresses {
		if !addr.Addr().Is4() || seen[addr] {
			continue
		}
		seen[addr] = true
		candidates = append(candidates, addr)
		if len(candidates) == MaxCandidates {
			break
		}
	}
	return candidates
}

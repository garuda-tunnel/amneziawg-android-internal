/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// MaxCandidates is the maximum number of IPv4 endpoints in one scan.
const MaxCandidates = 16

// ApplyEndpoint changes only the named peer's endpoint. On error the prior
// endpoint must remain applied. Calls for different peers may run concurrently.
type ApplyEndpoint func(publicKeyHex string, endpoint netip.AddrPort) error

// PeerConfig describes one rotating peer. The first candidate must already be
// applied. Start snapshots Candidates; callers may reuse the slice after Start.
type PeerConfig struct {
	PublicKeyHex string
	Target       netip.Addr
	Candidates   []netip.AddrPort
	Resolve      bool
}

// ResolveRequest identifies one attempt to refresh a peer's candidates.
type ResolveRequest struct {
	PublicKeyHex string
	ID           int64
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
	clock        Clock
	source       netip.Addr
	trialTimeout time.Duration
	probe        ProbeFunc
	apply        ApplyEndpoint
	log          Log
	stop         chan struct{}
	stopOnce     sync.Once
	workers      sync.WaitGroup
}

// Start validates the configuration and starts one worker per peer. Probe
// and apply must support concurrent calls across peers. The caller must stop
// the returned session before shutting down the underlying TUN or device.
// On error, no worker is started.
func Start(clock Clock, source netip.Addr, rekeyTimeout time.Duration, peers []PeerConfig, probe ProbeFunc, apply ApplyEndpoint, log Log) (*Session, error) {
	if clock == nil || probe == nil || apply == nil || !source.Is4() {
		return nil, errors.New("rotation requires a clock, IPv4 source, probe and endpoint updater")
	}
	if rekeyTimeout < 0 || rekeyTimeout > time.Duration(1<<63-1)/2 {
		return nil, errors.New("invalid rotation rekey timeout")
	}
	if rekeyTimeout == 0 {
		rekeyTimeout = 5 * time.Second
	}
	s := &Session{clock: clock, source: source, trialTimeout: max(10*time.Second, 2*rekeyTimeout), probe: probe, apply: apply, log: log, stop: make(chan struct{})}
	keys := make(map[string]bool, len(peers))
	targets := make(map[netip.Addr]bool, len(peers))
	workers := make([]*rotationPeer, 0, len(peers))
	for _, p := range peers {
		if p.PublicKeyHex == "" || keys[p.PublicKeyHex] || !p.Target.Is4() || targets[p.Target] {
			return nil, fmt.Errorf("invalid or duplicate rotation peer or target: %q, %v", p.PublicKeyHex, p.Target)
		}
		if len(p.Candidates) == 0 || len(p.Candidates) > MaxCandidates {
			return nil, fmt.Errorf("rotation peer %q requires 1 to %d candidates", p.PublicKeyHex, MaxCandidates)
		}
		for _, addr := range p.Candidates {
			if !addr.Addr().Is4() {
				return nil, fmt.Errorf("rotation peer %q has a non-IPv4 candidate: %v", p.PublicKeyHex, addr)
			}
		}
		keys[p.PublicKeyHex], targets[p.Target] = true, true
		p.Candidates = slices.Clone(p.Candidates)
		workers = append(workers, &rotationPeer{session: s, config: p, applied: p.Candidates[0]})
	}
	for _, p := range workers {
		s.workers.Go(p.run)
	}
	return s, nil
}

// PollResolutionRequests returns no requests; resolution is not yet enabled.
// It never waits on a peer worker.
func (s *Session) PollResolutionRequests() []ResolveRequest { return nil }

// SubmitResolution returns false because this session does not yet issue
// resolution requests. It never waits on a peer worker.
func (s *Session) SubmitResolution(request ResolveRequest, addresses []netip.AddrPort) bool {
	return false
}

// Reset signals a network change. Network reset handling is not yet enabled.
func (s *Session) Reset() {}

// Stop signals every worker before joining any of them. It is idempotent.
// An in-flight synchronous endpoint update may delay the join.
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

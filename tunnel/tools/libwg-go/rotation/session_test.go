/* SPDX-License-Identifier: Apache-2.0 */

// These tests exercise the session with a manually advanced clock and fake
// probe and endpoint boundaries. They do not exercise device or JNI wiring.
package rotation

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type engineClock struct {
	mu     sync.Mutex
	now    time.Time
	timers map[*engineTimer]time.Time
}

type engineTimer struct {
	clock *engineClock
	ch    chan time.Time
}

func (c *engineClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *engineClock) NewTimer(d time.Duration) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	timer := &engineTimer{clock: c, ch: make(chan time.Time, 1)}
	if d <= 0 {
		timer.ch <- c.now
	} else {
		c.timers[timer] = c.now.Add(d)
	}
	return timer
}

// setTime advances virtual time and fires all timers due at the new time.
func (c *engineClock) setTime(t *testing.T, target time.Time) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if target.Before(c.now) {
		t.Fatalf("cannot rewind clock from %v to %v", c.now, target)
	}
	c.now = target
	for timer, deadline := range c.timers {
		if !deadline.After(target) {
			timer.ch <- target
			delete(c.timers, timer)
		}
	}
}

func (tm *engineTimer) C() <-chan time.Time { return tm.ch }

func (tm *engineTimer) Stop() {
	tm.clock.mu.Lock()
	defer tm.clock.mu.Unlock()
	delete(tm.clock.timers, tm)
}

var engineEpoch = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// noHandshake is the HandshakeTime for tests whose verdict is never logged.
var noHandshake = func(string) (time.Time, error) { return time.Time{}, nil }

// unusedProbe is a ProbeFunc for tests that never reach a probe.
var unusedProbe = func(netip.Addr, netip.Addr) (<-chan ProbeReply, func(), error) {
	return nil, nil, nil
}

var (
	engineSource = netip.MustParseAddr("198.51.100.1")
	engineA      = netip.MustParseAddrPort("192.0.2.1:51820")
	engineB      = netip.MustParseAddrPort("192.0.2.2:51820")
	engineC      = netip.MustParseAddrPort("192.0.2.3:51820")
)

type engineProbe struct {
	target   netip.Addr
	endpoint netip.AddrPort
	sent     time.Time
	reply    chan ProbeReply
	retired  chan struct{}
}

type engineUpdate struct {
	key      string
	endpoint netip.AddrPort
}

type engineHarness struct {
	t       *testing.T
	clock   *engineClock
	session *Session
	probes  chan engineProbe
	updates chan engineUpdate
	infos   chan string
	warns   chan string
	// handshakes stores what the stub HandshakeTime answers per public key:
	// a time.Time, an error, or nothing for "no handshake yet". Workers of
	// different peers call the stub concurrently, so the count is atomic.
	handshakes     sync.Map
	handshakeReads atomic.Int32
}

func enginePeer(n int, candidates ...netip.AddrPort) PeerConfig {
	return PeerConfig{
		PublicKeyHex: fmt.Sprintf("%064x", n),
		Target:       netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + n)}),
		Candidates:   candidates,
		Resolve:      len(candidates) > 1,
	}
}

func startEngine(t *testing.T, apply ApplyEndpoint, peers ...PeerConfig) *engineHarness {
	t.Helper()
	return startEngineWithProbeError(t, apply, nil, peers...)
}

func startEngineWithProbeError(t *testing.T, apply ApplyEndpoint, probeError error, peers ...PeerConfig) *engineHarness {
	t.Helper()
	h := &engineHarness{
		t: t, clock: &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)},
		probes: make(chan engineProbe, 16), updates: make(chan engineUpdate, 16),
		infos: make(chan string, 64), warns: make(chan string, 64),
	}
	targets := make(map[string]netip.Addr)
	applied := &sync.Map{}
	for _, p := range peers {
		targets[p.PublicKeyHex] = p.Target
		applied.Store(p.Target, p.Candidates[0])
	}
	var err error
	h.session, err = Start(h.clock, engineSource, peers, func(source, target netip.Addr) (<-chan ProbeReply, func(), error) {
		endpoint, ok := applied.Load(target)
		if source != engineSource || !ok {
			t.Errorf("unexpected probe from %v to %v", source, target)
			return nil, nil, errors.New("unexpected probe addresses")
		}
		p := engineProbe{target, endpoint.(netip.AddrPort), h.clock.Now(), make(chan ProbeReply, 1), make(chan struct{})}
		h.probes <- p
		if probeError != nil {
			return nil, nil, probeError
		}
		return p.reply, sync.OnceFunc(func() { close(p.retired) }), nil
	}, func(key string, endpoint netip.AddrPort) error {
		h.updates <- engineUpdate{key, endpoint}
		if apply != nil {
			if err := apply(key, endpoint); err != nil {
				return err
			}
		}
		applied.Store(targets[key], endpoint)
		return nil
	}, func(key string) (time.Time, error) {
		h.handshakeReads.Add(1)
		v, _ := h.handshakes.Load(key)
		switch v := v.(type) {
		case time.Time:
			return v, nil
		case error:
			return time.Time{}, v
		}
		return time.Time{}, nil
	}, Log{
		Infof: func(format string, args ...any) { h.infos <- fmt.Sprintf(format, args...) },
		Warnf: func(format string, args ...any) { h.warns <- fmt.Sprintf(format, args...) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.session.Stop)
	synctest.Wait()
	return h
}

// handshakeAt records a completed handshake for the peer at engineEpoch+offset.
func (h *engineHarness) handshakeAt(p PeerConfig, offset time.Duration) {
	h.handshakes.Store(p.PublicKeyHex, engineEpoch.Add(offset))
}

// at fires the fake timers at an exact timestamp and waits for all workers to park.
func (h *engineHarness) at(offset time.Duration) {
	h.t.Helper()
	h.clock.setTime(h.t, engineEpoch.Add(offset))
	synctest.Wait()
}

func (h *engineHarness) takeProbe(peer PeerConfig, endpoint netip.AddrPort, at time.Duration) engineProbe {
	h.t.Helper()
	select {
	case p := <-h.probes:
		if p.target != peer.Target || p.endpoint != endpoint || p.sent.Sub(engineEpoch) != at {
			h.t.Fatalf("probe at %v to %v via %v, want at %v to %v via %v",
				p.sent.Sub(engineEpoch), p.target, p.endpoint, at, peer.Target, endpoint)
		}
		return p
	default:
		h.t.Fatalf("no probe at %v to %v via %v", at, peer.Target, endpoint)
		return engineProbe{}
	}
}

func (h *engineHarness) noProbeOrUpdate() {
	h.t.Helper()
	select {
	case p := <-h.probes:
		h.t.Fatalf("unexpected probe at %v to %v via %v", p.sent.Sub(engineEpoch), p.target, p.endpoint)
	case u := <-h.updates:
		h.t.Fatalf("unexpected endpoint update: %+v", u)
	default:
	}
}

func (h *engineHarness) update(peer PeerConfig, endpoint netip.AddrPort) {
	h.t.Helper()
	select {
	case u := <-h.updates:
		if u != (engineUpdate{peer.PublicKeyHex, endpoint}) {
			h.t.Fatalf("update = %+v, want %s via %s", u, peer.PublicKeyHex, endpoint)
		}
	default:
		h.t.Fatalf("no update to %s", endpoint)
	}
}

func (h *engineHarness) expectLog(level string, ch <-chan string, parts ...string) {
	h.t.Helper()
	select {
	case line := <-ch:
		if len(parts) > 1 && parts[1] == " - Rotation: " && !strings.HasPrefix(line, parts[0]+parts[1]) {
			h.t.Fatalf("%s log %q does not start with %q", level, line, parts[0]+parts[1])
		}
		for _, part := range parts {
			if !strings.Contains(line, part) {
				h.t.Fatalf("%s log %q missing %q", level, line, part)
			}
		}
	default:
		h.t.Fatalf("missing %s log containing %q", level, parts)
	}
}

func (h *engineHarness) noLogs() {
	h.t.Helper()
	select {
	case line := <-h.infos:
		h.t.Fatalf("unexpected INFO log: %s", line)
	case line := <-h.warns:
		h.t.Fatalf("unexpected WARN log: %s", line)
	default:
	}
}

func (h *engineHarness) reply(p engineProbe) {
	h.t.Helper()
	p.reply <- ProbeReply{At: h.clock.Now()}
	synctest.Wait()
}

func checkRetired(t *testing.T, p engineProbe) {
	t.Helper()
	select {
	case <-p.retired:
	default:
		t.Fatal("probe ticket was not retired")
	}
}

// TestHealthyConfirmingAndRecovery pins send-relative healthy spacing even
// when the successful confirmation arrives one second after its send.
func TestHealthyConfirmingAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB)
		h := startEngine(t, nil, p)
		h.reply(h.takeProbe(p, engineA, 0))
		h.at(30*time.Second - time.Nanosecond)
		h.noProbeOrUpdate()
		h.at(30 * time.Second)
		h.takeProbe(p, engineA, 30*time.Second)
		h.at(35*time.Second - time.Nanosecond)
		h.noProbeOrUpdate()
		h.at(35 * time.Second)
		confirm := h.takeProbe(p, engineA, 35*time.Second)
		h.at(36 * time.Second)
		h.reply(confirm)
		h.at(65*time.Second - time.Nanosecond)
		h.noProbeOrUpdate()
		h.at(65 * time.Second)
		h.takeProbe(p, engineA, 65*time.Second)
		h.noProbeOrUpdate()
		h.noLogs()
	})
}

// TestThreeMissesStartTrialAndRejectRetiredReply prevents premature failover
// and ensures a delayed packet from the old path cannot make a new trial healthy.
func TestThreeMissesStartTrialAndRejectRetiredReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB)
		h := startEngine(t, nil, p)
		h.reply(h.takeProbe(p, engineA, 0))
		var stale engineProbe
		for _, seconds := range []time.Duration{30, 35, 40} {
			h.at(seconds * time.Second)
			stale = h.takeProbe(p, engineA, seconds*time.Second)
			h.noProbeOrUpdate()
		}
		h.at(45*time.Second - time.Nanosecond)
		h.noProbeOrUpdate()
		h.at(45 * time.Second)
		h.update(p, engineB)
		h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ", engineA.String(), engineB.String(), "no handshake since the trial began")
		first := h.takeProbe(p, engineB, 45*time.Second)
		checkRetired(t, stale)
		// Even the permissive fake cannot deliver this message to the new trial.
		h.reply(stale)
		h.at(55 * time.Second)
		checkRetired(t, first)
		h.reply(h.takeProbe(p, engineB, 55*time.Second))
		h.at(85 * time.Second)
		h.takeProbe(p, engineB, 85*time.Second)
		h.noProbeOrUpdate()
		h.noLogs()
	})
}

// TestTrialDeadlinesAndThreeMisses pins the first 10s deadline, 5s
// confirmations, and next-address selection after the third miss.
func TestTrialDeadlinesAndThreeMisses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB, engineC)
		h := startEngine(t, nil, p)
		h.takeProbe(p, engineA, 0)
		for _, trial := range []struct {
			start    time.Duration
			endpoint netip.AddrPort
			next     netip.AddrPort
		}{{0, engineA, engineB}, {20 * time.Second, engineB, engineC}} {
			for _, offset := range []time.Duration{10 * time.Second, 15 * time.Second} {
				h.at(trial.start + offset - time.Nanosecond)
				h.noProbeOrUpdate()
				h.at(trial.start + offset)
				h.takeProbe(p, trial.endpoint, trial.start+offset)
				h.noProbeOrUpdate()
			}
			switched := trial.start + 20*time.Second
			h.at(switched - time.Nanosecond)
			h.noProbeOrUpdate()
			h.at(switched)
			h.update(p, trial.next)
			h.takeProbe(p, trial.next, switched)
		}
	})
}

// TestTrialReplyUsesArrivalTime covers a deadline and reply delivery racing.
// Retirement synchronizes with a TUN writer that has stamped but not yet
// published its reply; the worker must judge the timestamp, not the select case.
func TestTrialReplyUsesArrivalTime(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrival time.Duration
		next    time.Duration
		direct  bool
	}{
		{"before deadline during retirement", 10*time.Second - time.Nanosecond, 30 * time.Second, false},
		{"on deadline during retirement", 10 * time.Second, 10 * time.Second, false},
		{"on deadline in the reply channel", 10 * time.Second, 10 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &engineHarness{t: t, clock: &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)}}
				sent := make(chan time.Time, 4)
				firstReply := make(chan ProbeReply, 1)
				p := enginePeer(1, engineA)
				s, err := Start(h.clock, engineSource, []PeerConfig{p}, func(_, _ netip.Addr) (<-chan ProbeReply, func(), error) {
					now := h.clock.Now()
					sent <- now
					if tc.direct && now.Equal(engineEpoch) {
						return firstReply, func() {}, nil
					}
					replies := make(chan ProbeReply, 1)
					return replies, sync.OnceFunc(func() {
						if now.Equal(engineEpoch) && !h.clock.Now().Before(engineEpoch.Add(10*time.Second)) {
							replies <- ProbeReply{At: engineEpoch.Add(tc.arrival)}
						}
					}), nil
				}, func(_ string, _ netip.AddrPort) error { return nil }, noHandshake, Log{})
				if err != nil {
					t.Fatal(err)
				}
				defer s.Stop()
				checkSent := func(at time.Duration) {
					t.Helper()
					select {
					case got := <-sent:
						if got.Sub(engineEpoch) != at {
							t.Fatalf("probe sent at %v, want %v", got.Sub(engineEpoch), at)
						}
					default:
						t.Fatalf("no probe sent at %v", at)
					}
				}
				synctest.Wait()
				checkSent(0)
				if tc.direct {
					// Advance the clock but do not fire the timer: only the reply case is ready.
					h.clock.mu.Lock()
					h.clock.now = engineEpoch.Add(tc.arrival)
					h.clock.mu.Unlock()
					firstReply <- ProbeReply{At: h.clock.Now()}
					synctest.Wait()
				} else {
					h.at(10 * time.Second)
				}
				if tc.next > 10*time.Second {
					h.at(tc.next - time.Nanosecond)
					if len(sent) != 0 {
						t.Fatal("pre-deadline arrival was treated as a miss")
					}
					h.at(tc.next)
				}
				checkSent(tc.next)
			})
		})
	}
}

// TestProbeStartErrorWarnsOncePerAddress requires a local failure to use the
// normal probe deadlines without flooding WARN on repeated starts.
func TestProbeStartErrorWarnsOncePerAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB)
		probeErr := errors.New("probe already outstanding")
		h := startEngineWithProbeError(t, nil, probeErr, p)
		for _, endpoint := range []netip.AddrPort{engineA, engineB} {
			start := h.clock.Now().Sub(engineEpoch)
			h.takeProbe(p, endpoint, start)
			h.expectLog("WARN", h.warns, peerName(p.PublicKeyHex), " - Rotation: ", endpoint.String(), probeErr.Error())
			for _, offset := range []time.Duration{10 * time.Second, 15 * time.Second} {
				h.at(start + offset - time.Nanosecond)
				h.noProbeOrUpdate()
				h.at(start + offset)
				h.takeProbe(p, endpoint, start+offset)
				h.noProbeOrUpdate()
			}
			h.at(start + 20*time.Second - time.Nanosecond)
			h.noProbeOrUpdate()
			h.noLogs()
			if endpoint == engineA {
				h.at(start + 20*time.Second)
				h.update(p, engineB)
				h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ", engineA.String(), engineB.String(), "no handshake since the trial began")
			}
		}
	})
}

// TestApplyFailureDoesNotProbeFailedCandidate requires the next successful
// switch to use the last applied endpoint and distinguish update failure. The
// failed address must read as failed, not untried, or the details screen
// suggests the engine never got to it.
func TestApplyFailureDoesNotProbeFailedCandidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB, engineC)
		h := startEngine(t, func(_ string, endpoint netip.AddrPort) error {
			if endpoint == engineB {
				return errors.New("endpoint rejected")
			}
			return nil
		}, p)
		for _, at := range []time.Duration{0, 10 * time.Second, 15 * time.Second} {
			h.at(at)
			h.takeProbe(p, engineA, at)
		}
		h.at(20 * time.Second)
		h.update(p, engineB)
		h.update(p, engineC)
		expectStatus(h, p,
			CandidateStatus{engineA, Dead},
			CandidateStatus{engineB, Dead},
			CandidateStatus{engineC, Trying},
		)
		h.takeProbe(p, engineC, 20*time.Second)
		h.noProbeOrUpdate()
		h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ", engineA.String(), engineC.String(), "endpoint update failed")
		h.expectLog("WARN", h.warns, peerName(p.PublicKeyHex), " - Rotation: ", engineB.String(), "endpoint rejected")
		h.noLogs()
	})
}

// TestBlockedPeerDoesNotHoldOtherPeerAndStopJoins requires Stop to retire
// another peer's live ticket before joining a blocked synchronous endpoint update.
func TestBlockedPeerDoesNotHoldOtherPeerAndStopJoins(t *testing.T) {
	t.Run("native apply", testStopJoinsNativeApply)
	t.Run("resolution wait", testResolutionDoesNotHoldOtherPeer)
}

func testStopJoinsNativeApply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, q := enginePeer(1, engineA, engineB), enginePeer(2, engineC)
		unblock := make(chan struct{})
		release := sync.OnceFunc(func() { close(unblock) })
		defer release()
		h := startEngine(t, func(key string, _ netip.AddrPort) error {
			if key == p.PublicKeyHex {
				<-unblock
			}
			return nil
		}, p, q)
		initial := map[netip.Addr]engineProbe{}
		for range 2 {
			probe := <-h.probes
			initial[probe.target] = probe
		}
		h.reply(initial[q.Target])
		h.at(10 * time.Second)
		h.takeProbe(p, engineA, 10*time.Second)
		h.at(15 * time.Second)
		h.takeProbe(p, engineA, 15*time.Second)
		h.at(20 * time.Second)
		h.update(p, engineB)
		h.at(30 * time.Second)
		pending := h.takeProbe(q, engineC, 30*time.Second)
		done := make(chan struct{})
		go func() {
			h.session.Stop()
			close(done)
		}()
		synctest.Wait()
		checkRetired(t, pending)
		select {
		case <-done:
			t.Fatal("Stop returned while endpoint update was still running")
		default:
		}
		release()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("Stop did not join workers")
		}
		h.at(100 * time.Second)
		h.noProbeOrUpdate()
	})
}

func testResolutionDoesNotHoldOtherPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, q := enginePeer(1, engineA), enginePeer(2, engineB, engineC)
		p.Resolve = true
		h := startEngine(t, nil, p, q)
		for _, seconds := range []time.Duration{0, 10, 15} {
			at := seconds * time.Second
			h.at(at)
			seen := make(map[netip.Addr]netip.AddrPort)
			for range 2 {
				select {
				case probe := <-h.probes:
					if got := probe.sent.Sub(engineEpoch); got != at {
						t.Fatalf("probe sent at %v, want %v", got, at)
					}
					seen[probe.target] = probe.endpoint
				default:
					t.Fatalf("missing probe at %v", at)
				}
			}
			if seen[p.Target] != engineA || seen[q.Target] != engineB {
				t.Fatalf("unexpected probe paths at %v: %v", at, seen)
			}
		}
		h.at(20 * time.Second)
		req := h.request(p)
		h.update(q, engineC)
		trial := h.takeProbe(q, engineC, 20*time.Second)
		h.reply(trial)
		checkRetired(t, trial)
		h.session.Stop()
		if len(h.clock.timers) != 0 {
			t.Fatal("Stop returned with live timers")
		}
		if h.session.SubmitResolution(req, []netip.AddrPort{engineB}) {
			t.Fatal("accepted a request after Stop")
		}
		h.noRequests()
		h.at(100 * time.Second)
		h.noProbeOrUpdate()
	})
}

func (h *engineHarness) request(p PeerConfig) ResolveRequest {
	h.t.Helper()
	reqs := h.session.PollResolutionRequests()
	if len(reqs) != 1 || reqs[0].PublicKeyHex != p.PublicKeyHex || reqs[0].ID <= 0 {
		h.t.Fatalf("expected one resolution request for %s, got %+v", p.PublicKeyHex, reqs)
	}
	h.noRequests()
	return reqs[0]
}

func (h *engineHarness) noRequests() {
	h.t.Helper()
	if reqs := h.session.PollResolutionRequests(); len(reqs) != 0 {
		h.t.Fatalf("unexpected resolution requests: %+v", reqs)
	}
}

// missThree consumes all three probes without replies, leaving the final
// deadline for the test to observe as a switch, request, or backoff.
func (h *engineHarness) missThree(p PeerConfig, endpoint netip.AddrPort, from time.Duration) {
	h.t.Helper()
	for _, offset := range []time.Duration{0, 10, 15} {
		at := from + offset*time.Second
		h.at(at)
		h.takeProbe(p, endpoint, at)
		h.noProbeOrUpdate()
	}
}

// TestResolutionBackoffAndCap pins request expiry, successive failed-round
// delays, and the list used by the next scan after accepted results.
func TestResolutionBackoffAndCap(t *testing.T) {
	t.Run("expiry and backoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA)
			p.Resolve = true
			h := startEngine(t, nil, p)
			var at time.Duration
			var previous ResolveRequest
			for i, delay := range []time.Duration{5, 10, 20, 40, 60, 60} {
				h.missThree(p, engineA, at)
				at += 20 * time.Second
				h.at(at - time.Nanosecond)
				h.noRequests()
				h.at(at)
				req := h.request(p)
				if req.ID <= previous.ID || h.session.SubmitResolution(previous, nil) {
					t.Fatalf("stale or non-increasing token: old %+v, new %+v", previous, req)
				}
				previous = req
				switch i {
				case 0:
					at += 8 * time.Second
					h.at(at - time.Nanosecond)
					h.noProbeOrUpdate()
					h.noRequests()
					h.at(at)
					if h.session.SubmitResolution(req, []netip.AddrPort{engineB}) {
						t.Fatal("accepted resolution at the 8 s deadline")
					}
				case 1:
					at += 8*time.Second - time.Nanosecond
					h.at(at)
					fallthrough
				default:
					if !h.session.SubmitResolution(req, nil) || h.session.SubmitResolution(req, nil) {
						t.Fatal("expected exactly one acknowledgement for an empty live result")
					}
					synctest.Wait()
				}
				at += delay * time.Second
				h.at(at - time.Nanosecond)
				h.noProbeOrUpdate()
				h.noRequests()
				h.at(at)
			}
			h.reply(h.takeProbe(p, engineA, at))
			for _, offset := range []time.Duration{30, 35, 40} {
				h.at(at + offset*time.Second)
				h.takeProbe(p, engineA, at+offset*time.Second)
			}
			at += 45 * time.Second
			h.at(at)
			if !h.session.SubmitResolution(h.request(p), nil) {
				t.Fatal("could not acknowledge next round")
			}
			synctest.Wait()
			h.at(at + 5*time.Second - time.Nanosecond)
			h.noProbeOrUpdate()
			h.at(at + 5*time.Second)
			h.takeProbe(p, engineA, at+5*time.Second)
		})
	})

	t.Run("fresh result copied and capped", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA)
			p.Resolve = true
			h := startEngine(t, nil, p)
			h.missThree(p, engineA, 0)
			h.at(20 * time.Second)
			req := h.request(p)
			wrong := req
			wrong.PublicKeyHex = enginePeer(2, engineA).PublicKeyHex
			if h.session.SubmitResolution(wrong, []netip.AddrPort{engineA}) {
				t.Fatal("different peer accepted the request")
			}
			candidates := []netip.AddrPort{engineB}
			for i := 3; i <= 21; i++ {
				candidates = append(candidates, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 51820))
			}
			addresses := append([]netip.AddrPort{engineB, netip.MustParseAddrPort("[2001:db8::1]:51820")}, candidates...)
			if !h.session.SubmitResolution(req, addresses) {
				t.Fatal("live request rejected")
			}
			for i := range addresses {
				addresses[i] = engineA
			}
			synctest.Wait()
			at := 25 * time.Second
			for _, endpoint := range candidates[:16] {
				h.at(at)
				h.update(p, endpoint)
				h.missThree(p, endpoint, at)
				h.noRequests()
				at += 20 * time.Second
			}
			h.at(at)
			h.request(p)
			h.noProbeOrUpdate()
		})
	})

	t.Run("literal skips resolution", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA)
			h := startEngine(t, nil, p)
			h.missThree(p, engineA, 0)
			h.at(20 * time.Second)
			h.noRequests()
			h.at(25*time.Second - time.Nanosecond)
			h.noProbeOrUpdate()
			h.at(25 * time.Second)
			h.takeProbe(p, engineA, 25*time.Second)
			h.noRequests()
		})
	})
}

// TestResolutionWithNoFreshCandidatesRestartsAtFirstAddress ensures an empty
// or expired resolution restarts the saved scan at A, not at B, and that only
// the expired case is reported here: Java already logs an empty answer.
func TestResolutionWithNoFreshCandidatesRestartsAtFirstAddress(t *testing.T) {
	for _, result := range []string{"empty", "expired"} {
		t.Run(result, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := enginePeer(1, engineA, engineB)
				h := startEngine(t, nil, p)
				h.missThree(p, engineA, 0)
				h.at(20 * time.Second)
				h.update(p, engineB)
				h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ", engineA.String(), engineB.String(), "no handshake since the trial began")
				h.missThree(p, engineB, 20*time.Second)
				h.noLogs()
				at := 40 * time.Second
				h.at(at)
				h.expectLog("WARN", h.warns, peerName(p.PublicKeyHex), " - Rotation: ", "candidate round 1 failed", "backoff 5s before the next round")
				req := h.request(p)
				h.noLogs()
				if result == "empty" {
					if !h.session.SubmitResolution(req, nil) {
						t.Fatal("live request rejected")
					}
					synctest.Wait()
					// Java reports an empty answer; Go must not say it twice.
					h.noLogs()
				} else {
					at += 8 * time.Second
					h.at(at)
					h.expectLog("WARN", h.warns, peerName(p.PublicKeyHex), " - Rotation: ", "resolution request got no answer; kept previous list")
				}
				h.noLogs()
				h.at(at + 5*time.Second - time.Nanosecond)
				h.noProbeOrUpdate()
				h.at(at + 5*time.Second)
				h.update(p, engineA)
				h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ", engineB.String(), engineA.String(), "no handshake since the trial began")
				h.takeProbe(p, engineA, at+5*time.Second)
				h.noProbeOrUpdate()
				h.noLogs()
			})
		})
	}
}

func statusOf(h *engineHarness, p PeerConfig) []CandidateStatus {
	h.t.Helper()
	return h.session.CandidateStatus()[p.PublicKeyHex]
}

// expectStatus fails unless the peer's candidates currently read as want.
func expectStatus(h *engineHarness, p PeerConfig, want ...CandidateStatus) {
	h.t.Helper()
	got := statusOf(h, p)
	if !slices.Equal(got, want) {
		h.t.Fatalf("candidate status = %+v, want %+v", got, want)
	}
}

// TestNewSessionMarksOnlyTheAppliedCandidate: a new session has one address
// on trial, the applied one, and has established nothing about the rest.
func TestNewSessionMarksOnlyTheAppliedCandidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB, engineC)
		h := startEngine(t, nil, p)
		expectStatus(h, p,
			CandidateStatus{engineA, Trying},
			CandidateStatus{engineB, Untried},
			CandidateStatus{engineC, Untried},
		)
		// A is Trying because its first trial probe is already in flight.
		h.takeProbe(p, engineA, 0)
		h.noProbeOrUpdate()
	})
}

// TestCandidateMarksFollowTrialVerdictAndNextRound pins the marker a user
// reads for each address as a trial proceeds: TRYING -> ACTIVE on the first
// reply, ACTIVE -> TRYING on a miss, TRYING -> DEAD at the verdict, all DEAD
// through the backoff, and a clean list at the next round. The scenarios are
// subtests so a failure in one still lets the others run.
func TestCandidateMarksFollowTrialVerdictAndNextRound(t *testing.T) {
	t.Run("verdict and next round", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA, engineB)
			p.Resolve = false
			h := startEngine(t, nil, p)
			h.reply(h.takeProbe(p, engineA, 0))
			expectStatus(h, p, CandidateStatus{engineA, Active}, CandidateStatus{engineB, Untried})

			// A miss is judged at the probe's deadline: the probe sent at 30 s
			// is missed at 35 s, which is when the address drops back to Trying.
			h.at(30 * time.Second)
			h.takeProbe(p, engineA, 30*time.Second)
			h.at(35 * time.Second)
			h.takeProbe(p, engineA, 35*time.Second)
			expectStatus(h, p, CandidateStatus{engineA, Trying}, CandidateStatus{engineB, Untried})
			h.at(40 * time.Second)
			h.takeProbe(p, engineA, 40*time.Second)

			h.at(45 * time.Second)
			h.update(p, engineB)
			expectStatus(h, p, CandidateStatus{engineA, Dead}, CandidateStatus{engineB, Trying})
			h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ")
			h.missThree(p, engineB, 45*time.Second)
			h.at(65 * time.Second)
			expectStatus(h, p, CandidateStatus{engineA, Dead}, CandidateStatus{engineB, Dead})
			h.expectLog("WARN", h.warns, peerName(p.PublicKeyHex), " - Rotation: ", "backoff 5s before the next round")

			h.at(70 * time.Second)
			h.update(p, engineA)
			expectStatus(h, p, CandidateStatus{engineA, Trying}, CandidateStatus{engineB, Untried})
			h.takeProbe(p, engineA, 70*time.Second)
			h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ")
			h.noProbeOrUpdate()
			h.noLogs()
		})
	})

	// The ruling for DEAD during backoff is per address: an address that a
	// fresh resolution list added was never tried in the failed round, so it
	// has no mark and must not inherit the round's DEAD.
	t.Run("fresh address is untried during backoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA, engineB)
			h := startEngine(t, nil, p)
			h.missThree(p, engineA, 0)
			h.at(20 * time.Second)
			h.update(p, engineB)
			h.missThree(p, engineB, 20*time.Second)
			h.at(40 * time.Second)
			if !h.session.SubmitResolution(h.request(p), []netip.AddrPort{engineA, engineB, engineC}) {
				t.Fatal("live request rejected")
			}
			synctest.Wait()
			h.at(42 * time.Second)
			expectStatus(h, p,
				CandidateStatus{engineA, Dead},
				CandidateStatus{engineB, Dead},
				CandidateStatus{engineC, Untried},
			)
			h.noProbeOrUpdate()
		})
	})
}

// TestProbePassIsEmittedOncePerAddressPass pins that the last-good record is
// offered when an address first passes, not on every healthy probe: Java
// writes a file per event, and only a change of address is worth a write.
func TestProbePassIsEmittedOncePerAddressPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB)
		h := startEngine(t, nil, p)
		h.reply(h.takeProbe(p, engineA, 0))
		pass := ProbePass{p.PublicKeyHex, engineA}
		if got := h.session.PollProbePasses(); !slices.Equal(got, []ProbePass{pass}) {
			t.Fatalf("first pass = %+v, want %+v", got, pass)
		}
		if got := h.session.PollProbePasses(); len(got) != 0 {
			t.Fatalf("claimed pass offered again: %+v", got)
		}

		h.at(30 * time.Second)
		h.reply(h.takeProbe(p, engineA, 30*time.Second))
		if got := h.session.PollProbePasses(); len(got) != 0 {
			t.Fatalf("healthy probe on the same address emitted %+v", got)
		}

		// A miss and a recovery on the same address is still the same pass.
		h.at(60 * time.Second)
		h.takeProbe(p, engineA, 60*time.Second)
		h.at(65 * time.Second)
		h.reply(h.takeProbe(p, engineA, 65*time.Second))
		if got := h.session.PollProbePasses(); len(got) != 0 {
			t.Fatalf("recovered probe on the same address emitted %+v", got)
		}

		// Three misses: the 95 s probe times out at 105, then confirmations
		// at 100 and 105; the third deadline, 110 s, is the switch to B.
		for _, at := range []time.Duration{95 * time.Second, 100 * time.Second, 105 * time.Second} {
			h.at(at)
			h.takeProbe(p, engineA, at)
			h.noProbeOrUpdate()
		}
		h.at(110 * time.Second)
		h.update(p, engineB)
		h.reply(h.takeProbe(p, engineB, 110*time.Second))
		if got := h.session.PollProbePasses(); !slices.Equal(got, []ProbePass{{p.PublicKeyHex, engineB}}) {
			t.Fatalf("pass after switch = %+v, want one pass for %v", got, engineB)
		}

		h.session.Stop()
		if got := h.session.PollProbePasses(); got != nil {
			t.Fatalf("PollProbePasses after Stop = %+v, want nil", got)
		}
	})
}

// TestProbePassesCoalesceToTheLatestAddress: passes are polled on a 1 s timer,
// so two different addresses can pass between polls. The details screen must
// learn the current one, and only it: one poll, one row, the latest address.
func TestProbePassesCoalesceToTheLatestAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB)
		h := startEngine(t, nil, p)
		h.reply(h.takeProbe(p, engineA, 0))
		for _, at := range []time.Duration{30 * time.Second, 35 * time.Second, 40 * time.Second} {
			h.at(at)
			h.takeProbe(p, engineA, at)
		}
		h.at(45 * time.Second)
		h.update(p, engineB)
		h.reply(h.takeProbe(p, engineB, 45*time.Second))
		// No poll in between: one pass for A and one for B are both unclaimed.
		want := []ProbePass{{p.PublicKeyHex, engineB}}
		if got := h.session.PollProbePasses(); !slices.Equal(got, want) {
			t.Fatalf("coalesced pass = %+v, want only %+v", got, want)
		}
		if got := h.session.PollProbePasses(); len(got) != 0 {
			t.Fatalf("claimed pass offered again: %+v", got)
		}
	})
}

// TestNoProbePassAfterStop: a pass that was earned but never polled must not
// be offered once the session has stopped, or a retired tunnel session could
// still hand Java an address to write into the last-good store.
func TestNoProbePassAfterStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA)
		h := startEngine(t, nil, p)
		h.reply(h.takeProbe(p, engineA, 0))
		h.session.Stop()
		if got := h.session.PollProbePasses(); got != nil {
			t.Fatalf("PollProbePasses returned an unpolled pass after Stop: %+v", got)
		}
	})
}

// TestFailedRoundLogsStreakNumberAndBackoff: the log must show how long the
// client has been failing and when it will try again. The streak is counted
// per consecutive failure: a probe reply ends it, so an operator can tell one
// long outage from several short ones.
func TestFailedRoundLogsStreakNumberAndBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA)
		h := startEngine(t, nil, p)
		for i, round := range []struct {
			start   time.Duration
			streak  int
			backoff time.Duration
		}{{0, 1, 5 * time.Second}, {25 * time.Second, 2, 10 * time.Second}} {
			if i > 0 {
				// The previous round's backoff runs to the instant this round starts.
				h.at(round.start - time.Nanosecond)
				h.noProbeOrUpdate()
			}
			// missThree also takes the probe that opens this round at start.
			h.missThree(p, engineA, round.start)
			h.at(round.start + 20*time.Second)
			h.expectLog("WARN", h.warns, peerName(p.PublicKeyHex), " - Rotation: ",
				fmt.Sprintf("candidate round %d failed", round.streak), fmt.Sprintf("backoff %v before the next round", round.backoff))
			h.noLogs()
			h.noRequests()
		}
		// Round 2 ended at 45 s and backed off 10 s: its successor probes at 55 s.
		h.at(55*time.Second - time.Nanosecond)
		h.noProbeOrUpdate()
		h.at(55 * time.Second)
		// A reply ends the streak: the next failed round is streak 1 at 5 s again.
		h.reply(h.takeProbe(p, engineA, 55*time.Second))
		h.at(85*time.Second - time.Nanosecond)
		h.noProbeOrUpdate()
		h.missThree(p, engineA, 85*time.Second)
		h.at(105 * time.Second)
		h.expectLog("WARN", h.warns, peerName(p.PublicKeyHex), " - Rotation: ", "candidate round 1 failed", "backoff 5s before the next round")
		h.noLogs()
	})
}

// TestNetworkResetRetiresPendingWork requires a new trial on the live endpoint
// and cancellation of unaccepted requests without losing already committed data.
func TestNetworkResetRetiresPendingWork(t *testing.T) {
	t.Run("probe and scan position", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA, engineB, engineC)
			h := startEngine(t, nil, p)
			h.missThree(p, engineA, 0)
			h.at(20 * time.Second)
			h.update(p, engineB)
			old := h.takeProbe(p, engineB, 20*time.Second)
			h.at(21 * time.Second)
			h.session.Reset()
			synctest.Wait()
			checkRetired(t, old)
			h.takeProbe(p, engineB, 21*time.Second)
			h.reply(old)
			h.at(31*time.Second - time.Nanosecond)
			h.noProbeOrUpdate()
			for _, at := range []time.Duration{31 * time.Second, 36 * time.Second} {
				h.at(at)
				h.takeProbe(p, engineB, at)
				h.noProbeOrUpdate()
			}
			h.at(41 * time.Second)
			h.update(p, engineC)
			h.missThree(p, engineC, 41*time.Second)
			h.at(61 * time.Second)
			h.update(p, engineA)
			h.missThree(p, engineA, 61*time.Second)
			h.at(81 * time.Second)
			h.request(p)
			h.noProbeOrUpdate()
		})
	})

	t.Run("token invalidated but accepted list retained", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA)
			p.Resolve = true
			h := startEngine(t, nil, p)
			h.missThree(p, engineA, 0)
			h.at(20 * time.Second)
			retired := h.request(p)
			h.session.Reset()
			if h.session.SubmitResolution(retired, []netip.AddrPort{engineC}) {
				t.Fatal("reset did not invalidate the unresolved token")
			}
			h.missThree(p, engineA, 20*time.Second)
			h.at(40 * time.Second)
			req := h.request(p)
			if !h.session.SubmitResolution(req, []netip.AddrPort{engineB}) {
				t.Fatal("live request rejected")
			}
			h.session.Reset()
			h.missThree(p, engineA, 40*time.Second)
			h.at(60 * time.Second)
			h.update(p, engineB)
			h.takeProbe(p, engineB, 60*time.Second)
			h.noRequests()
		})
	})

	t.Run("coalesces while native apply is stalled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA, engineB)
			unblock := make(chan struct{})
			release := sync.OnceFunc(func() { close(unblock) })
			defer release()
			h := startEngine(t, func(_ string, _ netip.AddrPort) error {
				<-unblock
				return nil
			}, p)
			h.missThree(p, engineA, 0)
			h.at(20 * time.Second)
			h.update(p, engineB)
			for range 10 {
				h.session.Reset()
				h.noRequests()
				if h.session.SubmitResolution(ResolveRequest{p.PublicKeyHex, 1}, nil) {
					t.Fatal("accepted a token without a request")
				}
			}
			release()
			synctest.Wait()
			h.takeProbe(p, engineB, 20*time.Second)
			h.noProbeOrUpdate()
		})
	})

	t.Run("retains the backoff level", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := enginePeer(1, engineA)
			h := startEngine(t, nil, p)
			h.missThree(p, engineA, 0)
			h.at(20 * time.Second)
			h.at(22 * time.Second)
			h.session.Reset()
			h.missThree(p, engineA, 22*time.Second)
			h.at(42 * time.Second)
			h.at(52*time.Second - time.Nanosecond)
			h.noProbeOrUpdate()
			h.at(52 * time.Second)
			h.takeProbe(p, engineA, 52*time.Second)
		})
	})
}

// A reset that interrupts the retry probe of the applied endpoint must retry
// that endpoint again instead of restarting the round at the first candidate.
func TestResetDuringRetryKeepsAppliedEndpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB, engineC)
		h := startEngine(t, nil, p)
		h.missThree(p, engineA, 0)
		h.at(20 * time.Second)
		h.update(p, engineB)
		h.takeProbe(p, engineB, 20*time.Second)
		h.at(21 * time.Second)
		h.session.Reset()
		synctest.Wait()
		retry := h.takeProbe(p, engineB, 21*time.Second)
		h.at(22 * time.Second)
		h.session.Reset()
		synctest.Wait()
		checkRetired(t, retry)
		h.takeProbe(p, engineB, 22*time.Second)
		h.noProbeOrUpdate()
	})
}

// A reset while a failed round waits for resolution or backoff gives no verdict
// on the applied endpoint, so the next round probes it again before the others.
// Its marker must say so: the retried address is on trial, the others not yet.
func TestResetAfterFailedRoundRetriesAppliedEndpoint(t *testing.T) {
	for _, resolve := range []bool{true, false} {
		t.Run(map[bool]string{true: "awaiting resolution", false: "backing off"}[resolve], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := enginePeer(1, engineA, engineB)
				p.Resolve = resolve
				h := startEngine(t, nil, p)
				h.missThree(p, engineA, 0)
				h.at(20 * time.Second)
				h.update(p, engineB)
				h.missThree(p, engineB, 20*time.Second)
				h.at(40 * time.Second)
				if resolve {
					h.request(p)
				}
				h.at(42 * time.Second)
				h.session.Reset()
				synctest.Wait()
				h.takeProbe(p, engineB, 42*time.Second)
				expectStatus(h, p, CandidateStatus{engineA, Untried}, CandidateStatus{engineB, Trying})
				h.noProbeOrUpdate()
			})
		})
	}
}

// TestStartRejectsMissingHandshakeReader prevents a nil reader from crashing
// a worker goroutine at the first verdict instead of failing Start, like a nil
// apply does.
func TestStartRejectsMissingHandshakeReader(t *testing.T) {
	p := enginePeer(1, engineA)
	clock := &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)}
	noop := func(string, netip.AddrPort) error { return nil }
	if _, err := Start(clock, engineSource, []PeerConfig{p}, unusedProbe, noop, nil, Log{}); err == nil {
		t.Fatal("Start accepted a nil handshake reader")
	}
	if _, err := Start(clock, engineSource, []PeerConfig{p}, unusedProbe, nil, noHandshake, Log{}); err == nil {
		t.Fatal("Start accepted a nil endpoint updater")
	}
}

// TestSwitchReasonSeparatesNoHandshakeFromMissedProbes: an address that never
// handshook must not be reported like one whose ICMP was lost. Each verdict
// reads the handshake time exactly once: a read per probe would multiply IpcGet
// calls against the lock the UI already polls.
func TestSwitchReasonSeparatesNoHandshakeFromMissedProbes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason string
		store  func(h *engineHarness, p PeerConfig)
	}{
		{"none", "no handshake since the trial began", func(*engineHarness, PeerConfig) {}},
		{"after trial start", "handshake completed but probes missed", func(h *engineHarness, p PeerConfig) {
			h.handshakeAt(p, 3*time.Second)
		}},
		{"before trial start", "no handshake since the trial began", func(h *engineHarness, p PeerConfig) {
			h.handshakeAt(p, -time.Second)
		}},
		// The boundary is strict: a handshake at the very instant the trial
		// began proves nothing about this address, so it reads as none.
		{"at trial start", "no handshake since the trial began", func(h *engineHarness, p PeerConfig) {
			h.handshakeAt(p, 0)
		}},
		{"unreadable", "probes missed, handshake time unreadable", func(h *engineHarness, p PeerConfig) {
			h.handshakes.Store(p.PublicKeyHex, errors.New("ipc"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := enginePeer(1, engineA, engineB)
				h := startEngine(t, nil, p)
				tc.store(h, p)
				h.missThree(p, engineA, 0)
				h.at(20 * time.Second)
				h.update(p, engineB)
				h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ", engineA.String(), engineB.String(), tc.reason)
				if got := h.handshakeReads.Load(); got != 1 {
					t.Fatalf("verdict read the handshake time %d times for one trial, want 1", got)
				}
			})
		})
	}
}

// TestRetriedAppliedAddressCountsOnlyHandshakesSinceItsRetry: after a reset the
// applied address gets a fresh trial; a handshake from the earlier trial must not count.
func TestRetriedAppliedAddressCountsOnlyHandshakesSinceItsRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB)
		h := startEngine(t, nil, p)
		h.takeProbe(p, engineA, 0)
		h.handshakeAt(p, 2*time.Second)
		h.at(4 * time.Second)
		h.session.Reset()
		synctest.Wait()
		h.missThree(p, engineA, 4*time.Second)
		h.at(24 * time.Second)
		h.update(p, engineB)
		h.expectLog("INFO", h.infos, peerName(p.PublicKeyHex), " - Rotation: ", engineA.String(), engineB.String(), "no handshake since the trial began")
		if got := h.handshakeReads.Load(); got != 1 {
			t.Fatalf("verdict read the handshake time %d times for one trial, want 1", got)
		}
	})
}

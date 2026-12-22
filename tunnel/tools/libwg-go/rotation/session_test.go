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

func (tm *engineTimer) C() <-chan time.Time { return tm.ch }

func (tm *engineTimer) Stop() {
	tm.clock.mu.Lock()
	defer tm.clock.mu.Unlock()
	delete(tm.clock.timers, tm)
}

var engineEpoch = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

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
	logs    chan string
}

func enginePeer(n int, candidates ...netip.AddrPort) PeerConfig {
	return PeerConfig{
		PublicKeyHex: fmt.Sprintf("%064x", n),
		Target:       netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + n)}),
		Candidates:   candidates,
		Resolve:      len(candidates) > 1,
	}
}

func startEngine(t *testing.T, rekey time.Duration, apply ApplyEndpoint, peers ...PeerConfig) *engineHarness {
	t.Helper()
	h := &engineHarness{
		t: t, clock: &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)},
		probes: make(chan engineProbe, 16), updates: make(chan engineUpdate, 16), logs: make(chan string, 64),
	}
	log := func(format string, args ...any) { h.logs <- fmt.Sprintf(format, args...) }
	targets := make(map[string]netip.Addr)
	applied := &sync.Map{}
	for _, p := range peers {
		targets[p.PublicKeyHex] = p.Target
		applied.Store(p.Target, p.Candidates[0])
	}
	var err error
	h.session, err = Start(h.clock, engineSource, rekey, peers, func(source, target netip.Addr) (<-chan ProbeReply, func(), error) {
		endpoint, ok := applied.Load(target)
		if source != engineSource || !ok {
			t.Errorf("unexpected probe from %v to %v", source, target)
			return nil, nil, errors.New("unexpected probe addresses")
		}
		p := engineProbe{target, endpoint.(netip.AddrPort), h.clock.Now(), make(chan ProbeReply, 1), make(chan struct{})}
		h.probes <- p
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
	}, Log{Infof: log, Warnf: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.session.Stop)
	synctest.Wait()
	return h
}

// at fires the fake timers at an exact timestamp and waits for all workers to park.
func (h *engineHarness) at(offset time.Duration) {
	h.t.Helper()
	h.clock.mu.Lock()
	target := engineEpoch.Add(offset)
	if target.Before(h.clock.now) {
		h.clock.mu.Unlock()
		h.t.Fatalf("cannot rewind clock to %v", offset)
	}
	h.clock.now = target
	for tm, deadline := range h.clock.timers {
		if !deadline.After(target) {
			tm.ch <- target
			delete(h.clock.timers, tm)
		}
	}
	h.clock.mu.Unlock()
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
		h := startEngine(t, 0, nil, p)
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
	})
}

// TestThreeMissesStartTrialAndRejectRetiredReply prevents premature failover
// and ensures a delayed packet from the old path cannot make a new trial healthy.
func TestThreeMissesStartTrialAndRejectRetiredReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB)
		h := startEngine(t, 0, nil, p)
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
	})
}

// TestTrialDeadlinesAndThreeMisses pins both branches of the first deadline
// and proves only the first probe gets a handshake-sized window.
func TestTrialDeadlinesAndThreeMisses(t *testing.T) {
	for _, tc := range []struct{ rekey, want time.Duration }{{0, 10}, {2, 10}, {5, 10}, {8, 16}} {
		t.Run(fmt.Sprint(tc.rekey), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := enginePeer(1, engineA, engineB, engineC)
				h := startEngine(t, tc.rekey*time.Second, nil, p)
				h.takeProbe(p, engineA, 0)
				deadline := tc.want * time.Second
				for _, offset := range []time.Duration{deadline, deadline + 5*time.Second} {
					h.at(offset - time.Nanosecond)
					h.noProbeOrUpdate()
					h.at(offset)
					h.takeProbe(p, engineA, offset)
					h.noProbeOrUpdate()
				}
				switched := deadline + 10*time.Second
				h.at(switched - time.Nanosecond)
				h.noProbeOrUpdate()
				h.at(switched)
				h.update(p, engineB)
				h.takeProbe(p, engineB, switched)
				for _, offset := range []time.Duration{deadline, deadline + 5*time.Second} {
					h.at(switched + offset - time.Nanosecond)
					h.noProbeOrUpdate()
					h.at(switched + offset)
					h.takeProbe(p, engineB, switched+offset)
					h.noProbeOrUpdate()
				}
				h.at(2*switched - time.Nanosecond)
				h.noProbeOrUpdate()
				h.at(2 * switched)
				h.update(p, engineC)
				h.takeProbe(p, engineC, 2*switched)
			})
		})
	}
}

// TestApplyFailureDoesNotProbeFailedCandidate requires the next successful
// switch to use the last applied endpoint and distinguish update failure.
func TestApplyFailureDoesNotProbeFailedCandidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := enginePeer(1, engineA, engineB, engineC)
		h := startEngine(t, 0, func(_ string, endpoint netip.AddrPort) error {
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
		h.takeProbe(p, engineC, 20*time.Second)
		h.noProbeOrUpdate()
		var logs []string
		for len(h.logs) > 0 {
			logs = append(logs, <-h.logs)
		}
		if !slices.ContainsFunc(logs, func(l string) bool {
			return strings.Contains(l, "update failure") && strings.Contains(l, p.PublicKeyHex) &&
				strings.Contains(l, engineA.String()) && strings.Contains(l, engineC.String())
		}) || !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "endpoint rejected") }) {
			t.Fatalf("missing update error or actual A -> C switch: %v", logs)
		}
	})
}

// TestBlockedPeerDoesNotHoldOtherPeerAndStopJoins requires Stop to retire
// another peer's live ticket before joining a blocked synchronous endpoint update.
func TestBlockedPeerDoesNotHoldOtherPeerAndStopJoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, q := enginePeer(1, engineA, engineB), enginePeer(2, engineC)
		unblock := make(chan struct{})
		release := sync.OnceFunc(func() { close(unblock) })
		defer release()
		h := startEngine(t, 0, func(key string, _ netip.AddrPort) error {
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

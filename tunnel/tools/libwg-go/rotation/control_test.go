/* SPDX-License-Identifier: Apache-2.0 */

// These tests pin the Go wire boundary and shutdown ordering using fake time
// and the real Session workers. They do not exercise the JNI transport.
package rotation

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const controlKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const controlHeader = "198.51.100.1\n"
const controlRow = controlKey + "\t198.51.100.11\t1\t192.0.2.1:51820\n"
const controlSpec = controlHeader + controlRow

// TestControlRejectsMalformedStartWithoutWork prevents a valid first row from
// starting its worker before the entire wire message has been validated.
func TestControlRejectsMalformedStartWithoutWork(t *testing.T) {
	otherKey := strings.Repeat("a", 64)
	var tooMany []string
	for i := 1; i <= 17; i++ {
		tooMany = append(tooMany, fmt.Sprintf("192.0.2.%d:51820", i))
	}
	for _, tt := range []struct{ name, spec string }{
		{"empty", controlHeader},
		{"source", strings.Replace(controlSpec, "198.51.100.1\n", "::1\n", 1)},
		{"legacy header", "198.51.100.1\t4294967295\n" + controlRow},
		{"key length", controlHeader + controlRow[1:]},
		{"key uppercase", controlHeader + strings.ToUpper(controlKey) + controlRow[len(controlKey):]},
		{"key hex digit", controlHeader + "g" + controlRow[1:]},
		{"duplicate key", controlSpec + strings.Replace(controlRow, "198.51.100.11", "198.51.100.12", 1)},
		{"duplicate target", controlSpec + strings.Replace(controlRow, controlKey, otherKey, 1)},
		{"target", controlSpec + otherKey + "\t::1\t1\t192.0.2.2:51820\n"},
		{"resolve flag", controlSpec + otherKey + "\t198.51.100.12\ttrue\t192.0.2.2:51820\n"},
		{"candidate", controlSpec + otherKey + "\t198.51.100.12\t1\t192.0.2.2:51820,example.com:51820\n"},
		{"missing candidates", controlSpec + otherKey + "\t198.51.100.12\t1\t\n"},
		{"mapped IPv6 candidate", controlHeader + strings.Replace(controlRow, "192.0.2.1", "[::ffff:192.0.2.1]", 1)},
		{"zero port", controlHeader + strings.Replace(controlRow, ":51820", ":0", 1)},
		{"port overflow", controlHeader + strings.Replace(controlRow, ":51820", ":65536", 1)},
		{"too many candidates", controlHeader + strings.Replace(controlRow, "192.0.2.1:51820", strings.Join(tooMany, ","), 1)},
		{"missing newline", strings.TrimSuffix(controlSpec, "\n")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clock := &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)}
				c := NewControl(clock, func(netip.Addr, netip.Addr) (<-chan ProbeReply, func(), error) {
					t.Error("invalid settings started probing")
					return nil, nil, nil
				}, func() error { return nil }, func(string, netip.AddrPort) error {
					t.Error("invalid settings applied an endpoint")
					return nil
				}, func(string) (time.Time, error) {
					t.Error("invalid settings read a handshake time")
					return time.Time{}, nil
				}, Log{})
				defer c.Stop()
				if err := c.Start(tt.spec); err == nil {
					t.Error("invalid settings accepted")
				}
				synctest.Wait()
			})
		})
	}
}

// startControlRequest drives a DNS peer with one candidate through three
// misses (10s, 5s, 5s), leaving one claimed resolution request.
func startControlRequest(t *testing.T, c *Control, clock *engineClock) int64 {
	t.Helper()
	if rows, live := c.Poll(); rows != "" || live {
		t.Fatalf("poll before start = (%q, %t), want empty and inactive", rows, live)
	}
	if err := c.Start(controlSpec); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	start := clock.Now()
	for _, elapsed := range []time.Duration{10 * time.Second, 15 * time.Second, 20 * time.Second} {
		clock.setTime(t, start.Add(elapsed))
		synctest.Wait()
	}
	wantPrefix := "request\t" + controlKey + "\t"
	firstPoll, live := c.Poll()
	idText, ok := strings.CutPrefix(firstPoll, wantPrefix)
	idText, hasNewline := strings.CutSuffix(idText, "\n")
	id, err := strconv.ParseInt(idText, 10, 64)
	if !live || !ok || !hasNewline || err != nil || id <= 0 || strconv.FormatInt(id, 10) != idText {
		t.Fatalf("poll = (%q, %t), want %q followed by one positive ID and a newline, and live", firstPoll, live, wantPrefix)
	}
	if rows, live := c.Poll(); rows != "" || !live {
		t.Fatalf("second poll = (%q, %t), want empty and live", rows, live)
	}
	return id
}

// TestControlPollClaimsAndSubmitAcknowledgesOnlyLiveToken pins the ASCII
// request row, retry after malformed input, single use, and stale isolation.
func TestControlPollClaimsAndSubmitAcknowledgesOnlyLiveToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)}
		newControl := func() *Control {
			return NewControl(clock, func(netip.Addr, netip.Addr) (<-chan ProbeReply, func(), error) {
				return nil, nil, nil
			}, func() error { return nil }, func(string, netip.AddrPort) error { return nil }, noHandshake, Log{})
		}
		c := newControl()
		defer c.Stop()
		id := startControlRequest(t, c, clock)
		if err := c.Start(controlSpec); err == nil {
			t.Error("second start accepted")
		}
		for _, tt := range []struct {
			name, key string
			id        int64
		}{
			{"uppercase key", strings.ToUpper(controlKey), id},
			{"63-character key", controlKey[1:], id},
			{"zero ID", controlKey, 0},
		} {
			if accepted, err := c.Submit(tt.key, tt.id, ""); accepted || err == nil {
				t.Errorf("submit with %s = (%t, %v), want (false, error)", tt.name, accepted, err)
			}
		}
		for _, endpoints := range []string{"192.0.2.2:51821", "192.0.2.2:51820,", "[::1]:51820", "example.com:51820"} {
			if accepted, err := c.Submit(controlKey, id, endpoints); accepted || err == nil {
				t.Errorf("malformed submit %q = (%t, %v), want (false, error)", endpoints, accepted, err)
			}
		}
		if accepted, err := c.Submit(controlKey, id, "192.0.2.2:51820"); !accepted || err != nil {
			t.Fatalf("live submit = (%t, %v), want (true, nil)", accepted, err)
		}
		if accepted, err := c.Submit(controlKey, id, ""); accepted || err != nil {
			t.Fatalf("duplicate submit = (%t, %v), want (false, nil)", accepted, err)
		}
		if err := c.Stop(); err != nil {
			t.Fatal(err)
		}
		replacement := newControl()
		defer replacement.Stop()
		newID := startControlRequest(t, replacement, clock)
		if accepted, err := replacement.Submit(controlKey, id, ""); accepted || err != nil {
			t.Fatalf("old control token = (%t, %v), want (false, nil)", accepted, err)
		}
		replacement.Reset()
		if accepted, err := replacement.Submit(controlKey, newID, ""); accepted || err != nil {
			t.Fatalf("pre-reset token = (%t, %v), want (false, nil)", accepted, err)
		}
	})
}

// TestControlStatusListsEveryCandidateWithItsState: the UI depends on order
// and on one state per candidate, and a stopped control must not offer the
// frozen marks of its retired session as live status.
func TestControlStatusListsEveryCandidateWithItsState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)}
		c := NewControl(clock, unusedProbe, func() error { return nil },
			func(string, netip.AddrPort) error { return nil }, noHandshake, Log{})
		defer c.Stop()
		if rows, live := c.Status(); rows != "" || live {
			t.Fatalf("status before start = (%q, %t), want empty and inactive", rows, live)
		}
		if err := c.Start(controlHeader + strings.Replace(controlRow, "192.0.2.1:51820", "192.0.2.1:51820,192.0.2.2:51820", 1)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		want := controlKey + "\t192.0.2.1:51820=trying,192.0.2.2:51820=untried\n"
		if rows, live := c.Status(); rows != want || !live {
			t.Fatalf("status = (%q, %t), want (%q, true)", rows, live, want)
		}
		if err := c.Stop(); err != nil {
			t.Fatal(err)
		}
		if rows, live := c.Status(); rows != "" || live {
			t.Fatalf("status after stop = (%q, %t), want empty and inactive", rows, live)
		}
	})
}

// TestControlPollCarriesProbePassRows: a pass must reach Java on the same poll
// as requests, and only once, or Java would rewrite the last-good record on
// every poll.
func TestControlPollCarriesProbePassRows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)}
		replies := make(chan chan ProbeReply, 1)
		c := NewControl(clock, func(netip.Addr, netip.Addr) (<-chan ProbeReply, func(), error) {
			reply := make(chan ProbeReply, 1)
			replies <- reply
			return reply, func() {}, nil
		}, func() error { return nil }, func(string, netip.AddrPort) error { return nil }, noHandshake, Log{})
		defer c.Stop()
		if err := c.Start(controlSpec); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		(<-replies) <- ProbeReply{At: clock.Now()}
		synctest.Wait()

		want := "pass\t" + controlKey + "\t192.0.2.1:51820\n"
		if rows, live := c.Poll(); rows != want || !live {
			t.Fatalf("poll = (%q, %t), want (%q, true)", rows, live, want)
		}
		if rows, live := c.Poll(); rows != "" || !live {
			t.Fatalf("second poll = (%q, %t), want empty and live", rows, live)
		}
	})
}

// TestControlStopQuiescesBeforeClosingPump ensures both Stop callers wait for
// peer cancellation, while other control calls can observe closure immediately.
func TestControlStopQuiescesBeforeClosingPump(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &engineClock{now: engineEpoch, timers: make(map[*engineTimer]time.Time)}
		exited, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		pumpError := errors.New("pump close failed")
		pumpCalls := 0
		c := NewControl(clock, func(netip.Addr, netip.Addr) (<-chan ProbeReply, func(), error) {
			return nil, func() {
				<-release
				close(exited)
			}, nil
		}, func() error {
			pumpCalls++
			select {
			case <-exited:
			default:
				t.Error("pump stopped before peer retired its probe")
			}
			return pumpError
		}, func(string, netip.AddrPort) error { return nil }, noHandshake, Log{})
		defer c.Stop()
		defer unblock()
		if err := c.Start(controlSpec); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		results := make(chan error, 2)
		for range 2 {
			go func() { results <- c.Stop() }()
		}
		synctest.Wait()
		if err := c.Start(controlSpec); err == nil {
			t.Error("start during stop accepted")
		}
		if accepted, err := c.Submit(controlKey, 1, ""); accepted || err == nil {
			t.Errorf("submit during stop = (%t, %v), want (false, error)", accepted, err)
		}
		if rows, live := c.Poll(); rows != "" || live {
			t.Errorf("poll during stop = (%q, %t), want empty and inactive", rows, live)
		}
		// Reach is covered by the live check above (the same guard as Submit and Reset):
		// the session was cleared under the lock, so Reset finds nothing to reset.
		// Block is covered by synctest, which fails a deadlock as "all goroutines are asleep".
		c.Reset()
		select {
		case err := <-results:
			t.Fatalf("Stop returned before peer cancellation: %v", err)
		default:
		}
		unblock()
		for range 2 {
			if err := <-results; !errors.Is(err, pumpError) {
				t.Errorf("Stop = %v, want %v", err, pumpError)
			}
		}
		if pumpCalls != 1 {
			t.Errorf("stop pump called %d times, want 1", pumpCalls)
		}
	})
}

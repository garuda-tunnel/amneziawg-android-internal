/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrControlNotLive reports that there is no active rotation session.
var ErrControlNotLive = errors.New("rotation control is not live")

// Control owns one handle's rotation session and TUN pump. Its methods are
// safe for concurrent use. A stopped Control cannot be restarted.
type Control struct {
	clock    Clock
	probe    ProbeFunc
	stopPump func() error
	apply    ApplyEndpoint
	log      Log

	mu      sync.Mutex
	session *Session
	ports   map[string]uint16
	done    chan struct{}
	stopErr error
}

// NewControl takes ownership of stopping the pump, even if Start is never
// called. The device owner must call Stop before closing the device.
func NewControl(clock Clock, probe ProbeFunc, stopPump func() error, apply ApplyEndpoint, log Log) *Control {
	return &Control{clock: clock, probe: probe, stopPump: stopPump, apply: apply, log: log}
}

// Start validates the entire ASCII spec before starting any peer. The first
// candidate of each peer must already be applied. A successful start is final.
func (c *Control) Start(spec string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done != nil {
		return ErrControlNotLive
	}
	if c.session != nil {
		return errors.New("rotation already started")
	}
	source, timeout, peers, err := parseRotationSpec(spec)
	if err != nil {
		return err
	}
	session, err := Start(c.clock, source, timeout, peers, c.probe, c.apply, c.log)
	if err != nil {
		return err
	}
	c.session = session
	c.ports = make(map[string]uint16, len(peers))
	for _, peer := range peers {
		c.ports[peer.PublicKeyHex] = peer.Candidates[0].Port()
	}
	return nil
}

// Live reports whether Start succeeded and shutdown has not begun.
func (c *Control) Live() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session != nil
}

// Poll claims pending requests as ASCII rows, or returns empty when none
// are available. Live distinguishes an idle control from an inactive one.
func (c *Control) Poll() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return ""
	}
	var rows strings.Builder
	for _, request := range c.session.PollResolutionRequests() {
		fmt.Fprintf(&rows, "%s\t%d\n", request.PublicKeyHex, request.ID)
	}
	return rows.String()
}

// Submit accepts only a live token. Empty endpoints acknowledge the request
// without replacing candidates. Malformed input cannot consume the token.
func (c *Control) Submit(publicKeyHex string, id int64, endpoints string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return false, ErrControlNotLive
	}
	if !validPublicKey(publicKeyHex) || id <= 0 {
		return false, errors.New("invalid rotation request key or ID")
	}
	var candidates []netip.AddrPort
	if endpoints != "" {
		var err error
		candidates, err = parseCandidateList(endpoints, c.ports[publicKeyHex])
		if err != nil {
			return false, err
		}
	}
	return c.session.SubmitResolution(ResolveRequest{PublicKeyHex: publicKeyHex, ID: id}, candidates), nil
}

// Reset retires pending requests and restarts probing of the applied
// endpoints. It returns false if there is no live session.
func (c *Control) Reset() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return false
	}
	c.session.Reset()
	return true
}

// Stop closes the control to callers, then joins the peers and stops the pump.
// Concurrent or subsequent calls wait for and return the same pump result.
func (c *Control) Stop() error {
	c.mu.Lock()
	if done := c.done; done != nil {
		c.mu.Unlock()
		<-done
		return c.stopErr
	}
	c.done = make(chan struct{})
	session := c.session
	c.session = nil
	c.mu.Unlock()

	if session != nil {
		session.Stop()
	}
	c.stopErr = c.stopPump()
	close(c.done)
	return c.stopErr
}

func parseRotationSpec(spec string) (netip.Addr, time.Duration, []PeerConfig, error) {
	spec, terminated := strings.CutSuffix(spec, "\n")
	header, rows, hasPeers := strings.Cut(spec, "\n")
	if !terminated || !hasPeers {
		return netip.Addr{}, 0, nil, errors.New("rotation spec requires a header and at least one terminated peer row")
	}
	sourceText, timeoutText, separated := strings.Cut(header, "\t")
	source, ipErr := netip.ParseAddr(sourceText)
	seconds, timeoutErr := strconv.ParseUint(timeoutText, 10, 32)
	if !separated || ipErr != nil || !source.Is4() || timeoutErr != nil {
		return netip.Addr{}, 0, nil, errors.New("invalid rotation header")
	}
	var peers []PeerConfig
	for row := range strings.SplitSeq(rows, "\n") {
		fields := strings.SplitN(row, "\t", 4)
		if len(fields) != 4 || !validPublicKey(fields[0]) || (fields[2] != "0" && fields[2] != "1") {
			return netip.Addr{}, 0, nil, errors.New("invalid rotation peer fields")
		}
		target, err := netip.ParseAddr(fields[1])
		if err != nil || !target.Is4() {
			return netip.Addr{}, 0, nil, errors.New("invalid rotation target IPv4 address")
		}
		candidates, err := parseCandidateList(fields[3], 0)
		if err != nil {
			return netip.Addr{}, 0, nil, err
		}
		resolve := fields[2] == "1"
		if !resolve && len(candidates) != 1 {
			return netip.Addr{}, 0, nil, errors.New("literal rotation endpoint requires exactly one candidate")
		}
		// The key is the only retained text; detach it from the JNI buffer.
		peers = append(peers, PeerConfig{PublicKeyHex: strings.Clone(fields[0]), Target: target, Candidates: candidates, Resolve: resolve})
	}
	// Session.Start additionally rejects duplicate keys and targets before
	// launching any workers.
	return source, time.Duration(seconds) * time.Second, peers, nil
}

func validPublicKey(key string) bool {
	return len(key) == 64 && strings.IndexFunc(key, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) < 0
}

func parseCandidateList(text string, port uint16) ([]netip.AddrPort, error) {
	count := strings.Count(text, ",") + 1
	if count > MaxCandidates {
		return nil, errors.New("too many rotation candidates")
	}
	candidates := make([]netip.AddrPort, 0, count)
	for field := range strings.SplitSeq(text, ",") {
		address, err := netip.ParseAddrPort(field)
		if err != nil || !address.Addr().Is4() || address.Port() == 0 {
			return nil, errors.New("rotation candidate requires a numeric IPv4 address and nonzero port")
		}
		if port == 0 {
			port = address.Port()
		} else if address.Port() != port {
			return nil, errors.New("rotation candidate port differs from original endpoint port")
		}
		candidates = append(candidates, address)
	}
	return candidates, nil
}

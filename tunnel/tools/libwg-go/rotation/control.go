/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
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

// Start validates the entire ASCII spec before starting any peer. The wire
// format is one header followed by one or more peer rows:
//
//	<source IPv4> LF
//	<public key> TAB <target IPv4> TAB <DNS flag> TAB <candidates> LF
//
// TAB and LF are literal bytes (0x09 and 0x0a); the final LF is mandatory.
// Each key is exactly 64 lowercase hexadecimal digits. The DNS flag
// is 0 for a literal endpoint (one candidate) or 1 for DNS resolution.
// Candidates are 1–16 comma-separated numeric IPv4:port pairs, without spaces
// and with the same nonzero port. The first candidate must already be applied.
//
// Start may succeed only once. JNI maps nil to 0, [ErrControlNotLive] or
// a missing control to -1, and any other rejection to -2.
func (c *Control) Start(spec string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done != nil {
		return ErrControlNotLive
	}
	if c.session != nil {
		return errors.New("rotation already started")
	}
	source, peers, err := parseRotationSpec(spec)
	if err != nil {
		return err
	}
	session, err := Start(c.clock, source, peers, c.probe, c.apply, c.log)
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

// Poll claims pending resolution requests and probe passes and reports
// liveness in the same snapshot. Each ASCII row is one of:
//
//	request TAB <public key> TAB <request ID> LF
//	pass TAB <public key> TAB <IPv4>:<port> LF
//
// The key is exactly 64 lowercase hexadecimal digits, the ID is a positive
// decimal int64 and the pass endpoint is the numeric address that passed. The
// separators are literal TAB and LF, including a mandatory LF after the last
// row. No rows yields "". JNI returns rows if live (including "" when idle),
// or null if there is no live control.
func (c *Control) Poll() (rows string, live bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return "", false
	}
	var output strings.Builder
	for _, request := range c.session.PollResolutionRequests() {
		fmt.Fprintf(&output, "request\t%s\t%d\n", request.PublicKeyHex, request.ID)
	}
	for _, pass := range c.session.PollProbePasses() {
		fmt.Fprintf(&output, "pass\t%s\t%s\n", pass.PublicKeyHex, pass.Endpoint)
	}
	return output.String(), true
}

// Status reports every peer's applied endpoint and committed candidates with
// their states, one snapshot per peer. Each ASCII row is:
//
//	<public key> TAB <IPv4>:<port> TAB <IPv4>:<port>=<state>[,<IPv4>:<port>=<state>...] LF
//
// The second field is the applied endpoint, which may be outside the list
// after a reset. Candidates keep the engine's list order and each <state> is a
// [CandidateState] word. Peer rows come in no particular order. Liveness comes
// from the control, not from the session, which keeps its last marks after
// Stop. JNI returns rows if live, or null if there is no live control.
func (c *Control) Status() (rows string, live bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return "", false
	}
	var output strings.Builder
	for key, peer := range c.session.Status() {
		fmt.Fprintf(&output, "%s\t%s", key, peer.Applied)
		for i, candidate := range peer.Candidates {
			separator := ","
			if i == 0 {
				separator = "\t"
			}
			fmt.Fprintf(&output, "%s%s=%s", separator, candidate.Endpoint, candidate.State)
		}
		output.WriteByte('\n')
	}
	return output.String(), true
}

// Submit takes the 64-digit lowercase hexadecimal key and positive int64 ID
// from [Control.Poll] as separate arguments. The third argument is ASCII:
//
//	<IPv4>:<port>[,<IPv4>:<port>...]
//
// The list has at most 16 numeric IPv4:port pairs, with the peer's original
// nonzero port, and no spaces, TAB or trailing LF. An empty list acknowledges
// the request without replacing candidates. Malformed input cannot consume it.
//
// JNI maps (true, nil) to 0, (false, nil) for a stale token to 1, a missing
// control or [ErrControlNotLive] to -1, and any other error to -2.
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
// endpoints. It does nothing if there is no live session.
func (c *Control) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != nil {
		c.session.Reset()
	}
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

func parseRotationSpec(spec string) (netip.Addr, []PeerConfig, error) {
	spec, terminated := strings.CutSuffix(spec, "\n")
	header, rows, hasPeers := strings.Cut(spec, "\n")
	if !terminated || !hasPeers {
		return netip.Addr{}, nil, errors.New("rotation spec requires a header and at least one terminated peer row")
	}
	source, ipErr := netip.ParseAddr(header)
	if ipErr != nil || !source.Is4() {
		return netip.Addr{}, nil, errors.New("invalid rotation header")
	}
	var peers []PeerConfig
	for row := range strings.SplitSeq(rows, "\n") {
		fields := strings.SplitN(row, "\t", 4)
		if len(fields) != 4 || !validPublicKey(fields[0]) || (fields[2] != "0" && fields[2] != "1") {
			return netip.Addr{}, nil, errors.New("invalid rotation peer fields")
		}
		target, err := netip.ParseAddr(fields[1])
		if err != nil || !target.Is4() {
			return netip.Addr{}, nil, errors.New("invalid rotation target IPv4 address")
		}
		candidates, err := parseCandidateList(fields[3], 0)
		if err != nil {
			return netip.Addr{}, nil, err
		}
		resolve := fields[2] == "1"
		if !resolve && len(candidates) != 1 {
			return netip.Addr{}, nil, errors.New("literal rotation endpoint requires exactly one candidate")
		}
		// The key is the only retained text; detach it from the JNI buffer.
		peers = append(peers, PeerConfig{PublicKeyHex: strings.Clone(fields[0]), Target: target, Candidates: candidates, Resolve: resolve})
	}
	// Session.Start additionally rejects duplicate keys and targets before
	// launching any workers.
	return source, peers, nil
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

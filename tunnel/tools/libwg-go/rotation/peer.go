/* SPDX-License-Identifier: Apache-2.0 */

package rotation

import (
	"net/netip"
	"time"
)

const (
	healthyInterval = 30 * time.Second
	probeTimeout    = 5 * time.Second
	maxMisses       = 3
)

// Each worker owns its scan position and last applied endpoint.
type rotationPeer struct {
	session *Session
	config  PeerConfig
	applied netip.AddrPort
}

func (p *rotationPeer) run() {
	s := p.session
	reason := "probe failure"
	for _, candidate := range p.config.Candidates {
		if s.stopped() {
			return
		}
		if candidate != p.applied {
			if err := s.apply(p.config.PublicKeyHex, candidate); err != nil {
				if s.log.Warnf != nil {
					s.log.Warnf("rotation peer %s update to %v failed: %v", p.config.PublicKeyHex, candidate, err)
				}
				reason = "update failure"
				continue
			}
			if s.log.Infof != nil {
				s.log.Infof("rotation peer %s switched from %v to %v: %s", p.config.PublicKeyHex, p.applied, candidate, reason)
			}
			p.applied = candidate
		}
		p.probeAddress()
		reason = "probe failure"
	}
	if !s.stopped() && s.log.Warnf != nil {
		s.log.Warnf("rotation peer %s failed a full candidate round", p.config.PublicKeyHex)
	}
}

// The first trial has a longer deadline. After any success, probes return to
// the healthy schedule; a missed probe starts confirmation without an idle gap.
func (p *rotationPeer) probeAddress() {
	s := p.session
	timeout := s.trialTimeout
	for misses := 0; misses < maxMisses && !s.stopped(); {
		sent := s.clock.Now()
		success := p.probeOnce(sent.Add(timeout))
		timeout = probeTimeout
		if !success {
			misses++
			continue
		}
		misses = 0
		timer := s.clock.NewTimer(sent.Add(healthyInterval).Sub(s.clock.Now()))
		select {
		case <-s.stop:
		case <-timer.C():
		}
		timer.Stop()
	}
}

func (p *rotationPeer) probeOnce(deadline time.Time) bool {
	s := p.session
	replies, cancel, err := s.probe(s.source, p.config.Target)
	if err != nil {
		replies = nil
	}
	timer := s.clock.NewTimer(deadline.Sub(s.clock.Now()))
	defer timer.Stop()
	select {
	case <-s.stop:
		if cancel != nil {
			cancel()
		}
	case reply, ok := <-replies:
		if cancel != nil {
			cancel()
		}
		return ok && reply.At.Before(deadline)
	case <-timer.C():
		// Retire before draining: the TUN serializes retirement with delivery.
		// A reply stamped before the deadline wins even if the timer became ready first.
		if cancel != nil {
			cancel()
		}
		select {
		case reply, ok := <-replies:
			return ok && reply.At.Before(deadline)
		default:
		}
	}
	return false
}

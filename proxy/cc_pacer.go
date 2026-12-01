package proxy

import (
	"math"
	"time"

	"github.com/SukkaW/quic-go/congestion"
)

const (
	pacerMinRate          congestion.ByteCount = 65536 // 64 KiB/s floor prevents zero-rate stall
	pacerMaxBurstPackets  congestion.ByteCount = 10
	pacerMaxBurstCap      congestion.ByteCount = 256
	pacerTargetBurstDelay                      = 2 * time.Millisecond
	pacerMaxBurstDelay                         = 10 * time.Millisecond
)

// ratePacer implements a token-bucket pacer driven by an explicit rate in bytes/sec.
// It incorporates two defenses from noq's pacing.rs:
//  1. lastRefill advances only when at least one whole byte of credit is earned, so
//     frequent polling at low rates never discards fractional credit.
//  2. TimeUntilSend waits strictly for the deficit up to the smaller of one packet
//     and bucket capacity, so it never re-arms indefinitely.
type ratePacer struct {
	rateBytesPerSec func() congestion.ByteCount
	maxDatagramSize congestion.ByteCount
	tokens          congestion.ByteCount
	lastRefill      congestion.Time
}

func newRatePacer(maxDatagramSize congestion.ByteCount, rateBytesPerSec func() congestion.ByteCount) *ratePacer {
	p := &ratePacer{
		rateBytesPerSec: rateBytesPerSec,
		maxDatagramSize: maxDatagramSize,
	}
	p.tokens = p.capacity(p.safeRate())
	return p
}

func (p *ratePacer) safeRate() congestion.ByteCount {
	if r := p.rateBytesPerSec(); r >= pacerMinRate {
		return r
	}
	return pacerMinRate
}

func (p *ratePacer) capacity(rate congestion.ByteCount) congestion.ByteCount {
	mtu := max(p.maxDatagramSize, congestion.MinInitialPacketSize)
	bytesIn := func(d time.Duration) congestion.ByteCount {
		ns := uint64(d)
		bw := uint64(rate)
			if ns > math.MaxUint64/bw {
				return pacerMaxBurstCap * mtu
			}
			return congestion.ByteCount(bw * ns / 1_000_000_000)
		}
		target := bytesIn(pacerTargetBurstDelay)
	maxCap := max(bytesIn(pacerMaxBurstDelay), mtu)
	clamped := min(max(target, pacerMaxBurstPackets*mtu), pacerMaxBurstCap*mtu)
	return min(maxCap, clamped)
}

func (p *ratePacer) refill(now congestion.Time, rate congestion.ByteCount) congestion.ByteCount {
	capBytes := p.capacity(rate)
	if p.lastRefill.IsZero() {
		p.tokens = capBytes
		return p.tokens
	}
	if p.tokens > capBytes {
		p.tokens = capBytes
	}
	delta := now.Sub(p.lastRefill)
	if delta <= 0 {
		return p.tokens
	}
	var earned congestion.ByteCount
	ns := uint64(delta)
	bw := uint64(rate)
		if ns > math.MaxUint64/bw {
			earned = capBytes
		} else {
			earned = congestion.ByteCount(bw * ns / 1_000_000_000)
		}
		if earned > 0 {
			p.tokens = min(capBytes, p.tokens+earned)
			// Advance by the exact time spent earning whole bytes so sub-byte remainders carry over.
			if p.tokens >= capBytes {
				p.lastRefill = now
			} else {
				consumed := time.Duration(uint64(earned) * 1_000_000_000 / bw)
				if consumed <= 0 {
					p.lastRefill = now
				} else {
				p.lastRefill = p.lastRefill.Add(consumed)
			}
		}
	}
	return p.tokens
}

func (p *ratePacer) SentPacket(sendTime congestion.Time, size congestion.ByteCount) {
	rate := p.safeRate()
	p.refill(sendTime, rate)
	if p.lastRefill.IsZero() {
		p.lastRefill = sendTime
	}
	if size >= p.tokens {
		p.tokens = 0
	} else {
		p.tokens -= size
	}
}

func (p *ratePacer) Budget(now congestion.Time) congestion.ByteCount {
	return p.refill(now, p.safeRate())
}

func (p *ratePacer) TimeUntilSend() congestion.Time {
	rate := p.safeRate()
	target := min(p.maxDatagramSize, p.capacity(rate))
	if p.lastRefill.IsZero() || p.tokens >= target {
		return 0
	}
		deficit := uint64(target - p.tokens)
		bw := uint64(rate)
		var ns uint64
		if deficit > math.MaxUint64/1_000_000_000 {
			ns = uint64(pacerMaxBurstDelay)
		} else {
			ns = (deficit*1_000_000_000 + bw - 1) / bw
		}
		return p.lastRefill.Add(max(congestion.MinPacingDelay, time.Duration(ns)))
	}

func (p *ratePacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
}

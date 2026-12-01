package proxy

import (
	"math/rand/v2"
	"time"

	"github.com/SukkaW/quic-go/congestion"
)

// BBRv3 congestion controller implementing draft-ietf-ccwg-bbr-07 with dual-timescale
// bandwidth/inflight bounds (bw_hi/bw_lo, inflight_hi/inflight_lo), 4-phase ProbeBW
// (Down -> Cruise -> Refill -> Up), 2% loss threshold, 0.7 beta decrease, and 0.5*BDP ProbeRTT.

const (
	bbr3DefaultIWPackets     = 32
	bbr3MinCwndPackets       = 4
	bbr3StartupPacingGain    = 2.77
	bbr3StartupCwndGain      = 2.0
	bbr3DrainPacingGain      = 0.35
	bbr3ProbeUpPacingGain    = 1.25
	bbr3ProbeUpCwndGain      = 2.25
	bbr3ProbeDownPacingGain  = 0.90
	bbr3ProbeCruiseGain      = 1.0
	bbr3ProbeBWCwndGain      = 2.0
	bbr3PacingMargin         = 0.99
	bbr3LossThresh           = 0.02
	bbr3Beta                 = 0.7
	bbr3Headroom             = 0.15
	bbr3StartupGrowth        = 1.25
	bbr3StartupFullRounds    = 3
	bbr3StartupFullLoss      = 6
	bbr3MinRTTExpiry         = 10 * time.Second
	bbr3ProbeRTTDuration     = 200 * time.Millisecond
	bbr3ProbeRTTCwndGain     = 0.5
	bbr3ProbeWaitBase        = 2 * time.Second
	bbr3ProbeWaitRand        = time.Second
	bbr3MaxProbeRounds       = 63
	bbr3MinProbeRounds       = 2
)

type bbr3Mode int

const (
	bbr3ModeStartup bbr3Mode = iota
	bbr3ModeDrain
	bbr3ModeProbeBWDown
	bbr3ModeProbeBWCruise
	bbr3ModeProbeBWRefill
	bbr3ModeProbeBWUp
	bbr3ModeProbeRTT
)

type bbr3Sender struct {
	rttStats congestion.RTTStatsProvider
	inFlight func() congestion.ByteCount
	pacer    *ratePacer
	sampler  *bwSampler

	mode            bbr3Mode
	maxDatagramSize congestion.ByteCount
	initialCwnd     congestion.ByteCount
	maxCwnd         congestion.ByteCount
	minCwnd         congestion.ByteCount
	cwnd            congestion.ByteCount
	priorCwnd       congestion.ByteCount

	// Round tracking
	roundCount      uint64
	lastSentPacket  congestion.PacketNumber
	currentRoundEnd congestion.PacketNumber
	cwndLimited     bool
	pacingLimited   bool

	// Dual-timescale bandwidth & inflight model
	bwHi       [2]float64 // 2-cycle max delivery rate filter
	bwHiIdx    int
	bwLatest   float64
	bwLo       float64 // 0 means unset (infinity)
	inflightHi congestion.ByteCount
	inflightLo congestion.ByteCount // 0 means unset (infinity)

	// RTT tracking
	minRTT         time.Duration
	minRTTStamp    congestion.Time
	exitingQuiesce bool
	exitProbeRTTAt congestion.Time
	probeRTTRound  bool

	// Startup & ProbeBW cycle state
	fullBWReached    bool
	lastRoundBW      float64
	roundsNoBWGain   int
	lossEventsRound  int
	bytesLostRound   congestion.ByteCount
	lossInRound      bool
	cycleStamp       congestion.Time
	probeWait        time.Duration
	probeRounds      int
	probeMaxRounds   int
	probeUpCnt       congestion.ByteCount
	probeUpRounds    int
	probeUpAcks      congestion.ByteCount
	pacingGain       float64
	cwndGain         float64
	pacingRate       float64 // bytes/sec
	inLossRecovery   bool
	endRecoveryAt    congestion.PacketNumber
}

var _ congestion.CongestionControlEx = (*bbr3Sender)(nil)

func newBBR3Sender(
	rtt congestion.RTTStatsProvider,
	initialMaxDatagramSize congestion.ByteCount,
	inFlight func() congestion.ByteCount,
	iwPackets int,
) *bbr3Sender {
	if iwPackets <= 0 {
		iwPackets = bbr3DefaultIWPackets
	}
	initialCwnd := congestion.ByteCount(iwPackets) * initialMaxDatagramSize
	maxCwnd := congestion.MaxCongestionWindowPackets * initialMaxDatagramSize
	minCwnd := bbr3MinCwndPackets * initialMaxDatagramSize

	b := &bbr3Sender{
		rttStats:        rtt,
		inFlight:        inFlight,
		sampler:         newBWSampler(true),
		mode:            bbr3ModeStartup,
		maxDatagramSize: initialMaxDatagramSize,
		initialCwnd:     initialCwnd,
		maxCwnd:         maxCwnd,
		minCwnd:         minCwnd,
		cwnd:            initialCwnd,
		priorCwnd:       initialCwnd,
		lastSentPacket:  congestion.InvalidPacketNumber,
		currentRoundEnd: congestion.InvalidPacketNumber,
		endRecoveryAt:   congestion.InvalidPacketNumber,
		pacingGain:      bbr3StartupPacingGain,
		cwndGain:        bbr3StartupCwndGain,
	}
	b.pacer = newRatePacer(initialMaxDatagramSize, b.pacerRate)
	return b
}

func (b *bbr3Sender) currentInFlight() congestion.ByteCount {
	if b.inFlight != nil {
		return b.inFlight()
	}
	return 0
}

func (b *bbr3Sender) getMinRTT() time.Duration {
	if b.minRTT > 0 {
		return b.minRTT
	}
	if b.rttStats != nil {
		if r := b.rttStats.MinRTT(); r > 0 {
			return r
		}
	}
	return 100 * time.Millisecond
}

func (b *bbr3Sender) maxBW() float64 {
	return max(b.bwHi[0], b.bwHi[1])
}

func (b *bbr3Sender) effectiveBW() float64 {
	bw := b.maxBW()
	if b.bwLo > 0 && (bw == 0 || b.bwLo < bw) {
		bw = b.bwLo
	}
	return bw
}

func (b *bbr3Sender) advanceBWFilter() {
	b.bwHiIdx = (b.bwHiIdx + 1) % 2
	b.bwHi[b.bwHiIdx] = 0
}

func (b *bbr3Sender) bdp(bw, gain float64) congestion.ByteCount {
	if bw <= 0 {
		return congestion.ByteCount(gain * float64(b.initialCwnd))
	}
	return congestion.ByteCount(gain * bw * b.getMinRTT().Seconds())
}

func (b *bbr3Sender) inflightWithHeadroom() congestion.ByteCount {
	if b.inflightHi == 0 {
		return b.maxCwnd
	}
	headroom := max(congestion.ByteCount(float64(b.inflightHi)*bbr3Headroom), b.maxDatagramSize)
	if b.inflightHi <= headroom+b.minCwnd {
		return b.minCwnd
	}
	return b.inflightHi - headroom
}

func (b *bbr3Sender) pacerRate() congestion.ByteCount {
	rate := b.pacingRate
	if rate <= 0 {
		rate = bbr3StartupPacingGain * float64(b.initialCwnd) / b.getMinRTT().Seconds()
	}
	if rate < float64(pacerMinRate) {
		return pacerMinRate
	}
	return congestion.ByteCount(rate)
}

func (b *bbr3Sender) TimeUntilSend() congestion.Time          { return b.pacer.TimeUntilSend() }
func (b *bbr3Sender) HasPacingBudget(now congestion.Time) bool {
	ok := b.pacer.Budget(now) >= b.maxDatagramSize
	if !ok {
		b.pacingLimited = true
	}
	return ok
}
func (b *bbr3Sender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *bbr3Sender) GetCongestionWindow() congestion.ByteCount {
	if b.mode == bbr3ModeProbeRTT {
		return b.probeRTTCwnd()
	}
	return b.cwnd
}

func (b *bbr3Sender) probeRTTCwnd() congestion.ByteCount {
	return max(b.minCwnd, b.bdp(b.effectiveBW(), bbr3ProbeRTTCwndGain))
}

func (b *bbr3Sender) MaybeExitSlowStart()                                            {}
func (b *bbr3Sender) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount)    {}
func (b *bbr3Sender) OnCongestionEvent(congestion.PacketNumber)                      {}
func (b *bbr3Sender) OnSpuriousLoss(congestion.PacketNumber)                         {}
func (b *bbr3Sender) OnCwndLimited()                                                 { b.cwndLimited = true }

func (b *bbr3Sender) OnPacketSent(sentTime congestion.Time, pn congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool) {
	b.OnPacketSentEx(sentTime, congestion.PacketNumberSpaceAppData, pn, bytes, isRetransmittable, b.currentInFlight())
}

func (b *bbr3Sender) OnPacketSentEx(
	sentTime congestion.Time,
	_ congestion.PacketNumberSpace,
	pn congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
	bytesInFlight congestion.ByteCount,
) {
	b.pacer.SentPacket(sentTime, bytes)
	if !isRetransmittable {
		return
	}
	b.lastSentPacket = pn
	if bytesInFlight <= bytes {
		b.exitingQuiesce = true
	}
	b.sampler.onPacketSent(sentTime, pn, bytes, bytesInFlight)
}

func (b *bbr3Sender) SetMaxDatagramSize(s congestion.ByteCount) {
	if s <= 0 || s == b.maxDatagramSize {
		return
	}
	old := b.maxDatagramSize
	scale := func(w congestion.ByteCount) congestion.ByteCount {
		return congestion.ByteCount(uint64(w) * uint64(s) / uint64(old))
	}
	b.maxDatagramSize = s
	b.initialCwnd = scale(b.initialCwnd)
	b.maxCwnd = scale(b.maxCwnd)
	b.minCwnd = bbr3MinCwndPackets * s
	b.cwnd = min(b.maxCwnd, max(b.cwnd, b.minCwnd))
	b.pacer.SetMaxDatagramSize(s)
}

func (b *bbr3Sender) isInflightTooHigh(bytesLost, txInFlight congestion.ByteCount) bool {
	return txInFlight > 0 && float64(bytesLost) > float64(txInFlight)*bbr3LossThresh
}

func (b *bbr3Sender) OnCongestionEventEx(
	_ congestion.PacketNumberSpace,
	priorInFlight, bytesInFlight congestion.ByteCount,
	eventTime congestion.Time,
	acked []congestion.AckedPacketInfo,
	lost []congestion.LostPacketInfo,
	_ bool,
) {
	pipeTarget := b.GetCongestionWindow()
	if b.fullBWReached {
		pipeTarget = min(pipeTarget, max(b.minCwnd, b.bdp(b.effectiveBW(), 1.0)))
	}
	appLimitedNow := !b.cwndLimited && !b.pacingLimited && priorInFlight+2*b.maxDatagramSize < pipeTarget
	if appLimitedNow {
		b.sampler.onAppLimited()
	}
	b.cwndLimited = false
	b.pacingLimited = false

	var isRoundStart bool
	var lastAcked congestion.PacketNumber
	if len(acked) > 0 {
		lastAcked = acked[len(acked)-1].PacketNumber
		if b.currentRoundEnd == congestion.InvalidPacketNumber || lastAcked > b.currentRoundEnd {
			b.roundCount++
			b.currentRoundEnd = b.lastSentPacket
			isRoundStart = true
		}
	}

	ackedBefore := b.sampler.totalAcked
	lostBefore := b.sampler.totalLost
	sample := b.sampler.onAckEvent(eventTime, acked, lost, b.maxBW(), b.roundCount)
	if appLimitedNow {
		sample.isAppLimited = true
	}
	bytesAcked := b.sampler.totalAcked - ackedBefore
	bytesLost := b.sampler.totalLost - lostBefore

	// Update RTT model.
	var minRTTExpired bool
	if sample.minRTT < time.Duration(1<<63-1) {
		minRTTExpired = b.minRTT > 0 && eventTime.After(b.minRTTStamp.Add(bbr3MinRTTExpiry))
		if minRTTExpired || sample.minRTT < b.minRTT || b.minRTT == 0 {
			b.minRTT = sample.minRTT
			b.minRTTStamp = eventTime
		}
	}

	// Update bandwidth estimates.
	if isRoundStart {
		b.bwLatest = sample.bandwidth
	} else if sample.bandwidth > b.bwLatest {
		b.bwLatest = sample.bandwidth
	}
	if bytesAcked > 0 && sample.bandwidth > 0 {
		if !sample.isAppLimited || sample.bandwidth >= b.maxBW() {
			if sample.bandwidth > b.bwHi[b.bwHiIdx] {
				b.bwHi[b.bwHiIdx] = sample.bandwidth
			}
		}
	}

	// Track per-round loss and loss recovery.
	hasLoss := len(lost) > 0
	if hasLoss {
		b.lossEventsRound++
		b.bytesLostRound += bytesLost
		b.lossInRound = true
		if !b.inLossRecovery {
			b.inLossRecovery = true
			b.priorCwnd = b.cwnd
			b.endRecoveryAt = b.lastSentPacket
		}
	} else if b.inLossRecovery && len(acked) > 0 && lastAcked > b.endRecoveryAt {
		b.inLossRecovery = false
	}

	txInFlight := priorInFlight
	if sample.hasSendState && sample.lastInFlight > txInFlight {
		txInFlight = sample.lastInFlight
	}
	tooHigh := hasLoss && b.isInflightTooHigh(b.bytesLostRound, txInFlight)

	// State transitions & bounds updates.
	switch b.mode {
	case bbr3ModeStartup:
		if isRoundStart {
			b.checkStartupDone(sample, txInFlight)
		}
		if b.fullBWReached {
			b.enterDrain()
		}
	case bbr3ModeDrain:
		if bytesInFlight <= b.bdp(b.effectiveBW(), 1.0) {
			b.enterProbeBWCruise(eventTime)
		}
	case bbr3ModeProbeBWDown, bbr3ModeProbeBWCruise, bbr3ModeProbeBWRefill, bbr3ModeProbeBWUp:
		b.updateProbeBW(eventTime, isRoundStart, sample.isAppLimited, priorInFlight, bytesInFlight, bytesAcked, tooHigh)
	}

	// Adapt short-term lower bounds (bw_lo, inflight_lo) when loss exceeds LossThresh.
	if tooHigh && b.mode != bbr3ModeStartup {
		b.adaptLowerBounds(bytesInFlight)
	}

	b.maybeProbeRTT(eventTime, isRoundStart, minRTTExpired, bytesInFlight)

	b.updatePacingRate()
	b.updateCwnd(bytesAcked, bytesInFlight, sample.extraAcked)

	if isRoundStart {
		b.lossEventsRound = 0
		b.bytesLostRound = 0
		b.lossInRound = false
	}
}

func (b *bbr3Sender) checkStartupDone(sample bwSample, txInFlight congestion.ByteCount) {
	if !sample.isAppLimited {
		bw := b.maxBW()
		if bw >= b.lastRoundBW*bbr3StartupGrowth {
			b.lastRoundBW = bw
			b.roundsNoBWGain = 0
		} else {
			b.roundsNoBWGain++
		}
		if b.roundsNoBWGain >= bbr3StartupFullRounds {
			b.fullBWReached = true
		}
	}
	if b.lossEventsRound >= bbr3StartupFullLoss && b.isInflightTooHigh(b.bytesLostRound, txInFlight) {
		b.fullBWReached = true
		b.inflightHi = max(b.bdp(b.maxBW(), 1.0), txInFlight)
	}
}

func (b *bbr3Sender) enterDrain() {
	b.mode = bbr3ModeDrain
	b.pacingGain = bbr3DrainPacingGain
	b.cwndGain = bbr3StartupCwndGain
}

func (b *bbr3Sender) enterProbeBWDown(now congestion.Time) {
	b.mode = bbr3ModeProbeBWDown
	b.pacingGain = bbr3ProbeDownPacingGain
	b.cwndGain = bbr3ProbeBWCwndGain
	b.cycleStamp = now
	b.probeUpRounds = 0
}

func (b *bbr3Sender) enterProbeBWCruise(now congestion.Time) {
	b.mode = bbr3ModeProbeBWCruise
	b.pacingGain = bbr3ProbeCruiseGain
	b.cwndGain = bbr3ProbeBWCwndGain
	b.cycleStamp = now
	b.bwLo = 0
	b.inflightLo = 0
	b.probeRounds = 0
	b.probeWait = bbr3ProbeWaitBase + time.Duration(rand.Int64N(int64(bbr3ProbeWaitRand)))
	// Reno-coexistence round cap: probe no later than ~BDP/2 rounds (clamped to [2, 63]).
	bdpPkts := int(b.bdp(b.maxBW(), 1.0) / max(b.maxDatagramSize, 1))
	renoCap := min(max(bdpPkts/2, bbr3MinProbeRounds), bbr3MaxProbeRounds)
	b.probeMaxRounds = bbr3MinProbeRounds + rand.IntN(max(renoCap-bbr3MinProbeRounds+1, 1))
}

func (b *bbr3Sender) enterProbeBWRefill(now congestion.Time) {
	b.mode = bbr3ModeProbeBWRefill
	b.pacingGain = bbr3ProbeCruiseGain
	b.cwndGain = bbr3ProbeBWCwndGain
	b.cycleStamp = now
	b.bwLo = 0
	b.inflightLo = 0
	b.probeUpCnt = 0
	b.probeUpRounds = 0
	b.probeUpAcks = 0
	b.advanceBWFilter()
}

func (b *bbr3Sender) enterProbeBWUp(now congestion.Time) {
	b.mode = bbr3ModeProbeBWUp
	b.pacingGain = bbr3ProbeUpPacingGain
	b.cwndGain = bbr3ProbeUpCwndGain
	b.cycleStamp = now
	b.probeUpRounds = 0
	b.probeUpAcks = 0
	b.probeUpCnt = max(b.cwnd/max(b.maxDatagramSize, 1), 1)
}

func (b *bbr3Sender) updateProbeBW(
	now congestion.Time,
	isRoundStart, isAppLimited bool,
	priorInFlight, bytesInFlight, bytesAcked congestion.ByteCount,
	tooHigh bool,
) {
	if isRoundStart {
		b.probeRounds++
	}
	switch b.mode {
	case bbr3ModeProbeBWDown:
		if isRoundStart && (bytesInFlight <= b.bdp(b.effectiveBW(), 1.0) || bytesInFlight <= b.inflightWithHeadroom()) {
			b.enterProbeBWCruise(now)
		} else if now.Sub(b.cycleStamp) >= b.getMinRTT() && bytesInFlight <= b.bdp(b.effectiveBW(), 1.0) {
			b.enterProbeBWCruise(now)
		}
	case bbr3ModeProbeBWCruise:
		if isAppLimited {
			return
		}
		if now.Sub(b.cycleStamp) >= b.probeWait || b.probeRounds >= b.probeMaxRounds {
			b.enterProbeBWRefill(now)
		}
	case bbr3ModeProbeBWRefill:
		if isRoundStart {
			b.enterProbeBWUp(now)
		}
	case bbr3ModeProbeBWUp:
		if tooHigh {
			b.inflightHi = max(b.bdp(b.maxBW(), 1.0), priorInFlight)
			b.enterProbeBWDown(now)
			return
		}
		// Raise inflight_hi exponentially when probing cleanly near the ceiling.
		if b.inflightHi > 0 && priorInFlight >= b.inflightHi {
			b.probeUpAcks += bytesAcked
			if isRoundStart {
				b.probeUpRounds++
			}
			deltaPkts := congestion.ByteCount(1) << min(b.probeUpRounds, 10)
			if b.probeUpAcks >= b.maxDatagramSize {
				inc := min(b.probeUpAcks, deltaPkts*b.maxDatagramSize)
				b.inflightHi = min(b.maxCwnd, b.inflightHi+inc)
				b.probeUpAcks -= inc
			}
		}
		minRTT := b.getMinRTT()
		if now.Sub(b.cycleStamp) >= minRTT &&
			(priorInFlight >= b.bdp(b.maxBW(), bbr3ProbeUpPacingGain) || isAppLimited) {
			b.enterProbeBWDown(now)
		}
	}
}

func (b *bbr3Sender) adaptLowerBounds(bytesInFlight congestion.ByteCount) {
	if b.bwLo == 0 {
		b.bwLo = b.maxBW()
	}
	b.bwLo = max(b.bwLatest, b.bwLo*bbr3Beta)
	if b.inflightLo == 0 {
		b.inflightLo = max(b.cwnd, bytesInFlight)
	}
	b.inflightLo = max(b.minCwnd, congestion.ByteCount(float64(b.inflightLo)*bbr3Beta))
}

func (b *bbr3Sender) maybeProbeRTT(now congestion.Time, isRoundStart, minRTTExpired bool, bytesInFlight congestion.ByteCount) {
	if minRTTExpired && !b.exitingQuiesce && b.mode != bbr3ModeProbeRTT {
		b.mode = bbr3ModeProbeRTT
		b.pacingGain = 1.0
		b.exitProbeRTTAt = 0
	}
	if b.mode == bbr3ModeProbeRTT {
		b.sampler.onAppLimited()
		if b.exitProbeRTTAt.IsZero() {
			if bytesInFlight <= b.probeRTTCwnd()+b.maxDatagramSize {
				b.exitProbeRTTAt = now.Add(bbr3ProbeRTTDuration)
				b.probeRTTRound = false
			}
		} else {
			if isRoundStart {
				b.probeRTTRound = true
			}
			if !now.Before(b.exitProbeRTTAt) && b.probeRTTRound {
				b.minRTTStamp = now
				if !b.fullBWReached {
					b.mode = bbr3ModeStartup
					b.pacingGain = bbr3StartupPacingGain
					b.cwndGain = bbr3StartupCwndGain
				} else {
					b.enterProbeBWCruise(now)
				}
			}
		}
	}
	b.exitingQuiesce = false
}

func (b *bbr3Sender) updatePacingRate() {
	bw := b.effectiveBW()
	if bw <= 0 {
		return
	}
	target := b.pacingGain * bw * bbr3PacingMargin
	if b.fullBWReached {
		b.pacingRate = target
		return
	}
	if b.pacingRate == 0 {
		b.pacingRate = bbr3StartupPacingGain * float64(b.initialCwnd) / b.getMinRTT().Seconds()
	}
	if target > b.pacingRate {
		b.pacingRate = target
	}
}

func (b *bbr3Sender) updateCwnd(bytesAcked, bytesInFlight, extraAcked congestion.ByteCount) {
	if b.mode == bbr3ModeProbeRTT {
		return
	}
	target := b.bdp(b.effectiveBW(), b.cwndGain)
	if b.fullBWReached {
		target += congestion.ByteCount(b.sampler.maxAckHeight.get())
	} else {
		target += extraAcked
	}
	if b.fullBWReached {
		b.cwnd = min(target, b.cwnd+bytesAcked)
	} else if b.cwnd < target || b.sampler.totalAcked < b.initialCwnd {
		b.cwnd += bytesAcked
	}

	// Enforce inflight_hi / inflight_lo bounds outside Startup.
	if b.mode == bbr3ModeProbeBWCruise || b.mode == bbr3ModeProbeBWDown {
		if b.inflightHi > 0 {
			b.cwnd = min(b.cwnd, b.inflightWithHeadroom())
		}
	} else if b.mode == bbr3ModeProbeBWUp && b.inflightHi > 0 {
		b.cwnd = min(b.cwnd, b.inflightHi)
	}
	if b.inflightLo > 0 {
		b.cwnd = min(b.cwnd, max(b.inflightLo, bytesInFlight+bytesAcked))
	}
	b.cwnd = min(b.maxCwnd, max(b.cwnd, b.minCwnd))
}

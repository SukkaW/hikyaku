package proxy

import (
	"math/rand/v2"
	"time"

	"github.com/SukkaW/quic-go/congestion"
)

// BBRv1 congestion controller adapted for quic-go's CongestionControlEx interface.
// Supports standard and conservative profiles and reads live bytesInFlight from quic-go
// so internal packet drops (DropPackets, QueueProbePacket, MTU probes) never cause drift.

type bbr1Profile int

const (
	bbr1Standard bbr1Profile = iota
	bbr1Conservative
)

const (
	bbr1DefaultIWPackets  = 32
	bbr1MinCwndPackets    = 4
	bbr1HighGain          = 2.885 // 2 / ln(2)
	bbr1HighCwndGain      = 2.0
	bbr1MinRTTExpiry      = 10 * time.Second
	bbr1ProbeRTTDuration  = 200 * time.Millisecond
	bbr1StartupGrowth     = 1.25
	bbr1StartupFullLoss   = 8
	bbr1StartupLossThresh = 0.02
	bbr1GainCycleLen      = 8
	bbr1BWWindowRounds    = bbr1GainCycleLen + 2
	bbr1AckHeightWindow   = 10
)

var bbr1ProbeBWGains = [bbr1GainCycleLen]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

type bbr1Mode int

const (
	bbr1ModeStartup bbr1Mode = iota
	bbr1ModeDrain
	bbr1ModeProbeBW
	bbr1ModeProbeRTT
)

type bbr1Recovery int

const (
	bbr1RecoveryNone bbr1Recovery = iota
	bbr1RecoveryConservation
	bbr1RecoveryGrowth
)

// windowedMax tracks the maximum float64 value over a sliding round-trip window
// (Kathleen Nichols's 3-sample windowed max filter).
type windowedMax struct {
	window uint64
	best   [3]struct {
		val   float64
		round uint64
	}
}

func (w *windowedMax) update(val float64, round uint64) {
	if w.best[0].val == 0 || val >= w.best[0].val || round-w.best[2].round > w.window {
		w.reset(val, round)
		return
	}
	if val >= w.best[1].val {
		w.best[1] = struct {
			val   float64
			round uint64
		}{val, round}
		w.best[2] = w.best[1]
	} else if val >= w.best[2].val {
		w.best[2] = struct {
			val   float64
			round uint64
		}{val, round}
	}
	if round-w.best[0].round > w.window {
		w.best[0], w.best[1], w.best[2] = w.best[1], w.best[2], struct {
			val   float64
			round uint64
		}{val, round}
		if round-w.best[0].round > w.window {
			w.best[0], w.best[1], w.best[2] = w.best[1], w.best[2], struct {
				val   float64
				round uint64
			}{val, round}
		}
		return
	}
	if w.best[1].val == w.best[0].val && round-w.best[1].round > w.window>>2 {
		w.best[1] = struct {
			val   float64
			round uint64
		}{val, round}
		w.best[2] = w.best[1]
		return
	}
	if w.best[2].val == w.best[1].val && round-w.best[2].round > w.window>>1 {
		w.best[2] = struct {
			val   float64
			round uint64
		}{val, round}
	}
}

func (w *windowedMax) reset(val float64, round uint64) {
	for i := range w.best {
		w.best[i] = struct {
			val   float64
			round uint64
		}{val, round}
	}
}

func (w *windowedMax) get() float64 { return w.best[0].val }

// bwPacketState records cumulative delivery state at the moment a packet was sent.
type bwPacketState struct {
	sentTime          congestion.Time
	size              congestion.ByteCount
	totalBytesSent    congestion.ByteCount
	totalBytesAcked   congestion.ByteCount
	totalBytesLost    congestion.ByteCount
	bytesInFlight     congestion.ByteCount
	lastAckedSendTime congestion.Time
	lastAckedAckTime  congestion.Time
	isAppLimited      bool
}

type bwSampler struct {
	totalSent         congestion.ByteCount
	totalAcked        congestion.ByteCount
	totalLost         congestion.ByteCount
	lastSentPacket    congestion.PacketNumber
	lastAckedSendTime congestion.Time
	lastAckedAckTime  congestion.Time
	endOfAppLimited   congestion.PacketNumber
	isAppLimited      bool

	packets map[congestion.PacketNumber]bwPacketState

	// ACK aggregation tracking
	aggEpochStart     congestion.Time
	aggEpochBytes     congestion.ByteCount
	maxAckHeight      windowedMax
	avoidOverestimate bool
}

func newBWSampler(avoidOverestimate bool) *bwSampler {
	return &bwSampler{
		lastSentPacket:    congestion.InvalidPacketNumber,
		endOfAppLimited:   congestion.InvalidPacketNumber,
		packets:           make(map[congestion.PacketNumber]bwPacketState, 256),
		maxAckHeight:      windowedMax{window: bbr1AckHeightWindow},
		avoidOverestimate: avoidOverestimate,
	}
}

func (s *bwSampler) onAppLimited() {
	s.isAppLimited = true
	s.endOfAppLimited = s.lastSentPacket
}

func (s *bwSampler) onPacketSent(sentTime congestion.Time, pn congestion.PacketNumber, bytes, bytesInFlight congestion.ByteCount) {
	s.lastSentPacket = pn
	s.totalSent += bytes
	if bytesInFlight <= bytes {
		// First packet after idle: seed delivery reference timestamps.
		s.lastAckedAckTime = sentTime
		s.lastAckedSendTime = sentTime
	}
	s.packets[pn] = bwPacketState{
		sentTime:          sentTime,
		size:              bytes,
		totalBytesSent:    s.totalSent,
		totalBytesAcked:   s.totalAcked,
		totalBytesLost:    s.totalLost,
		bytesInFlight:     bytesInFlight,
		lastAckedSendTime: s.lastAckedSendTime,
		lastAckedAckTime:  s.lastAckedAckTime,
		isAppLimited:      s.isAppLimited,
	}
}

type bwSample struct {
	bandwidth    float64 // bytes/sec
	minRTT       time.Duration
	extraAcked   congestion.ByteCount
	isAppLimited bool
	lastInFlight congestion.ByteCount
	hasSendState bool
}

func (s *bwSampler) onAckEvent(
	eventTime congestion.Time,
	acked []congestion.AckedPacketInfo,
	lost []congestion.LostPacketInfo,
	maxBW float64,
	round uint64,
) bwSample {
	var out bwSample
	out.minRTT = time.Duration(1<<63 - 1)
	priorAcked := s.totalAcked

	for _, l := range lost {
		s.totalLost += l.BytesLost
		if st, ok := s.packets[l.PacketNumber]; ok {
			out.lastInFlight = st.bytesInFlight
			out.hasSendState = true
			delete(s.packets, l.PacketNumber)
		}
	}

		var maxSampleBW float64
		appLimitedAll := true
		var ackedBytes congestion.ByteCount
		for _, a := range acked {
			s.totalAcked += a.BytesAcked
			ackedBytes += a.BytesAcked
		}
		for _, a := range acked {
			st, ok := s.packets[a.PacketNumber]
			if !ok {
				continue
			}
			delete(s.packets, a.PacketNumber)
			if s.isAppLimited && s.endOfAppLimited != congestion.InvalidPacketNumber && a.PacketNumber > s.endOfAppLimited {
				s.isAppLimited = false
			}
			s.lastAckedSendTime = st.sentTime
			s.lastAckedAckTime = eventTime
			out.lastInFlight = st.bytesInFlight
			out.hasSendState = true
			if !st.isAppLimited {
				appLimitedAll = false
			}
			if rtt := eventTime.Sub(st.sentTime); rtt > 0 && rtt < out.minRTT {
				out.minRTT = rtt
			}
			delivered := s.totalAcked - st.totalBytesAcked
			sendDelta := st.sentTime.Sub(st.lastAckedSendTime)
			ackDelta := eventTime.Sub(st.lastAckedAckTime)
			interval := max(sendDelta, ackDelta)
			var rate float64
			if interval > 0 && delivered > 0 {
				rate = float64(delivered) / interval.Seconds()
			}
			if rate > maxSampleBW {
				maxSampleBW = rate
			}
		}

	out.bandwidth = maxSampleBW
	out.isAppLimited = appLimitedAll
	if s.totalAcked > priorAcked && maxBW > 0 {
		out.extraAcked = s.updateAckAggregation(eventTime, ackedBytes, maxBW, round)
	}
	// Prune very old unacked entries if the map grows unexpectedly.
	if len(s.packets) > 4096 {
		var cutoff congestion.PacketNumber
		if len(acked) > 0 {
			cutoff = acked[len(acked)-1].PacketNumber
		} else if len(lost) > 0 {
			cutoff = lost[len(lost)-1].PacketNumber
		}
		if cutoff > 2048 {
			minKeep := cutoff - 2048
			for pn := range s.packets {
				if pn < minKeep {
					delete(s.packets, pn)
				}
			}
		}
	}
	return out
}

func (s *bwSampler) updateAckAggregation(now congestion.Time, ackedBytes congestion.ByteCount, estBW float64, round uint64) congestion.ByteCount {
	if s.aggEpochStart.IsZero() {
		s.aggEpochStart = now
		s.aggEpochBytes = ackedBytes
		return 0
	}
		expected := congestion.ByteCount(estBW * now.Sub(s.aggEpochStart).Seconds())
		if s.aggEpochBytes <= expected {
			s.aggEpochStart = now
			s.aggEpochBytes = ackedBytes
			return 0
		}
		s.aggEpochBytes += ackedBytes
		if s.aggEpochBytes <= expected {
			return 0
		}
		extra := s.aggEpochBytes - expected
		s.maxAckHeight.update(float64(extra), round)
		return extra
	}

type bbr1Sender struct {
	rttStats congestion.RTTStatsProvider
	inFlight func() congestion.ByteCount
	pacer    *ratePacer
	sampler  *bwSampler

	mode             bbr1Mode
	recovery         bbr1Recovery
	endRecoveryAt    congestion.PacketNumber
	recoveryWindow   congestion.ByteCount
	roundCount       uint64
	lastSentPacket   congestion.PacketNumber
	currentRoundEnd  congestion.PacketNumber
	lossEventsRound  uint64
	bytesLostRound   congestion.ByteCount
	maxBW            windowedMax
	minRTT           time.Duration
	minRTTStamp      congestion.Time
	cwnd             congestion.ByteCount
	initialCwnd      congestion.ByteCount
	maxCwnd          congestion.ByteCount
	minCwnd          congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	pacingRate       float64 // bytes/sec
	pacingGain       float64
	cwndGain         float64
	highGain         float64
	highCwndGain     float64
	drainGain        float64
	cwndGainConst    float64
	numStartupRounds int64
	drainToTarget    bool
	detectOvershoot  bool
	overshootLost    congestion.ByteCount
	cycleOffset      int
	lastCycleStart   congestion.Time
	fullBWReached    bool
	roundsNoBWGain   int64
	lastRoundBW      float64
	exitingQuiesce   bool
		exitProbeRTTAt   congestion.Time
		probeRTTRound    bool
		hasNonAppLim     bool
		cwndLimited      bool
		pacingLimited    bool
	}

var _ congestion.CongestionControlEx = (*bbr1Sender)(nil)

func newBBR1Sender(
	rtt congestion.RTTStatsProvider,
	initialMaxDatagramSize congestion.ByteCount,
	inFlight func() congestion.ByteCount,
	profile bbr1Profile,
	iwPackets int,
) *bbr1Sender {
	if iwPackets <= 0 {
		iwPackets = bbr1DefaultIWPackets
	}
	initialCwnd := congestion.ByteCount(iwPackets) * initialMaxDatagramSize
	maxCwnd := congestion.MaxCongestionWindowPackets * initialMaxDatagramSize
	minCwnd := bbr1MinCwndPackets * initialMaxDatagramSize

	b := &bbr1Sender{
		rttStats:         rtt,
		inFlight:         inFlight,
		mode:             bbr1ModeStartup,
		recovery:         bbr1RecoveryNone,
		endRecoveryAt:    congestion.InvalidPacketNumber,
		recoveryWindow:   maxCwnd,
		lastSentPacket:   congestion.InvalidPacketNumber,
		currentRoundEnd:  congestion.InvalidPacketNumber,
		maxBW:            windowedMax{window: bbr1BWWindowRounds},
		cwnd:             initialCwnd,
		initialCwnd:      initialCwnd,
		maxCwnd:          maxCwnd,
		minCwnd:          minCwnd,
		maxDatagramSize:  initialMaxDatagramSize,
		highGain:         bbr1HighGain,
		highCwndGain:     bbr1HighCwndGain,
		drainGain:        1.0 / bbr1HighGain,
		cwndGainConst:    2.0,
		numStartupRounds: 3,
	}
	if profile == bbr1Conservative {
		b.highGain = 2.25
		b.highCwndGain = 1.75
		b.drainGain = 1.0 / 2.25
		b.cwndGainConst = 1.75
		b.numStartupRounds = 2
		b.drainToTarget = true
		b.detectOvershoot = true
	}
	b.sampler = newBWSampler(profile == bbr1Conservative)
	b.pacingGain = b.highGain
	b.cwndGain = b.highCwndGain
	b.pacer = newRatePacer(initialMaxDatagramSize, b.pacerRate)
	return b
}

func (b *bbr1Sender) currentInFlight() congestion.ByteCount {
	if b.inFlight != nil {
		return b.inFlight()
	}
	return 0
}

func (b *bbr1Sender) getMinRTT() time.Duration {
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

func (b *bbr1Sender) pacerRate() congestion.ByteCount {
	rate := b.pacingRate
	if rate <= 0 {
		rate = b.highGain * float64(b.initialCwnd) / b.getMinRTT().Seconds()
	}
	if rate < float64(pacerMinRate) {
		return pacerMinRate
	}
	return congestion.ByteCount(rate)
}

func (b *bbr1Sender) TimeUntilSend() congestion.Time {
	return b.pacer.TimeUntilSend()
}

	func (b *bbr1Sender) HasPacingBudget(now congestion.Time) bool {
		ok := b.pacer.Budget(now) >= b.maxDatagramSize
		if !ok {
			b.pacingLimited = true
		}
		return ok
	}

func (b *bbr1Sender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *bbr1Sender) GetCongestionWindow() congestion.ByteCount {
	if b.mode == bbr1ModeProbeRTT {
		return b.minCwnd
	}
	if b.recovery != bbr1RecoveryNone {
		return min(b.cwnd, b.recoveryWindow)
	}
	return b.cwnd
}

func (b *bbr1Sender) MaybeExitSlowStart()                         {}
func (b *bbr1Sender) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount) {}
func (b *bbr1Sender) OnCongestionEvent(congestion.PacketNumber)   {}
	func (b *bbr1Sender) OnSpuriousLoss(congestion.PacketNumber)      {}
	func (b *bbr1Sender) OnCwndLimited()                              { b.cwndLimited = true }

func (b *bbr1Sender) OnPacketSent(sentTime congestion.Time, pn congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool) {
	b.OnPacketSentEx(sentTime, congestion.PacketNumberSpaceAppData, pn, bytes, isRetransmittable, b.currentInFlight())
}

func (b *bbr1Sender) OnPacketSentEx(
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

func (b *bbr1Sender) SetMaxDatagramSize(s congestion.ByteCount) {
	if s <= 0 || s == b.maxDatagramSize {
		return
	}
	old := b.maxDatagramSize
	scale := func(w congestion.ByteCount) congestion.ByteCount {
		return congestion.ByteCount(uint64(w) * uint64(s) / uint64(old))
	}
	oldMin, oldInit := b.minCwnd, b.initialCwnd
	b.maxDatagramSize = s
	b.initialCwnd = scale(b.initialCwnd)
	b.maxCwnd = scale(b.maxCwnd)
	b.minCwnd = bbr1MinCwndPackets * s
	switch b.cwnd {
	case oldMin:
		b.cwnd = b.minCwnd
	case oldInit:
		b.cwnd = b.initialCwnd
	default:
		b.cwnd = min(b.maxCwnd, max(b.cwnd, b.minCwnd))
	}
	b.recoveryWindow = min(b.maxCwnd, max(b.recoveryWindow, b.minCwnd))
	b.pacer.SetMaxDatagramSize(s)
}

func (b *bbr1Sender) targetCwnd(gain float64) congestion.ByteCount {
	bdp := b.maxBW.get() * b.getMinRTT().Seconds()
	cwnd := congestion.ByteCount(gain * bdp)
	if cwnd == 0 {
		cwnd = congestion.ByteCount(gain * float64(b.initialCwnd))
	}
	return max(cwnd, b.minCwnd)
}

func (b *bbr1Sender) OnCongestionEventEx(
	_ congestion.PacketNumberSpace,
	priorInFlight, bytesInFlight congestion.ByteCount,
	eventTime congestion.Time,
	acked []congestion.AckedPacketInfo,
		lost []congestion.LostPacketInfo,
		_ bool,
	) {
		pipeTarget := b.GetCongestionWindow()
		if b.fullBWReached {
			pipeTarget = min(pipeTarget, b.targetCwnd(1.0))
		}
		appLimitedNow := !b.cwndLimited && !b.pacingLimited && priorInFlight+2*b.maxDatagramSize < pipeTarget
		if appLimitedNow {
			b.sampler.onAppLimited()
		}
		b.cwndLimited = false
		b.pacingLimited = false

		var isRoundStart bool
	if len(acked) > 0 {
		lastAcked := acked[len(acked)-1].PacketNumber
		if b.currentRoundEnd == congestion.InvalidPacketNumber || lastAcked > b.currentRoundEnd {
			b.roundCount++
			b.currentRoundEnd = b.lastSentPacket
			isRoundStart = true
		}
		b.updateRecovery(lastAcked, len(lost) > 0, isRoundStart)
	}

		ackedBefore := b.sampler.totalAcked
		lostBefore := b.sampler.totalLost
		sample := b.sampler.onAckEvent(eventTime, acked, lost, b.maxBW.get(), b.roundCount)
		if appLimitedNow {
			sample.isAppLimited = true
		}
		bytesAcked := b.sampler.totalAcked - ackedBefore
	bytesLost := b.sampler.totalLost - lostBefore

	if sample.hasSendState && !sample.isAppLimited {
		b.hasNonAppLim = true
	}
	if bytesAcked > 0 && sample.bandwidth > 0 {
		if !sample.isAppLimited || sample.bandwidth > b.maxBW.get() {
			b.maxBW.update(sample.bandwidth, b.roundCount)
		}
	}

	var minRTTExpired bool
	if sample.minRTT < time.Duration(1<<63-1) {
		minRTTExpired = b.minRTT > 0 && eventTime.After(b.minRTTStamp.Add(bbr1MinRTTExpiry))
		if minRTTExpired || sample.minRTT < b.minRTT || b.minRTT == 0 {
			b.minRTT = sample.minRTT
			b.minRTTStamp = eventTime
		}
	}

	if len(lost) > 0 {
		b.lossEventsRound++
		b.bytesLostRound += bytesLost
	}

	if b.mode == bbr1ModeProbeBW {
		b.updateGainCycle(eventTime, priorInFlight, len(lost) > 0)
	}
	if isRoundStart && !b.fullBWReached {
		b.checkFullBW(sample)
	}
	b.maybeExitStartupOrDrain(eventTime, bytesInFlight)
	b.maybeProbeRTT(eventTime, isRoundStart, minRTTExpired, bytesInFlight)

	b.updatePacingRate(bytesLost)
	b.updateCwnd(bytesAcked, sample.extraAcked)
	b.updateRecoveryWindow(bytesInFlight, bytesAcked, bytesLost)

	if isRoundStart {
		b.lossEventsRound = 0
		b.bytesLostRound = 0
	}
}

func (b *bbr1Sender) updateRecovery(lastAcked congestion.PacketNumber, hasLoss, isRoundStart bool) {
	if !b.fullBWReached {
		return
	}
	if hasLoss {
		b.endRecoveryAt = b.lastSentPacket
	}
	switch b.recovery {
	case bbr1RecoveryNone:
		if hasLoss {
			b.recovery = bbr1RecoveryConservation
			b.recoveryWindow = 0
			b.currentRoundEnd = b.lastSentPacket
		}
	case bbr1RecoveryConservation:
		if isRoundStart {
			b.recovery = bbr1RecoveryGrowth
		}
		fallthrough
	case bbr1RecoveryGrowth:
		if !hasLoss && lastAcked > b.endRecoveryAt {
			b.recovery = bbr1RecoveryNone
		}
	}
}

func (b *bbr1Sender) checkFullBW(sample bwSample) {
	if sample.isAppLimited {
		return
	}
	bw := b.maxBW.get()
	if bw >= b.lastRoundBW*bbr1StartupGrowth {
		b.lastRoundBW = bw
		b.roundsNoBWGain = 0
		return
	}
	b.roundsNoBWGain++
	highLoss := b.lossEventsRound >= bbr1StartupFullLoss &&
		sample.hasSendState &&
		sample.lastInFlight > 0 &&
		float64(b.bytesLostRound) > float64(sample.lastInFlight)*bbr1StartupLossThresh
	if b.roundsNoBWGain >= b.numStartupRounds || highLoss {
		b.fullBWReached = true
	}
}

func (b *bbr1Sender) maybeExitStartupOrDrain(now congestion.Time, bytesInFlight congestion.ByteCount) {
	if b.mode == bbr1ModeStartup && b.fullBWReached {
		b.mode = bbr1ModeDrain
		b.pacingGain = b.drainGain
		b.cwndGain = b.highCwndGain
	}
	if b.mode == bbr1ModeDrain && bytesInFlight <= b.targetCwnd(1.0) {
		b.enterProbeBW(now)
	}
}

func (b *bbr1Sender) enterProbeBW(now congestion.Time) {
	b.mode = bbr1ModeProbeBW
	b.cwndGain = b.cwndGainConst
	offset := rand.IntN(bbr1GainCycleLen - 1)
	if offset >= 1 {
		offset++ // skip index 1 (0.75 drain) right after STARTUP/PROBE_RTT
	}
	b.cycleOffset = offset
	b.pacingGain = bbr1ProbeBWGains[offset]
	b.lastCycleStart = now
}

func (b *bbr1Sender) updateGainCycle(now congestion.Time, priorInFlight congestion.ByteCount, hasLoss bool) {
	advance := now.Sub(b.lastCycleStart) > b.getMinRTT()
	if b.pacingGain > 1.0 && !hasLoss && priorInFlight < b.targetCwnd(b.pacingGain) {
		advance = false
	}
	if b.pacingGain < 1.0 && priorInFlight <= b.targetCwnd(1.0) {
		advance = true
	}
	if b.drainToTarget && b.pacingGain < 1.0 && priorInFlight > b.targetCwnd(1.0) {
		advance = false
	}
	if !advance {
		return
	}
	b.cycleOffset = (b.cycleOffset + 1) % bbr1GainCycleLen
	b.lastCycleStart = now
	b.pacingGain = bbr1ProbeBWGains[b.cycleOffset]
}

func (b *bbr1Sender) maybeProbeRTT(now congestion.Time, isRoundStart, minRTTExpired bool, bytesInFlight congestion.ByteCount) {
	if minRTTExpired && !b.exitingQuiesce && b.mode != bbr1ModeProbeRTT {
		b.mode = bbr1ModeProbeRTT
		b.pacingGain = 1.0
		b.exitProbeRTTAt = 0
	}
	if b.mode == bbr1ModeProbeRTT {
		b.sampler.onAppLimited()
		if b.exitProbeRTTAt.IsZero() {
			if bytesInFlight < b.minCwnd+congestion.MaxPacketBufferSize {
				b.exitProbeRTTAt = now.Add(bbr1ProbeRTTDuration)
				b.probeRTTRound = false
			}
		} else {
			if isRoundStart {
				b.probeRTTRound = true
			}
			if !now.Before(b.exitProbeRTTAt) && b.probeRTTRound {
				b.minRTTStamp = now
				if !b.fullBWReached {
					b.mode = bbr1ModeStartup
					b.pacingGain = b.highGain
					b.cwndGain = b.highCwndGain
				} else {
					b.enterProbeBW(now)
				}
			}
		}
	}
	b.exitingQuiesce = false
}

func (b *bbr1Sender) updatePacingRate(bytesLost congestion.ByteCount) {
	bw := b.maxBW.get()
	if bw == 0 {
		return
	}
	target := b.pacingGain * bw
	if b.fullBWReached {
		b.pacingRate = target
		return
	}
		if b.pacingRate == 0 {
			b.pacingRate = b.highGain * float64(b.initialCwnd) / b.getMinRTT().Seconds()
		}
		if b.detectOvershoot && bytesLost > 0 {
		b.overshootLost += bytesLost
		if b.pacingRate > target && (b.hasNonAppLim || b.overshootLost > b.initialCwnd) {
			floor := float64(b.initialCwnd) / b.getMinRTT().Seconds()
			b.pacingRate = max(target, floor)
			b.overshootLost = 0
			b.detectOvershoot = false
		}
	}
	b.pacingRate = max(b.pacingRate, target)
}

func (b *bbr1Sender) updateCwnd(bytesAcked, extraAcked congestion.ByteCount) {
	if b.mode == bbr1ModeProbeRTT {
		return
	}
	target := b.targetCwnd(b.cwndGain)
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
	b.cwnd = min(b.maxCwnd, max(b.cwnd, b.minCwnd))
}

func (b *bbr1Sender) updateRecoveryWindow(bytesInFlight, bytesAcked, bytesLost congestion.ByteCount) {
	if b.recovery == bbr1RecoveryNone {
		return
	}
	if b.recoveryWindow == 0 {
		b.recoveryWindow = max(b.minCwnd, bytesInFlight+bytesAcked)
		return
	}
	if b.recoveryWindow >= bytesLost {
		b.recoveryWindow -= bytesLost
	} else {
		b.recoveryWindow = b.maxDatagramSize
	}
	if b.recovery == bbr1RecoveryGrowth {
		b.recoveryWindow += bytesAcked
	}
	b.recoveryWindow = max(b.minCwnd, max(b.recoveryWindow, bytesInFlight+bytesAcked))
}

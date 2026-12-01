package proxy

import (
	"testing"
	"time"

	"github.com/SukkaW/quic-go/congestion"
)

func runBBR3Sim(b *bbr3Sender, inFlight *congestion.ByteCount, dur time.Duration, serialGap, propRTT time.Duration, lossEvery int) congestion.Time {
	type wirePkt struct {
		pn       congestion.PacketNumber
		sendTime congestion.Time
		ackTime  congestion.Time
		lost     bool
	}
	const pktSize congestion.ByteCount = 1280
	now := congestion.Now()
	bottleFree := now
	var pn congestion.PacketNumber
	var queue []wirePkt
	simEnd := now.Add(dur)
	for now.Before(simEnd) {
		for b.CanSend(*inFlight) && b.HasPacingBudget(now) {
			pn++
			*inFlight += pktSize
			b.OnPacketSentEx(now, congestion.PacketNumberSpaceAppData, pn, pktSize, true, *inFlight)
			if bottleFree.Before(now) {
				bottleFree = now
			}
			depart := bottleFree.Add(serialGap)
			bottleFree = depart
			queue = append(queue, wirePkt{
				pn:       pn,
				sendTime: now,
				ackTime:  depart.Add(propRTT),
				lost:     lossEvery > 0 && int(pn)%lossEvery == 0,
			})
		}
		if !b.CanSend(*inFlight) {
			b.OnCwndLimited()
		}
		nextT := simEnd
		if len(queue) > 0 && queue[0].ackTime.Before(nextT) {
			nextT = queue[0].ackTime
		}
		if b.CanSend(*inFlight) {
			if wake := b.TimeUntilSend(); !wake.IsZero() && wake.After(now) && wake.Before(nextT) {
				nextT = wake
			}
		}
		if !nextT.After(now) {
			nextT = now.Add(100 * time.Microsecond)
		}
		now = nextT
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		prior := *inFlight
		consumed := 0
		for consumed < len(queue) && !queue[consumed].ackTime.After(now) {
			p := queue[consumed]
			*inFlight -= pktSize
			if p.lost {
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: pktSize, SendTime: p.sendTime})
			} else {
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: pktSize, SendTime: p.sendTime})
			}
			consumed++
		}
		if consumed > 0 {
			queue = queue[consumed:]
			b.OnCongestionEventEx(congestion.PacketNumberSpaceAppData, prior, *inFlight, now, acked, lost, false)
		}
	}
	return now
}

func TestBBR3ConvergenceSub2PercentLossAndIdleRetention(t *testing.T) {
	rtt := &fakeRTT{min: 50 * time.Millisecond, latest: 50 * time.Millisecond, smoothed: 50 * time.Millisecond}
	var inFlight congestion.ByteCount
	b := newBBR3Sender(rtt, 1280, func() congestion.ByteCount { return inFlight }, 32)

	// 10 MB/s pipe, 50 ms RTT, 1% random loss (below 2% LossThresh -> must not back off).
	now := runBBR3Sim(b, &inFlight, 3*time.Second, 128*time.Microsecond, 50*time.Millisecond, 100)
	if bw := b.maxBW(); bw < 8_000_000 {
		t.Fatalf("BBRv3 bandwidth under 1%% loss = %.0f B/s, want >= 8 MB/s", bw)
	}
	if b.mode == bbr3ModeStartup {
		t.Fatalf("BBRv3 stayed in Startup after 3 s")
	}
	// Verify ProbeRTT uses 0.5*BDP rather than collapsing to 4 packets.
	if probeCwnd := b.probeRTTCwnd(); probeCwnd < 150_000 {
		t.Fatalf("BBRv3 ProbeRTT cwnd = %d, expected >= 150 KB (~0.5*BDP)", probeCwnd)
	}

	// Idle for 15 s: exiting quiescence must not trigger ProbeRTT or collapse cwnd.
	cwndBeforeIdle := b.GetCongestionWindow()
	afterIdle := now.Add(15 * time.Second)
	inFlight = 1280
	pn := b.lastSentPacket + 1
	b.OnPacketSentEx(afterIdle, congestion.PacketNumberSpaceAppData, pn, 1280, true, inFlight)
	inFlight = 0
	b.OnCongestionEventEx(congestion.PacketNumberSpaceAppData, 1280, 0, afterIdle.Add(50*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1280, SendTime: afterIdle}}, nil, false)
	if b.mode == bbr3ModeProbeRTT {
		t.Fatal("BBRv3 entered ProbeRTT immediately upon exiting quiescence")
	}
	if b.GetCongestionWindow() < cwndBeforeIdle/2 {
		t.Fatalf("BBRv3 cwnd collapsed after idle: %d -> %d", cwndBeforeIdle, b.GetCongestionWindow())
	}
}

func TestBBR3RespondsToHighLoss(t *testing.T) {
	rtt := &fakeRTT{min: 50 * time.Millisecond, latest: 50 * time.Millisecond, smoothed: 50 * time.Millisecond}
	var inFlight congestion.ByteCount
	b := newBBR3Sender(rtt, 1280, func() congestion.ByteCount { return inFlight }, 32)

	// 10 MB/s pipe with 10% loss (above 2% LossThresh) should establish inflight_hi or lower bounds.
	runBBR3Sim(b, &inFlight, 2*time.Second, 128*time.Microsecond, 50*time.Millisecond, 10)
	if b.inflightHi == 0 && b.inflightLo == 0 && b.bwLo == 0 {
		t.Fatal("BBRv3 did not set inflight_hi/inflight_lo/bw_lo under 10% loss")
	}
}

func TestBBRAppLimitedBurstsStayInStartup(t *testing.T) {
	rtt := &fakeRTT{min: 600 * time.Millisecond, latest: 600 * time.Millisecond, smoothed: 600 * time.Millisecond}
	var if1, if3 congestion.ByteCount
	b1 := newBBR1Sender(rtt, 1280, func() congestion.ByteCount { return if1 }, bbr1Standard, 32)
	b3 := newBBR3Sender(rtt, 1280, func() congestion.ByteCount { return if3 }, 32)

	now := congestion.Now()
	for i := congestion.PacketNumber(1); i <= 10; i++ {
		// Simulate 10 separate tiny 1-packet HTTPS responses spaced 700 ms apart.
		sendT := now.Add(time.Duration(i-1) * 700 * time.Millisecond)
		ackT := sendT.Add(600 * time.Millisecond)
		if1, if3 = 1280, 1280
		b1.OnPacketSentEx(sendT, congestion.PacketNumberSpaceAppData, i, 1280, true, if1)
		b3.OnPacketSentEx(sendT, congestion.PacketNumberSpaceAppData, i, 1280, true, if3)
		if1, if3 = 0, 0
		acked := []congestion.AckedPacketInfo{{PacketNumber: i, BytesAcked: 1280, SendTime: sendT}}
		b1.OnCongestionEventEx(congestion.PacketNumberSpaceAppData, 1280, 0, ackT, acked, nil, false)
		b3.OnCongestionEventEx(congestion.PacketNumberSpaceAppData, 1280, 0, ackT, acked, nil, false)
	}
	if b1.fullBWReached || b1.mode != bbr1ModeStartup {
		t.Fatalf("BBRv1 exited Startup during tiny app-limited bursts (mode=%d, fullBW=%v)", b1.mode, b1.fullBWReached)
	}
	if b3.fullBWReached || b3.mode != bbr3ModeStartup {
		t.Fatalf("BBRv3 exited Startup during tiny app-limited bursts (mode=%d, fullBW=%v)", b3.mode, b3.fullBWReached)
	}
}

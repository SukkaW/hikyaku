package proxy

import (
	"os"
	"strconv"
	"strings"

	"github.com/SukkaW/quic-go/congestion"
)

// QUICCongestionFactory returns the congestion controller factory for QUIC carriers.
// During netsim A/B evaluation, HIKYAKU_QUIC_CC ("bbr1", "bbr1-conservative", "bbr3", "reno")
// and HIKYAKU_QUIC_IW (initial window in packets) select candidates internally; these
// hooks are removed once netsim locks the single production controller.
func QUICCongestionFactory() congestion.Factory {
	algo := strings.ToLower(strings.TrimSpace(os.Getenv("HIKYAKU_QUIC_CC")))
	iw := bbr1DefaultIWPackets
	if raw := strings.TrimSpace(os.Getenv("HIKYAKU_QUIC_IW")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 4 && n <= 1024 {
			iw = n
		}
	}
	switch algo {
		case "reno":
			return nil
		case "bbr3":
			return func(rtt congestion.RTTStatsProvider, initialMaxDatagramSize congestion.ByteCount, inFlight func() congestion.ByteCount) congestion.CongestionControl {
				return newBBR3Sender(rtt, initialMaxDatagramSize, inFlight, iw)
			}
		case "bbr1-conservative":
		return func(rtt congestion.RTTStatsProvider, initialMaxDatagramSize congestion.ByteCount, inFlight func() congestion.ByteCount) congestion.CongestionControl {
			return newBBR1Sender(rtt, initialMaxDatagramSize, inFlight, bbr1Conservative, iw)
		}
	default:
		return func(rtt congestion.RTTStatsProvider, initialMaxDatagramSize congestion.ByteCount, inFlight func() congestion.ByteCount) congestion.CongestionControl {
			return newBBR1Sender(rtt, initialMaxDatagramSize, inFlight, bbr1Standard, iw)
		}
	}
}

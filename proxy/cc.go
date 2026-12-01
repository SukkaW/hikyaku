package proxy

import "github.com/SukkaLab/quic-go/congestion"

// QUICCongestionFactory returns the congestion controller factory for QUIC carriers
// (BBRv1 with a 64-packet initial window).
func QUICCongestionFactory() congestion.Factory {
	return func(rtt congestion.RTTStatsProvider, initialMaxDatagramSize congestion.ByteCount, inFlight func() congestion.ByteCount) congestion.CongestionControl {
		return newBBR1Sender(rtt, initialMaxDatagramSize, inFlight)
	}
}

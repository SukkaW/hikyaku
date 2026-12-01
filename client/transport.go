package client

import (
	"net"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

// carrierLink abstracts one carrier transport session (TCP+AEAD+smux or QUIC).
type carrierLink interface {
	openStream() (rawStream, error)
	close() error
	closeChan() <-chan struct{}
	isClosed() bool
	readErr() error
	acked() bool
	isEarly() bool
	was0RTTRejected() bool
	handshakeDone() <-chan struct{}
	numStreams() int
	lastData() time.Time
	lastSent() time.Time
	receivingData() bool
	canPing() bool
	unreliablePing() bool
	sendPing(id uint32) error
	warmPingInterval() time.Duration
	newUDPAssoc(stream *carrierStream) (udpAssoc, error)
}

// rawStream abstracts a bidirectional stream within a carrier.
type rawStream interface {
	net.Conn
	CloseWrite() error
	streamID() uint32
	hasResetID() bool
	abort()
	noDRS() bool
}

// udpAssoc is the internal interface shared by TCP stream-only and QUIC hybrid UDP associations.
type udpAssoc interface {
	net.PacketConn
	write(dst proxy.Addr, b []byte) (int, error)
}

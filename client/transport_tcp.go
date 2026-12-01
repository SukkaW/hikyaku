package client

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

var closedChan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

type tcpLink struct {
	conn    *proxy.Conn
	session *smux.Session
}

func (p *pool) dialTCP() (*carrier, error) {
	ctx, cancel := context.WithTimeout(p.ctx, dialTimeout)
	conn, err := p.dialer(ctx, "tcp", p.server)
	cancel()
	if err != nil {
		return nil, err
	}
	pc, err := proxy.ClientHandshake(conn, p.psk)
	if err != nil {
		conn.Close()
		return nil, err
	}
	c := &carrier{
		conn:    pc,
		pings:   make(map[uint32]ping),
		pingNow: make(chan bool, 1),
	}
	pc.OnControl(c.control)
	session, err := smux.Client(pc, proxy.MuxConfig())
	if err != nil {
		conn.Close()
		return nil, err
	}
	c.session = session
	c.link = &tcpLink{conn: pc, session: session}
	c.ready = time.Now()
	go c.sendPings()
	return c, nil
}

func (l *tcpLink) openStream() (rawStream, error) {
	s, err := l.session.OpenStream()
	if err != nil {
		return nil, err
	}
	return &tcpRawStream{Stream: s, conn: l.conn}, nil
}

func (l *tcpLink) close() error                    { return l.session.Close() }
func (l *tcpLink) closeChan() <-chan struct{}      { return l.session.CloseChan() }
func (l *tcpLink) isClosed() bool                  { return l.session.IsClosed() }
func (l *tcpLink) readErr() error                  { return l.conn.ReadErr() }
func (l *tcpLink) acked() bool                     { return l.conn.Acked() }
func (l *tcpLink) isEarly() bool                   { return false }
func (l *tcpLink) was0RTTRejected() bool           { return false }
func (l *tcpLink) handshakeDone() <-chan struct{}  { return closedChan }
func (l *tcpLink) numStreams() int                 { return l.session.NumStreams() }
func (l *tcpLink) lastData() time.Time             { return l.conn.LastData() }
func (l *tcpLink) lastSent() time.Time             { return l.conn.LastSent() }
func (l *tcpLink) receivingData() bool             { return l.conn.ReceivingData() }
func (l *tcpLink) canPing() bool                   { return true }
func (l *tcpLink) unreliablePing() bool            { return false }
func (l *tcpLink) warmPingInterval() time.Duration { return warmPing }

func (l *tcpLink) sendPing(id uint32) error {
	var body [4]byte
	binary.BigEndian.PutUint32(body[:], id)
	return l.conn.WriteControl(proxy.CtrlPing, body[:])
}

func (l *tcpLink) newUDPAssoc(s *carrierStream) (udpAssoc, error) {
	if _, err := s.Write(proxy.UDPRequest); err != nil {
		s.Close()
		return nil, err
	}
	return &packetConn{stream: s, buf: make([]byte, proxy.MaxPacket)}, nil
}

type tcpRawStream struct {
	*smux.Stream
	conn *proxy.Conn
}

func (s *tcpRawStream) streamID() uint32 { return s.Stream.ID() }
func (s *tcpRawStream) hasResetID() bool { return true }
func (s *tcpRawStream) noDRS() bool      { return false }

func (s *tcpRawStream) abort() {
	if s.conn != nil {
		s.conn.WriteControl(proxy.CtrlReset, proxy.ResetBody(s.Stream.ID(), proxy.ResetAborted))
	}
}

package client

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SukkaLab/quic-go"
	"github.com/SukkaW/hikyaku/proxy"
)

// Decision 5A: QUIC retains congestion window across idle pauses, so warm pings run
// every 2 s (still yielding >= 3 quiet samples within quietWindow = 10 s).
const quicWarmPing = 2 * time.Second

type quicState struct {
	tlsConf    *tls.Config
	tokenStore quic.TokenStore
}

func newQUICState(psk []byte) (*quicState, error) {
	cache := newSingleUseSessionCache(16)
	tlsConf, err := proxy.QUICClientTLSConfig(psk, cache)
	if err != nil {
		return nil, err
	}
	return &quicState{
		tlsConf:    tlsConf,
		tokenStore: quic.NewLRUTokenStore(16, 4),
	}, nil
}

// singleUseSessionCache implements tls.ClientSessionCache by popping each ticket on Get
// (RFC 8446 Appendix C.4). This avoids reusing a ticket across concurrent 0-RTT dials and
// prevents concurrent quic-go handshakes from mutating a shared *tls.SessionState.
type singleUseSessionCache struct {
	mu      sync.Mutex
	max     int
	tickets map[string][]*tls.ClientSessionState
}

func newSingleUseSessionCache(maxPerKey int) *singleUseSessionCache {
	return &singleUseSessionCache{
		max:     maxPerKey,
		tickets: make(map[string][]*tls.ClientSessionState),
	}
}

func (c *singleUseSessionCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	q := c.tickets[sessionKey]
	if len(q) == 0 {
		return nil, false
	}
	cs := q[len(q)-1]
	q[len(q)-1] = nil
	q = q[:len(q)-1]
	if len(q) == 0 {
		delete(c.tickets, sessionKey)
	} else {
		c.tickets[sessionKey] = q
	}
	return cs, true
}

func (c *singleUseSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cs == nil {
		delete(c.tickets, sessionKey)
		return
	}
	q := append(c.tickets[sessionKey], cs)
	if len(q) > c.max {
		q = q[len(q)-c.max:]
	}
	c.tickets[sessionKey] = q
}

func (p *pool) dialQUIC() (*carrier, error) {
	ctx, cancel := context.WithTimeout(p.ctx, dialTimeout)
	defer cancel()

	udpAddr, err := resolveUDPAddr(ctx, p.server)
	if err != nil {
		return nil, err
	}
	network := "udp4"
	localIP := net.IPv4zero
	if udpAddr.IP.To4() == nil {
		network = "udp6"
		localIP = net.IPv6zero
	}

	var pc net.PacketConn
	if p.packetDialer != nil {
		pc, err = p.packetDialer(ctx, network, "")
	} else {
		pc, err = net.ListenUDP(network, &net.UDPAddr{IP: localIP, Port: 0})
	}
	if err != nil {
		return nil, err
	}

	tr := &quic.Transport{Conn: pc}
	qcfg := proxy.QUICConfig(false, proxy.QUICCongestionFactory())
	qcfg.TokenStore = p.quic.tokenStore
	conn, err := tr.DialEarly(ctx, udpAddr, p.quic.tlsConf, qcfg)
	if err != nil {
		tr.Close()
		pc.Close()
		return nil, err
	}

	c := &carrier{
		pings:   make(map[uint32]ping),
		pingNow: make(chan bool, 1),
	}
	ql := &quicLink{
		conn:        conn,
		tr:          tr,
		pc:          pc,
		hsDone:      make(chan struct{}),
		closed:      make(chan struct{}),
		udpHandlers: make(map[quic.StreamID]func(proxy.Addr, []byte)),
		onPong:      c.onPong,
		onGoAway: func(reason string) {
			c.goaway.Store(&reason)
		},
		onAcked: func() {
			p.mu.Lock()
			p.wake()
			p.mu.Unlock()
		},
	}
	c.link = ql
	c.ready = time.Now()

	select {
	case <-conn.HandshakeComplete():
		ql.ackedFlag.Store(true)
		close(ql.hsDone)
	default:
		go ql.awaitHandshake()
	}
	go ql.watchConn()
	go ql.readDatagrams()
	go ql.readGoAway()
	go c.sendPings()
	return c, nil
}

func resolveUDPAddr(ctx context.Context, address string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	return &net.UDPAddr{IP: ips[0].IP, Port: port, Zone: ips[0].Zone}, nil
}

type quicLink struct {
	conn   *quic.Conn
	tr     *quic.Transport
	pc     net.PacketConn
	hsDone chan struct{}
	closed chan struct{}

	ackedFlag  atomic.Bool
	rejected0  atomic.Bool
	closedFlag atomic.Bool
	closeOnce  sync.Once
	rErr       atomic.Pointer[error]
	streams    atomic.Int32
	lastRx     atomic.Int64
	lastTx     atomic.Int64

	udpMu       sync.RWMutex
	udpHandlers map[quic.StreamID]func(proxy.Addr, []byte)

	onPong   func(id uint32)
	onGoAway func(reason string)
	onAcked  func()
}

func (l *quicLink) recordErr(err error) {
	if err != nil {
		l.rErr.CompareAndSwap(nil, &err)
	}
}

func (l *quicLink) awaitHandshake() {
	select {
	case <-l.conn.HandshakeComplete():
		if !l.conn.ConnectionState().Used0RTT {
			l.rejected0.Store(true)
			if _, err := l.conn.NextConnection(l.conn.Context()); err != nil {
				l.recordErr(err)
				close(l.hsDone)
				return
			}
		}
		if l.conn.Context().Err() == nil {
			l.ackedFlag.Store(true)
		}
		close(l.hsDone)
		if l.onAcked != nil {
			l.onAcked()
		}
	case <-l.conn.Context().Done():
		l.recordErr(context.Cause(l.conn.Context()))
		close(l.hsDone)
	}
}

func (l *quicLink) watchConn() {
	<-l.conn.Context().Done()
	l.recordErr(context.Cause(l.conn.Context()))
	l.close()
}

func (l *quicLink) readDatagrams() {
	ctx := l.conn.Context()
	for {
		b, err := l.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if cmd, id, ok := proxy.ParsePingPongDatagram(b); ok {
			if cmd == proxy.CtrlPong && l.onPong != nil {
				l.onPong(id)
			}
			continue
		}
		sid, src, payload, err := proxy.ParseUDPDatagram(b)
		if err != nil {
			continue
		}
		l.lastRx.Store(time.Now().UnixNano())
		l.udpMu.RLock()
		fn := l.udpHandlers[sid]
		l.udpMu.RUnlock()
		if fn != nil {
			fn(src, payload)
		}
	}
}

func (l *quicLink) readGoAway() {
	select {
	case <-l.hsDone:
	case <-l.conn.Context().Done():
		return
	}
	ctx := l.conn.Context()
	for {
		u, err := l.conn.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		_, reason, err := proxy.ReadGoAway(u)
		if err == nil && l.onGoAway != nil {
			l.onGoAway(cmp.Or(reason, "server going away"))
		}
	}
}

func (l *quicLink) openStream() (rawStream, error) {
	st, err := l.conn.OpenStream()
	if err != nil {
		return nil, err
	}
	l.streams.Add(1)
	qs := proxy.NewQUICStream(st, l.conn.LocalAddr(), l.conn.RemoteAddr())
	qs.SetCallbacks(
		func(int) { l.lastRx.Store(time.Now().UnixNano()) },
		func(int) { l.lastTx.Store(time.Now().UnixNano()) },
		func() { l.streams.Add(-1) },
	)
	return &quicRawStream{QUICStream: qs}, nil
}

func (l *quicLink) close() error {
	l.closeOnce.Do(func() {
		l.closedFlag.Store(true)
		_ = l.conn.CloseWithError(0, "")
		close(l.closed)
		go func() {
			_ = l.tr.Close()
			_ = l.pc.Close()
		}()
	})
	return nil
}

func (l *quicLink) closeChan() <-chan struct{}     { return l.closed }
func (l *quicLink) isClosed() bool                 { return l.closedFlag.Load() || l.conn.Context().Err() != nil }
func (l *quicLink) acked() bool                    { return l.ackedFlag.Load() }
func (l *quicLink) isEarly() bool                  { return !l.ackedFlag.Load() }
func (l *quicLink) was0RTTRejected() bool          { return l.rejected0.Load() }
func (l *quicLink) handshakeDone() <-chan struct{} { return l.hsDone }
func (l *quicLink) numStreams() int                { return int(l.streams.Load()) }
func (l *quicLink) lastData() time.Time            { return time.Unix(0, l.lastRx.Load()) }
func (l *quicLink) lastSent() time.Time            { return time.Unix(0, l.lastTx.Load()) }
func (l *quicLink) receivingData() bool            { return false }
func (l *quicLink) canPing() bool                  { return l.ackedFlag.Load() }
func (l *quicLink) unreliablePing() bool           { return true }
func (l *quicLink) warmPingInterval() time.Duration {
	return quicWarmPing
}

func (l *quicLink) readErr() error {
	if p := l.rErr.Load(); p != nil {
		return *p
	}
	return nil
}

func (l *quicLink) sendPing(id uint32) error {
	if !l.ackedFlag.Load() {
		return nil
	}
	var buf [5]byte
	err := l.conn.SendDatagram(proxy.AppendPingDatagram(buf[:0], id))
	if err != nil && !l.isClosed() {
		// Transient datagram queue/MTU error on a live QUIC carrier must not kill the ping loop.
		return nil
	}
	return err
}

func (l *quicLink) registerUDP(id quic.StreamID, fn func(proxy.Addr, []byte)) {
	l.udpMu.Lock()
	l.udpHandlers[id] = fn
	l.udpMu.Unlock()
}

func (l *quicLink) unregisterUDP(id quic.StreamID) {
	l.udpMu.Lock()
	delete(l.udpHandlers, id)
	l.udpMu.Unlock()
}

func (l *quicLink) sendUDPDatagram(b []byte) error {
	if err := l.conn.SendDatagram(b); err != nil {
		return err
	}
	l.lastTx.Store(time.Now().UnixNano())
	return nil
}

func (l *quicLink) newUDPAssoc(s *carrierStream) (udpAssoc, error) {
	qrs, ok := s.raw.(*quicRawStream)
	if !ok {
		s.Close()
		return nil, errors.New("client: expected QUIC stream for hybrid UDP")
	}
	sid := qrs.StreamID()
	qpc := &quicPacketConn{
		link:     l,
		stream:   s,
		streamID: sid,
		incoming: make(chan udpPacket, 256),
		done:     make(chan struct{}),
		rDead:    newDeadlineSignal(),
	}
	// Register datagram handler before sending 0x11 so the server's first reply datagram cannot race.
	l.registerUDP(sid, qpc.deliverDatagram)
	if _, err := s.Write(proxy.UDPRequest); err != nil {
		l.unregisterUDP(sid)
		s.Close()
		return nil, err
	}
	go qpc.pumpStream()
	return qpc, nil
}

type quicRawStream struct {
	*proxy.QUICStream
}

func (s *quicRawStream) streamID() uint32 { return 0 }
func (s *quicRawStream) hasResetID() bool { return false }
func (s *quicRawStream) abort()           { s.QUICStream.Abort() }
func (s *quicRawStream) noDRS() bool      { return true }

type udpPacket struct {
	src     proxy.Addr
	payload []byte
}

// quicPacketConn implements hybrid UDP over QUIC (Decision 4A):
//   - Lifecycle & ACK/RESULT travel on a 0x11 bidirectional stream.
//   - Before RESULT OK arrives, outbound packets ride on the stream right behind 0x11 (zero extra RTT).
//   - After RESULT OK, normal packets travel as unreliable QUIC DATAGRAMs tagged with streamID,
//     falling back to the stream only when SendDatagram returns *quic.DatagramTooLargeError.
type quicPacketConn struct {
	link     *quicLink
	stream   *carrierStream
	streamID quic.StreamID

	ready     atomic.Bool
	incoming  chan udpPacket
	done      chan struct{}
	closeOnce sync.Once
	fatalErr  atomic.Pointer[error]

	writeMu sync.Mutex
	dgram   []byte // guarded by writeMu
	rDead   *deadlineSignal
}

func (c *quicPacketConn) deliverDatagram(src proxy.Addr, payload []byte) {
	select {
	case c.incoming <- udpPacket{src: src, payload: payload}:
	default:
		// Drop newest on receive overflow; UDP is unreliable.
	}
}

func (c *quicPacketConn) finish(err error) {
	if err != nil {
		c.fatalErr.CompareAndSwap(nil, &err)
	}
	c.closeOnce.Do(func() {
		c.link.unregisterUDP(c.streamID)
		close(c.done)
	})
}

func (c *quicPacketConn) pumpStream() {
	if err := c.stream.readHeader(); err != nil {
		c.finish(err)
		return
	}
	c.ready.Store(true)
	buf := make([]byte, proxy.MaxPacket)
	for {
		src, payload, err := proxy.ReadPacket(c.stream, buf)
		if errors.Is(err, proxy.ErrBadPacket) {
			continue
		}
		if err != nil {
			c.finish(err)
			return
		}
		pkt := udpPacket{src: src, payload: append([]byte(nil), payload...)}
		select {
		case c.incoming <- pkt:
		case <-c.done:
			return
		}
	}
}

func (c *quicPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case pkt := <-c.incoming:
			return copy(b, pkt.payload), netAddr(pkt.src), nil
		default:
		}
		t, ch := c.rDead.snapshot()
		var timer <-chan time.Time
		var tr *time.Timer
		if !t.IsZero() {
			d := time.Until(t)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			tr = time.NewTimer(d)
			timer = tr.C
		}
		select {
		case pkt := <-c.incoming:
			if tr != nil {
				tr.Stop()
			}
			return copy(b, pkt.payload), netAddr(pkt.src), nil
		case <-c.done:
			if tr != nil {
				tr.Stop()
			}
			// Drain any buffered packet delivered just before close unless it was a ResultError.
			if ep := c.fatalErr.Load(); ep != nil {
				var re *proxy.ResultError
				if errors.As(*ep, &re) {
					return 0, nil, *ep
				}
			}
			select {
			case pkt := <-c.incoming:
				return copy(b, pkt.payload), netAddr(pkt.src), nil
			default:
			}
			if ep := c.fatalErr.Load(); ep != nil {
				return 0, nil, *ep
			}
			return 0, nil, io.EOF
		case <-timer:
			return 0, nil, os.ErrDeadlineExceeded
		case <-ch:
			if tr != nil {
				tr.Stop()
			}
		}
	}
}

func (c *quicPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	var dst proxy.Addr
	if u, ok := addr.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		dst = proxy.Addr{IP: ap.Addr().Unmap(), Port: ap.Port()}
	} else {
		var err error
		if dst, err = parseAddr(addr.String()); err != nil {
			return 0, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: err}
		}
	}
	return c.write(dst, b)
}

func (c *quicPacketConn) write(dst proxy.Addr, b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ready.Load() {
		dgram, err := proxy.AppendUDPDatagram(c.dgram[:0], c.streamID, dst, b)
		if err != nil {
			return 0, err
		}
		c.dgram = dgram
		err = c.link.sendUDPDatagram(dgram)
		if err == nil {
			return len(b), nil
		}
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return 0, err
		}
		// Oversized packet: fall back to the association's stream (Section 5.5).
	}
	if err := proxy.WritePacket(c.stream, dst, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *quicPacketConn) Close() error {
	c.finish(net.ErrClosed)
	return c.stream.Close()
}

func (c *quicPacketConn) LocalAddr() net.Addr { return c.stream.LocalAddr() }

func (c *quicPacketConn) SetDeadline(t time.Time) error {
	c.rDead.set(t)
	return c.stream.SetWriteDeadline(t)
}

func (c *quicPacketConn) SetReadDeadline(t time.Time) error {
	c.rDead.set(t)
	return nil
}

func (c *quicPacketConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

type deadlineSignal struct {
	mu sync.Mutex
	t  time.Time
	ch chan struct{}
}

func newDeadlineSignal() *deadlineSignal {
	return &deadlineSignal{ch: make(chan struct{})}
}

func (d *deadlineSignal) set(t time.Time) {
	d.mu.Lock()
	d.t = t
	close(d.ch)
	d.ch = make(chan struct{})
	d.mu.Unlock()
}

func (d *deadlineSignal) snapshot() (time.Time, <-chan struct{}) {
	d.mu.Lock()
	t, ch := d.t, d.ch
	d.mu.Unlock()
	return t, ch
}

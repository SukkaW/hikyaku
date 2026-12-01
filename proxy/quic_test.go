package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/SukkaLab/quic-go"
	"github.com/SukkaLab/quic-go/congestion"
)

func TestQUICEd25519MTLSAndWrongPSK(t *testing.T) {
	psk := []byte("hikyaku quic test psk")
	serverTLS, err := QUICServerTLSConfig(psk)
	if err != nil {
		t.Fatalf("server TLS: %v", err)
	}
	clientTLS, err := QUICClientTLSConfig(psk, tls.NewLRUClientSessionCache(8))
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}

	// Verify deterministic derivation: second call produces identical certificates.
	serverTLS2, err := QUICServerTLSConfig(psk)
	if err != nil {
		t.Fatalf("server TLS 2: %v", err)
	}
	if !bytes.Equal(serverTLS.Certificates[0].Certificate[0], serverTLS2.Certificates[0].Certificate[0]) {
		t.Fatal("derived server certificate is not deterministic")
	}

	udpServer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpServer.Close()
	trServer := &quic.Transport{Conn: udpServer}
	defer trServer.Close()
	ln, err := trServer.ListenEarly(serverTLS, QUICConfig(true, QUICCongestionFactory()))
	if err != nil {
		t.Fatalf("listen early: %v", err)
	}
	defer ln.Close()

	accepted := make(chan *quic.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	dial := func(tlsCfg *tls.Config) (*quic.Conn, error) {
		udpClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		tr := &quic.Transport{Conn: udpClient}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := tr.DialEarly(ctx, udpServer.LocalAddr(), tlsCfg, QUICConfig(false, QUICCongestionFactory()))
		if err != nil {
			tr.Close()
			udpClient.Close()
			return nil, err
		}
		t.Cleanup(func() {
			conn.CloseWithError(0, "")
			tr.Close()
			udpClient.Close()
		})
		return conn, nil
	}

	// Carrier 0: 1-RTT handshake with right PSK succeeds and caches session ticket.
	c0, err := dial(clientTLS)
	if err != nil {
		t.Fatalf("dial c0: %v", err)
	}
	s0 := <-accepted
	defer s0.CloseWithError(0, "")
	if c0.ConnectionState().TLS.NegotiatedProtocol != QUICALPN {
		t.Fatalf("ALPN = %q, want %q", c0.ConnectionState().TLS.NegotiatedProtocol, QUICALPN)
	}

	// Wait briefly for NewSessionTicket to arrive over 1-RTT, then verify 0-RTT resumption.
	var c1 *quic.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c1, err = dial(clientTLS)
		if err != nil {
			t.Fatalf("dial c1: %v", err)
		}
		s1 := <-accepted
		defer s1.CloseWithError(0, "")
		if c1.ConnectionState().Used0RTT {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !c1.ConnectionState().Used0RTT {
		t.Fatal("expected second connection to use 0-RTT with PSK-derived Ed25519 mTLS")
	}

	// Wrong PSK must fail handshake.
	badTLS, err := QUICClientTLSConfig([]byte("wrong psk"), nil)
	if err != nil {
		t.Fatalf("bad TLS: %v", err)
	}
	if _, err := dial(badTLS); err == nil {
		t.Fatal("expected handshake failure with wrong PSK")
	}
}

func TestQUICWireCodecs(t *testing.T) {
	ping := AppendPingDatagram(nil, 0x01020304)
	cmd, id, ok := ParsePingPongDatagram(ping)
	if !ok || cmd != CtrlPing || id != 0x01020304 {
		t.Fatalf("ping parse = (%#x, %#x, %v)", cmd, id, ok)
	}
	pong := AppendPongDatagram(nil, 42)
	cmd, id, ok = ParsePingPongDatagram(pong)
	if !ok || cmd != CtrlPong || id != 42 {
		t.Fatalf("pong parse = (%#x, %#x, %v)", cmd, id, ok)
	}
	if _, _, ok := ParsePingPongDatagram([]byte{CtrlPing, 1, 2}); ok {
		t.Fatal("accepted truncated ping")
	}

	ga := AppendGoAway(nil, GoAwayShutdown, "server shutting down")
	code, reason, err := ReadGoAway(bytes.NewReader(ga))
	if err != nil || code != GoAwayShutdown || reason != "server shutting down" {
		t.Fatalf("ReadGoAway = (%d, %q, %v)", code, reason, err)
	}

	dst := Addr{IP: netip.MustParseAddr("203.0.113.10"), Port: 53}
	pkt, err := AppendUDPDatagram(nil, quic.StreamID(12), dst, []byte("hello"))
	if err != nil {
		t.Fatalf("AppendUDPDatagram: %v", err)
	}
	sid, gotAddr, payload, err := ParseUDPDatagram(pkt)
	if err != nil {
		t.Fatalf("ParseUDPDatagram: %v", err)
	}
	if sid != 12 || gotAddr != dst || string(payload) != "hello" {
		t.Fatalf("ParseUDPDatagram = (%d, %+v, %q)", sid, gotAddr, payload)
	}
	if _, _, _, err := ParseUDPDatagram([]byte{cmdUDP}); !errors.Is(err, ErrBadPacket) {
		t.Fatalf("expected ErrBadPacket for truncated datagram, got %v", err)
	}
}

func TestQUICStreamHalfCloseAndReset(t *testing.T) {
	psk := []byte("stream test psk")
	sTLS, _ := QUICServerTLSConfig(psk)
	cTLS, _ := QUICClientTLSConfig(psk, nil)
	udpS, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpS.Close()
	trS := &quic.Transport{Conn: udpS}
	defer trS.Close()
	ln, err := trS.Listen(sTLS, QUICConfig(true, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	udpC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpC.Close()
	trC := &quic.Transport{Conn: udpC}
	defer trC.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	srvCh := make(chan *quic.Conn, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err == nil {
			srvCh <- c
		}
	}()
	cConn, err := trC.Dial(ctx, udpS.LocalAddr(), cTLS, QUICConfig(false, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer cConn.CloseWithError(0, "")
	sConn := <-srvCh
	defer sConn.CloseWithError(0, "")

	// Half-close preserves reverse direction.
	csRaw, err := cConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cs := NewQUICStream(csRaw, cConn.LocalAddr(), cConn.RemoteAddr())
	if _, err := cs.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if err := cs.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	ssRaw, err := sConn.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ss := NewQUICStream(ssRaw, sConn.LocalAddr(), sConn.RemoteAddr())
	gotReq, err := io.ReadAll(ss)
	if err != nil || string(gotReq) != "req" {
		t.Fatalf("server read = %q, %v", gotReq, err)
	}
	if _, err := ss.Write([]byte("resp")); err != nil {
		t.Fatal(err)
	}
	ss.CloseWrite()
	gotResp, err := io.ReadAll(cs)
	if err != nil || string(gotResp) != "resp" {
		t.Fatalf("client read after half-close = %q, %v", gotResp, err)
	}

	// Abort maps to ErrReset on the peer and closes GetDieCh.
	cs2Raw, err := cConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cs2 := NewQUICStream(cs2Raw, cConn.LocalAddr(), cConn.RemoteAddr())
	if _, err := cs2.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	ss2Raw, err := sConn.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ss2 := NewQUICStream(ss2Raw, sConn.LocalAddr(), sConn.RemoteAddr())
	buf := make([]byte, 2)
	if _, err := io.ReadFull(ss2, buf); err != nil {
		t.Fatal(err)
	}
	cs2.Abort()
	_, err = ss2.Read(buf)
	if !errors.Is(err, ErrReset) {
		t.Fatalf("Read after peer Abort = %v, want ErrReset", err)
	}
	select {
	case <-ss2.GetDieCh():
	case <-time.After(time.Second):
		t.Fatal("GetDieCh did not close after peer Abort")
	}
}

type fakeRTT struct {
	min, latest, smoothed time.Duration
}

func (f *fakeRTT) HasMeasurement() bool         { return f.smoothed > 0 }
func (f *fakeRTT) MinRTT() time.Duration        { return f.min }
func (f *fakeRTT) LatestRTT() time.Duration     { return f.latest }
func (f *fakeRTT) SmoothedRTT() time.Duration   { return f.smoothed }
func (f *fakeRTT) MeanDeviation() time.Duration { return f.smoothed / 8 }
func (f *fakeRTT) MaxAckDelay() time.Duration   { return 25 * time.Millisecond }
func (f *fakeRTT) PTO(bool) time.Duration       { return 2 * f.smoothed }

func TestRatePacerSlowRateAndDeficit(t *testing.T) {
	// 100 KB/s pacing rate: polling every 5us (less than 1 byte/poll) must still accumulate tokens.
	rate := congestion.ByteCount(100_000)
	p := newRatePacer(1280, func() congestion.ByteCount { return rate })
	now := congestion.Now()
	// Drain full burst bucket.
	for p.Budget(now) >= 1280 {
		p.SentPacket(now, 1280)
	}
	wake := p.TimeUntilSend()
	if wake.IsZero() {
		t.Fatal("expected non-zero wake time once bucket drained")
	}
	// Poll frequently with 5us steps (0.5 bytes/step) up to wake.
	for cur := now; cur.Before(wake); cur = cur.Add(5 * time.Microsecond) {
		_ = p.Budget(cur)
	}
	if p.Budget(wake) < 1280 {
		t.Fatalf("budget at TimeUntilSend = %d, want >= 1280 (slow-rate credit lost)", p.Budget(wake))
	}
}

func TestBBR1StartupProbeBWLossToleranceAndIdleRetention(t *testing.T) {
	rtt := &fakeRTT{min: 50 * time.Millisecond, latest: 50 * time.Millisecond, smoothed: 50 * time.Millisecond}
	var inFlight congestion.ByteCount
	b := newBBR1Sender(rtt, 1280, func() congestion.ByteCount { return inFlight })
	if b.GetCongestionWindow() != bbr1DefaultIWPackets*1280 {
		t.Fatalf("initial cwnd = %d, want %d", b.GetCongestionWindow(), bbr1DefaultIWPackets*1280)
	}

	// Simulate 10 MB/s link over 50 ms RTT -> BDP = 500 KB (~390 packets).
	// Packets enter a 10 MB/s bottleneck (128 us/pkt) and are ACKed/lost after 50 ms RTT.
	type wirePkt struct {
		pn       congestion.PacketNumber
		sendTime congestion.Time
		ackTime  congestion.Time
		lost     bool
	}
	now := congestion.Now()
	bottleFree := now
	const (
		pktSize   congestion.ByteCount = 1280
		serialGap                      = 128 * time.Microsecond // 10 MB/s
		propRTT                        = 50 * time.Millisecond
	)
	var pn congestion.PacketNumber
	var queue []wirePkt
	simEnd := now.Add(2 * time.Second)
	for now.Before(simEnd) {
		// Send while cwnd and pacing allow.
		for b.CanSend(inFlight) && b.HasPacingBudget(now) {
			pn++
			inFlight += pktSize
			b.OnPacketSentEx(now, congestion.PacketNumberSpaceAppData, pn, pktSize, true, inFlight)
			if bottleFree.Before(now) {
				bottleFree = now
			}
			depart := bottleFree.Add(serialGap)
			bottleFree = depart
			queue = append(queue, wirePkt{
				pn:       pn,
				sendTime: now,
				ackTime:  depart.Add(propRTT),
				lost:     pn%20 == 0, // 5% loss
			})
		}
		if !b.CanSend(inFlight) {
			b.OnCwndLimited()
		}
		// Advance clock to earliest of next pacing wake or next arriving ACK.
		nextT := simEnd
		if len(queue) > 0 && queue[0].ackTime.Before(nextT) {
			nextT = queue[0].ackTime
		}
		if b.CanSend(inFlight) {
			if wake := b.TimeUntilSend(); !wake.IsZero() && wake.After(now) && wake.Before(nextT) {
				nextT = wake
			}
		}
		if !nextT.After(now) {
			nextT = now.Add(100 * time.Microsecond)
		}
		now = nextT
		// Deliver all packets whose ACK arrived by now.
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		prior := inFlight
		consumed := 0
		for consumed < len(queue) && !queue[consumed].ackTime.After(now) {
			p := queue[consumed]
			inFlight -= pktSize
			if p.lost {
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: pktSize, SendTime: p.sendTime})
			} else {
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: pktSize, SendTime: p.sendTime})
			}
			consumed++
		}
		if consumed > 0 {
			queue = queue[consumed:]
			b.OnCongestionEventEx(congestion.PacketNumberSpaceAppData, prior, inFlight, now, acked, lost, false)
		}
	}

	if b.maxBW.get() < 8_000_000 {
		t.Fatalf("BBRv1 bandwidth estimate under 5%% loss = %.0f B/s, expected >= 8 MB/s", b.maxBW.get())
	}
	if b.mode != bbr1ModeProbeBW && b.mode != bbr1ModeDrain {
		t.Fatalf("BBRv1 mode after 2 s = %d, expected Drain or ProbeBW", b.mode)
	}
	cwndBeforeIdle := b.GetCongestionWindow()
	// Idle for 15 seconds (past minRTTExpiry): exiting quiescence must not drop into PROBE_RTT or halve cwnd.
	afterIdle := now.Add(15 * time.Second)
	pn++
	inFlight = pktSize
	b.OnPacketSentEx(afterIdle, congestion.PacketNumberSpaceAppData, pn, pktSize, true, inFlight)
	inFlight = 0
	b.OnCongestionEventEx(congestion.PacketNumberSpaceAppData, 1280, 0, afterIdle.Add(50*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1280, SendTime: afterIdle}}, nil, false)
	if b.mode == bbr1ModeProbeRTT {
		t.Fatal("BBRv1 entered PROBE_RTT immediately upon exiting quiescence")
	}
	if b.GetCongestionWindow() < cwndBeforeIdle/2 {
		t.Fatalf("cwnd collapsed after idle: %d -> %d", cwndBeforeIdle, b.GetCongestionWindow())
	}
}

func TestBBR1AppLimitedBurstsStayInStartup(t *testing.T) {
	rtt := &fakeRTT{min: 600 * time.Millisecond, latest: 600 * time.Millisecond, smoothed: 600 * time.Millisecond}
	var inFlight congestion.ByteCount
	b := newBBR1Sender(rtt, 1280, func() congestion.ByteCount { return inFlight })

	now := congestion.Now()
	for i := congestion.PacketNumber(1); i <= 10; i++ {
		sendT := now.Add(time.Duration(i-1) * 700 * time.Millisecond)
		ackT := sendT.Add(600 * time.Millisecond)
		inFlight = 1280
		b.OnPacketSentEx(sendT, congestion.PacketNumberSpaceAppData, i, 1280, true, inFlight)
		inFlight = 0
		b.OnCongestionEventEx(congestion.PacketNumberSpaceAppData, 1280, 0, ackT,
			[]congestion.AckedPacketInfo{{PacketNumber: i, BytesAcked: 1280, SendTime: sendT}}, nil, false)
	}
	if b.fullBWReached || b.mode != bbr1ModeStartup {
		t.Fatalf("BBRv1 exited Startup during tiny app-limited bursts (mode=%d, fullBW=%v)", b.mode, b.fullBWReached)
	}
}

// TestQUICProtocolVectors verifies every hex vector in PROTOCOL.md Section 8.8.
func TestQUICProtocolVectors(t *testing.T) {
	psk := []byte("hikyaku example psk")
	serverPriv, clientPriv := deriveQUICKeypairs(psk)
	serverPub := serverPriv.Public().(ed25519.PublicKey)
	clientPub := clientPriv.Public().(ed25519.PublicKey)

	checks := []struct {
		name string
		got  []byte
		want string
	}{
		{"server_seed", serverPriv.Seed(), "ab564368ff055bf94244aa0b993794ee411ee2bfc3e46d99d917657e3f4a9550"},
		{"server_pubkey", serverPub, "a2f95fe5bfe8dd51b6e4d922e7bf8381ad62f29f11f63965241bacab3846a177"},
		{"client_seed", clientPriv.Seed(), "8a129572be030177405346820a3a8f0ba28c446b445edeae540646c70481a3d6"},
		{"client_pubkey", clientPub, "57787b9e215c14bf74008a75e19c1296020092ccd3e827510d902a464cf48c04"},
		{"ping_42", AppendPingDatagram(nil, 42), "010000002a"},
		{"pong_42", AppendPongDatagram(nil, 42), "020000002a"},
		{"goaway", AppendGoAway(nil, GoAwayShutdown, "server shutting down"), "030114736572766572207368757474696e6720646f776e"},
	}
	udp, err := AppendUDPDatagram(nil, 4, Addr{IP: netip.MustParseAddr("192.0.2.1"), Port: 53}, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	checks = append(checks, struct {
		name string
		got  []byte
		want string
	}{"udp_dgram", udp, "110401c000020100356869"})

	for _, tc := range checks {
		if gotHex := hex.EncodeToString(tc.got); gotHex != tc.want {
			t.Errorf("%s = %s, want %s", tc.name, gotHex, tc.want)
		}
	}
}

func TestQUIC0RTTAndRejection(t *testing.T) {
	psk := []byte("0rtt-mtls-test-key")
	serverTLS, err := QUICServerTLSConfig(psk)
	if err != nil {
		t.Fatal(err)
	}
	cache := tls.NewLRUClientSessionCache(16)
	clientTLS, err := QUICClientTLSConfig(psk, cache)
	if err != nil {
		t.Fatal(err)
	}

	startEarly := func(t *testing.T, addr string, sTLS *tls.Config) (*quic.EarlyListener, *quic.Transport, net.PacketConn) {
		t.Helper()
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		tr := &quic.Transport{Conn: pc}
		ln, err := tr.ListenEarly(sTLS, QUICConfig(true, nil))
		if err != nil {
			tr.Close()
			pc.Close()
			t.Fatal(err)
		}
		return ln, tr, pc
	}

	ln1, tr1, pc1 := startEarly(t, "127.0.0.1:0", serverTLS)
	srvAddr := pc1.LocalAddr()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	acceptEcho := func(ln *quic.EarlyListener) {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func(c *quic.Conn) {
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func(st *quic.Stream) {
						io.Copy(st, st)
						st.Close()
					}(s)
				}
			}(conn)
		}
	}
	go acceptEcho(ln1)

	cPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cPC.Close()
	cTr := &quic.Transport{Conn: cPC}
	defer cTr.Close()

	// First connection: 1-RTT populates ClientSessionCache.
	c1, err := cTr.DialEarly(ctx, srvAddr, clientTLS, QUICConfig(false, nil))
	if err != nil {
		t.Fatalf("first DialEarly: %v", err)
	}
	<-c1.HandshakeComplete()
	// Give NewSessionTicket a moment to arrive from the server.
	s1, err := c1.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s1.Write([]byte("seed"))
	s1.Close()
	if got, err := io.ReadAll(s1); err != nil || string(got) != "seed" {
		t.Fatalf("seed echo = %q, %v", got, err)
	}
	c1.CloseWithError(0, "done")

	// Second connection: must resume with 0-RTT and echo early stream data.
	c2, err := cTr.DialEarly(ctx, srvAddr, clientTLS, QUICConfig(false, nil))
	if err != nil {
		t.Fatalf("second DialEarly: %v", err)
	}
	s2, err := c2.OpenStream()
	if err != nil {
		t.Fatalf("0-RTT OpenStream: %v", err)
	}
	if _, err := s2.Write([]byte("early-hello")); err != nil {
		t.Fatalf("0-RTT Write: %v", err)
	}
	s2.Close()
	if got, err := io.ReadAll(s2); err != nil || string(got) != "early-hello" {
		t.Fatalf("0-RTT echo = %q, %v", got, err)
	}
	<-c2.HandshakeComplete()
	if !c2.ConnectionState().Used0RTT {
		t.Fatalf("expected Used0RTT=true on resumed mTLS connection, got false")
	}
	c2.CloseWithError(0, "done")
	ln1.Close()
	tr1.Close()
	pc1.Close()

	// Restart server on the same address with a fresh TLS config (new ticket key) so 0-RTT is rejected.
	serverTLS2, err := QUICServerTLSConfig(psk)
	if err != nil {
		t.Fatal(err)
	}
	ln2, tr2, pc2 := startEarly(t, srvAddr.String(), serverTLS2)
	defer pc2.Close()
	defer tr2.Close()
	defer ln2.Close()
	go acceptEcho(ln2)

	c3, err := cTr.DialEarly(ctx, srvAddr, clientTLS, QUICConfig(false, nil))
	if err != nil {
		t.Fatalf("third DialEarly: %v", err)
	}
	defer c3.CloseWithError(0, "done")
	s3, err := c3.OpenStream()
	if err != nil {
		t.Fatalf("rejected-0RTT OpenStream: %v", err)
	}
	_, _ = s3.Write([]byte("must-replay"))
	_, readErr := io.ReadAll(s3)
	if !errors.Is(readErr, quic.Err0RTTRejected) {
		t.Fatalf("read after 0-RTT rejection = %v, want quic.Err0RTTRejected", readErr)
	}
	next, err := c3.NextConnection(ctx)
	if err != nil {
		t.Fatalf("NextConnection: %v", err)
	}
	s3Replay, err := next.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync after NextConnection: %v", err)
	}
	s3Replay.Write([]byte("replayed-ok"))
	s3Replay.Close()
	if got, err := io.ReadAll(s3Replay); err != nil || string(got) != "replayed-ok" {
		t.Fatalf("replayed echo = %q, %v", got, err)
	}
}

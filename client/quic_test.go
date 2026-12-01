package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SukkaLab/quic-go"
	"github.com/SukkaW/hikyaku/proxy"
)

func newQUICTestClient(t *testing.T, server, psk string, edit func(*Config)) *Client {
	t.Helper()
	return newTestClient(t, server, psk, func(cfg *Config) {
		cfg.Transport = "quic"
		if edit != nil {
			edit(cfg)
		}
	})
}

func TestQUICDialContextAndHybridUDP(t *testing.T) {
	if _, err := New(Config{Server: "127.0.0.1", Port: 8444, PSK: "x", Transport: "sctp"}); err == nil {
		t.Fatal("New accepted unsupported transport")
	}

	psk := "quic-dial-context-test"
	var pktDials atomic.Int32
	c := newQUICTestClient(t, startServer(t, psk), psk, func(cfg *Config) {
		cfg.PacketDialer = func(_ context.Context, network, address string) (net.PacketConn, error) {
			pktDials.Add(1)
			return net.ListenPacket(network, address)
		}
	})
	ctx := context.Background()

	t.Run("tcp", func(t *testing.T) {
		conn, err := c.DialContext(ctx, "tcp", echoTCP(t))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("quic-ping")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len("quic-ping"))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "quic-ping" {
			t.Fatalf("read %q, %v; want echo", got, err)
		}
		if pktDials.Load() == 0 {
			t.Fatal("PacketDialer was not invoked")
		}
	})

	t.Run("refused returns ResultError", func(t *testing.T) {
		closed, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := closed.Addr().String()
		closed.Close()
		conn, err := c.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		var failed *ResultError
		if !errors.As(err, &failed) || failed.Code != proxy.ResultRefused {
			t.Fatalf("read %v; want *ResultError(ResultRefused)", err)
		}
	})

	t.Run("hybrid UDP datagram and oversized stream fallback", func(t *testing.T) {
		echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { echoPC.Close() })
		go func() {
			buf := make([]byte, 8192)
			for {
				n, addr, err := echoPC.ReadFrom(buf)
				if err != nil {
					return
				}
				echoPC.WriteTo(buf[:n], addr)
			}
		}()
		echoAddr := echoPC.LocalAddr().(*net.UDPAddr)

		pc, err := c.ListenPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		pc.SetDeadline(time.Now().Add(5 * time.Second))

		// Packet 1 (before/during RESULT OK, with domain resolution).
		first := []byte("hello-first")
		if _, err := pc.WriteTo(first, hostAddr(net.JoinHostPort("localhost", strconv.Itoa(echoAddr.Port)))); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 8192)
		n, from, err := pc.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], first) || from.String() != echoAddr.String() {
			t.Fatalf("first udp echo = %q from %v, err %v", buf[:n], from, err)
		}

		// Packet 2 (normal size over QUIC DATAGRAM after RESULT OK).
		small := []byte("hello-datagram")
		if _, err := pc.WriteTo(small, echoAddr); err != nil {
			t.Fatal(err)
		}
		n, from, err = pc.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], small) || from.String() != echoAddr.String() {
			t.Fatalf("datagram udp echo = %q from %v, err %v", buf[:n], from, err)
		}

		// Packet 3 (oversized 4000-byte UDP packet exceeds MaxDatagramPayloadSize -> falls back to stream).
		big := make([]byte, 4000)
		rand.Read(big)
		if _, err := pc.WriteTo(big, echoAddr); err != nil {
			t.Fatal(err)
		}
		n, from, err = pc.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], big) || from.String() != echoAddr.String() {
			t.Fatalf("oversized udp echo len=%d equal=%v from=%v err=%v", n, bytes.Equal(buf[:n], big), from, err)
		}

		// Read deadline returns timeout error.
		pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _, err = pc.ReadFrom(buf)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read after deadline = %v, want os.ErrDeadlineExceeded", err)
		}
	})
}

func TestQUICCloseNoGoroutineLeak(t *testing.T) {
	psk := "quic-close-test"
	server := startServer(t, psk)
	echo := echoTCP(t)
	// Allow background tests to settle before capturing baseline.
	time.Sleep(50 * time.Millisecond)
	before := runtime.NumGoroutine()

	c := newQUICTestClient(t, server, psk, func(cfg *Config) { cfg.MaxCarriers = 2 })
	conn, err := c.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "QUIC carrier acknowledged", func() bool { return c.pool.acked() >= 1 })
	pc.Close()
	c.Close()
	if _, err := io.ReadFull(conn, make([]byte, 1)); err == nil {
		t.Fatal("stream survived Close")
	}
	conn.Close()
	if _, err := c.DialContext(context.Background(), "tcp", echo); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial after Close = %v, want net.ErrClosed", err)
	}
	waitFor(t, "QUIC client goroutines to exit", func() bool { return runtime.NumGoroutine() <= before+2 })
}

func fakeQUICServer(t *testing.T, psk string, onConn func(*quic.Conn)) (string, func()) {
	t.Helper()
	tlsConf, err := proxy.QUICServerTLSConfig([]byte(psk))
	if err != nil {
		t.Fatal(err)
	}
	return fakeQUICServerWithTLS(t, "127.0.0.1:0", tlsConf, onConn)
}

func fakeQUICServerWithTLS(t *testing.T, listenAddr string, tlsConf *tls.Config, onConn func(*quic.Conn)) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: pc}
	ln, err := tr.ListenEarly(tlsConf, proxy.QUICConfig(true, nil))
	if err != nil {
		tr.Close()
		pc.Close()
		t.Fatal(err)
	}
	stop := func() {
		ln.Close()
		tr.Close()
		pc.Close()
	}
	t.Cleanup(stop)
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go onConn(conn)
		}
	}()
	return pc.LocalAddr().String(), stop
}

func TestQUICGoAwayStandsByAndRedials(t *testing.T) {
	psk := "quic-goaway-test"
	var accepted atomic.Int32
	addr, _ := fakeQUICServer(t, psk, func(conn *quic.Conn) {
		accepted.Add(1)
		<-conn.HandshakeComplete()
		u, err := conn.OpenUniStream()
		if err != nil {
			return
		}
		u.Write(proxy.AppendGoAway(nil, proxy.GoAwayShutdown, "restarting"))
		u.Close()
		<-conn.Context().Done()
	})
	c := newQUICTestClient(t, addr, psk, func(cfg *Config) { cfg.MaxCarriers = 1 })
	c.Warm()
	waitFor(t, "QUIC carrier to stand by after GOAWAY", func() bool { return len(c.pool.standing()) > 0 })
	if reason := c.pool.standing()[0].goaway.Load(); reason == nil || *reason != "restarting" {
		t.Fatalf("standby GOAWAY reason = %v, want restarting", reason)
	}
	waitFor(t, "immediate redial after GOAWAY", func() bool { return accepted.Load() >= 2 })
}

func TestQUICUnansweredPingStandsBy(t *testing.T) {
	psk := "quic-unanswered-ping-test"
	addr, _ := fakeQUICServer(t, psk, func(conn *quic.Conn) {
		// Accept handshake but answer zero PING datagrams.
		<-conn.Context().Done()
	})
	c := newQUICTestClient(t, addr, psk, func(cfg *Config) { cfg.MaxCarriers = 1 })
	c.Warm()
	waitFor(t, "QUIC carrier acknowledged", func() bool { return c.pool.acked() == 1 })
	deadline := time.Now().Add(healthCheck + maxReplyDeadline + 3*time.Second)
	for len(c.pool.standing()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("QUIC carrier whose DATAGRAM PINGs go unanswered kept its slot")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestQUIC0RTTRejectionReplaysTLSAndGatesNonTLS(t *testing.T) {
	psk := "quic-0rtt-rejection-test"
	var nonTLSBeforeHS atomic.Int32
	var tlsServed atomic.Int32
	var plainServed atomic.Int32

	handleStreams := func(conn *quic.Conn) {
		// Answer PING datagrams so the carrier stays healthy.
		go func() {
			var pong [5]byte
			for {
				b, err := conn.ReceiveDatagram(conn.Context())
				if err != nil {
					return
				}
				if cmd, id, ok := proxy.ParsePingPongDatagram(b); ok && cmd == proxy.CtrlPing {
					_ = conn.SendDatagram(proxy.AppendPongDatagram(pong[:0], id))
				}
			}
		}()
		for {
			st, err := conn.AcceptStream(conn.Context())
			if err != nil {
				return
			}
			go func(s *quic.Stream) {
				qs := proxy.NewQUICStream(s, conn.LocalAddr(), conn.RemoteAddr())
				defer qs.Close()
				_, isUDP, err := proxy.ReadRequest(qs)
				if err != nil {
					return
				}
				_ = proxy.WriteAck(qs)
				_ = proxy.WriteResult(qs, proxy.ResultOK, "")
				if isUDP {
					return
				}
				buf := make([]byte, 64)
				n, err := qs.Read(buf)
				if err != nil || n == 0 {
					return
				}
				// Check whether handshake had already completed when non-TLS payload arrived.
				isTLS := n >= 2 && buf[0] == 0x16 && buf[1] == 0x03
				if !isTLS {
					select {
					case <-conn.HandshakeComplete():
					default:
						nonTLSBeforeHS.Add(1)
					}
					plainServed.Add(1)
				} else {
					tlsServed.Add(1)
				}
				qs.Write([]byte("ok"))
			}(st)
		}
	}

	tls1, err := proxy.QUICServerTLSConfig([]byte(psk))
	if err != nil {
		t.Fatal(err)
	}
	addr, stop1 := fakeQUICServerWithTLS(t, "127.0.0.1:0", tls1, handleStreams)

	c := newQUICTestClient(t, addr, psk, func(cfg *Config) { cfg.MaxCarriers = 1 })
	// Step 1: 1-RTT connection populates ClientSessionCache with a ticket from tls1.
	conn1, err := c.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	conn1.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn1.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 'a'}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn1, reply); err != nil || string(reply) != "ok" {
		t.Fatalf("seed stream = %q, %v", reply, err)
	}
	conn1.Close()
	// Close idle carrier while keeping ClientSessionCache intact, then restart server with new ticket keys.
	c.CloseIdleConnections()
	waitFor(t, "carrier closed", func() bool { return c.pool.openSlots() == 0 })
	stop1()

	tls2, err := proxy.QUICServerTLSConfig([]byte(psk))
	if err != nil {
		t.Fatal(err)
	}
	_, stop2 := fakeQUICServerWithTLS(t, addr, tls2, handleStreams)
	defer stop2()

	// Step 2: Client dials using cached ticket from tls1 -> server tls2 rejects 0-RTT!
	// Both a TLS stream (sent in 0-RTT and replayed after Err0RTTRejected) and a plain stream
	// (gated until HandshakeComplete) must succeed cleanly.
	tlsConn, err := c.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()
	plainConn, err := c.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer plainConn.Close()

	tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	plainConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := tlsConn.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 'b'}); err != nil {
		t.Fatalf("TLS write during 0-RTT rejection: %v", err)
	}
	if _, err := plainConn.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatalf("plain write during 0-RTT rejection: %v", err)
	}
	if _, err := io.ReadFull(tlsConn, reply); err != nil || string(reply) != "ok" {
		t.Fatalf("TLS reply after 0-RTT rejection = %q, %v", reply, err)
	}
	if _, err := io.ReadFull(plainConn, reply); err != nil || string(reply) != "ok" {
		t.Fatalf("plain reply after 0-RTT rejection = %q, %v", reply, err)
	}
	if nonTLSBeforeHS.Load() != 0 {
		t.Fatalf("%d non-TLS streams arrived before HandshakeComplete", nonTLSBeforeHS.Load())
	}
	if plainServed.Load() != 1 {
		t.Fatalf("plain stream delivered %d times, want 1", plainServed.Load())
	}
	if tlsServed.Load() < 2 {
		t.Fatalf("tlsServed = %d, want >= 2", tlsServed.Load())
	}
}

func TestQUICReplayOnCarrierDeath(t *testing.T) {
	psk := "quic-replay-death-test"
	server := startServer(t, psk)
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 'p', 'i', 'n', 'g'}
	origin, received := stallingOrigin(t, len(hello))

	c := newQUICTestClient(t, server, psk, func(cfg *Config) { cfg.MaxCarriers = 2 })
	conn, err := c.DialContext(context.Background(), "tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("origin never got first flight")
	}

	c.pool.mu.Lock()
	var busy *carrier
	for _, car := range c.pool.carriers {
		if car != nil && car.numStreams() > 0 {
			busy = car
		}
	}
	c.pool.mu.Unlock()
	if busy == nil {
		t.Fatal("no QUIC carrier holds the stream")
	}
	busy.close()

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, 2)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ok" {
		t.Fatalf("read after QUIC carrier death = %q, %v; want replayed ok", got, err)
	}
	if again := <-received; !bytes.Equal(again, hello) {
		t.Fatalf("replayed first flight %q, want %q", again, hello)
	}
}

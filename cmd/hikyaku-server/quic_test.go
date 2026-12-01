package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
	"github.com/SukkaW/quic-go"
)

func TestQUICServerPingPongAndGoAway(t *testing.T) {
	t.Cleanup(endShutdown)
	psk := []byte("server-quic-test")
	sTLS, err := proxy.QUICServerTLSConfig(psk)
	if err != nil {
		t.Fatal(err)
	}
	cTLS, err := proxy.QUICClientTLSConfig(psk, nil)
	if err != nil {
		t.Fatal(err)
	}

	sPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sPC.Close()
	sTr := &quic.Transport{Conn: sPC}
	defer sTr.Close()
	ln, err := sTr.ListenEarly(sTLS, proxy.QUICConfig(true, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveQUIC(ln, newOutbound())

	cPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cPC.Close()
	cTr := &quic.Transport{Conn: cPC}
	defer cTr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := cTr.DialEarly(ctx, sPC.LocalAddr(), cTLS, proxy.QUICConfig(false, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "done")
	<-conn.HandshakeComplete()

	if err := conn.SendDatagram(proxy.AppendPingDatagram(nil, 42)); err != nil {
		t.Fatal(err)
	}
	dgram, err := conn.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cmd, id, ok := proxy.ParsePingPongDatagram(dgram); !ok || cmd != proxy.CtrlPong || id != 42 {
		t.Fatalf("got datagram (%d, %d, %v), want PONG 42", cmd, id, ok)
	}

	go goAway()
	uni, err := conn.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	code, reason, err := proxy.ReadGoAway(uni)
	if err != nil || code != proxy.GoAwayShutdown || reason != "server shutting down" {
		t.Fatalf("GOAWAY = (%d, %q, %v), want shutdown", code, reason, err)
	}
}

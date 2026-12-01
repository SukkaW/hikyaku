package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/SukkaLab/quic-go"
	"github.com/SukkaLab/quic-go/quicvarint"
	"github.com/SukkaW/hikyaku/proxy"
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

// TestQUICSpecIndependentInterop implements a minimal QUIC client solely from PROTOCOL.md
// Section 8 (independent HKDF, independent self-signed Ed25519 cert with different serial/rand,
// raw wire framing) and verifies interoperability against serveQUIC.
func TestQUICSpecIndependentInterop(t *testing.T) {
	t.Cleanup(endShutdown)
	psk := []byte("hikyaku example psk")

	// Start real hikyaku QUIC server.
	sTLS, err := proxy.QUICServerTLSConfig(psk)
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
	ln, err := sTr.ListenEarly(sTLS, proxy.QUICConfig(true, proxy.QUICCongestionFactory()))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveQUIC(ln, newOutbound())

	// Independent client deriving Ed25519 keys straight from PROTOCOL.md 8.2.
	serverSeed, err := hkdf.Key(sha256.New, psk, []byte("hikyaku quic v0"), "hikyaku quic server key", 32)
	if err != nil {
		t.Fatal(err)
	}
	clientSeed, err := hkdf.Key(sha256.New, psk, []byte("hikyaku quic v0"), "hikyaku quic client key", 32)
	if err != nil {
		t.Fatal(err)
	}
	expectedServerPub := ed25519.NewKeyFromSeed(serverSeed).Public().(ed25519.PublicKey)
	clientPriv := ed25519.NewKeyFromSeed(clientSeed)
	// Deliberately use a different serial and rand.Reader to prove peer verification pins only the public key.
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: "independent-client"},
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, clientPriv.Public(), clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	specClientTLS := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"hikyaku-0"},
		ServerName:         "hikyaku",
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: clientPriv}},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) != 1 {
				return errors.New("expected 1 cert")
			}
			c, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			pub, ok := c.PublicKey.(ed25519.PublicKey)
			if !ok || subtle.ConstantTimeCompare(pub, expectedServerPub) != 1 {
				return errors.New("server pubkey mismatch")
			}
			return nil
		},
	}

	cPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cPC.Close()
	cTr := &quic.Transport{Conn: cPC}
	defer cTr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := cTr.Dial(ctx, sPC.LocalAddr(), specClientTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("independent client dial: %v", err)
	}
	defer conn.CloseWithError(0, "")

	// 1. Raw PING/PONG datagram per Section 8.5.
	if err := conn.SendDatagram([]byte{0x01, 0x00, 0x00, 0x00, 0x2a}); err != nil {
		t.Fatal(err)
	}
	pong, err := conn.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(pong, []byte{0x02, 0x00, 0x00, 0x00, 0x2a}) {
		t.Fatalf("raw PONG = %x, %v; want 020000002a", pong, err)
	}

	// 2. Raw TCP CONNECT stream per Sections 5 + 8.4.
	echoTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoTCP.Close()
	go func() {
		c, err := echoTCP.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	tcpAddr := echoTCP.Addr().(*net.TCPAddr)
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req := []byte{0x10, 0x01, 127, 0, 0, 1, byte(tcpAddr.Port >> 8), byte(tcpAddr.Port)}
	req = append(req, []byte("spec-ok")...)
	if _, err := st.Write(req); err != nil {
		t.Fatal(err)
	}
	st.Close()
	resp, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	// Expect 0x20 (ACK) || 0x21 0x00 0x00 (RESULT OK) || "spec-ok".
	wantResp := append([]byte{0x20, 0x21, 0x00, 0x00}, []byte("spec-ok")...)
	if !bytes.Equal(resp, wantResp) {
		t.Fatalf("TCP stream response = %x, want %x", resp, wantResp)
	}

	// 3. Raw hybrid UDP datagram per Section 8.6.
	echoUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoUDP.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := echoUDP.ReadFrom(b)
			if err != nil {
				return
			}
			echoUDP.WriteTo(b[:n], a)
		}
	}()
	udpAddr := echoUDP.LocalAddr().(*net.UDPAddr)
	ust, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer ust.Close()
	if _, err := ust.Write([]byte{0x11}); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(ust, hdr); err != nil || !bytes.Equal(hdr, []byte{0x20, 0x21, 0x00, 0x00}) {
		t.Fatalf("UDP stream header = %x, %v; want 20210000", hdr, err)
	}
	dgram := append([]byte{0x11}, quicvarint.Append(nil, uint64(ust.StreamID()))...)
	dgram = append(dgram, 0x01, 127, 0, 0, 1)
	dgram = binary.BigEndian.AppendUint16(dgram, uint16(udpAddr.Port))
	dgram = append(dgram, []byte("hi")...)
	if err := conn.SendDatagram(dgram); err != nil {
		t.Fatal(err)
	}
	replyDgram, err := conn.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(replyDgram, dgram) {
		t.Fatalf("hybrid UDP reply datagram = %x, %v; want %x", replyDgram, err, dgram)
	}
}

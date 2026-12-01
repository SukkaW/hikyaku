package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/SukkaLab/quic-go"
	"github.com/SukkaW/hikyaku/proxy"
)

func serveQUIC(ln *quic.EarlyListener, out *outbound) error {
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return err
		}
		go serveQUICCarrier(conn, out)
	}
}

func serveQUICCarrier(conn *quic.Conn, out *outbound) {
	defer conn.CloseWithError(0, "")

	var active atomic.Int32
	live.Lock()
	live.quicCarriers[conn] = &active
	goingAway := live.goingAway
	live.Unlock()
	if goingAway {
		go sendQUICGoAway(conn)
	}
	defer func() {
		live.Lock()
		delete(live.quicCarriers, conn)
		live.Unlock()
	}()

	assocs := newServerUDPAssocs()
	go handleQUICDatagrams(conn, assocs)

	ctx := conn.Context()
	for {
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		active.Add(1)
		qs := proxy.NewQUICStream(st, conn.LocalAddr(), conn.RemoteAddr())
		go func() {
			defer active.Add(-1)
			out.handleWithUDP(qs, func(net.Conn) {
				out.relayQUICUDP(qs, conn, assocs)
			})
		}()
	}
}

func sendQUICGoAway(conn *quic.Conn) {
	u, err := conn.OpenUniStream()
	if err != nil {
		return
	}
	_, _ = u.Write(proxy.AppendGoAway(nil, proxy.GoAwayShutdown, "server shutting down"))
	_ = u.Close()
}

func handleQUICDatagrams(conn *quic.Conn, assocs *serverUDPAssocs) {
	ctx := conn.Context()
	var pong [5]byte
	for {
		b, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if cmd, id, ok := proxy.ParsePingPongDatagram(b); ok {
			if cmd == proxy.CtrlPing {
				_ = conn.SendDatagram(proxy.AppendPongDatagram(pong[:0], id))
			}
			continue
		}
		sid, dst, payload, err := proxy.ParseUDPDatagram(b)
		if err != nil {
			continue
		}
		if assoc := assocs.get(sid); assoc != nil {
			assoc.enqueue(dst, payload)
		}
	}
}

type serverUDPPkt struct {
	dst     proxy.Addr
	payload []byte
}

type serverUDPAssoc struct {
	dgrams chan serverUDPPkt
	stop   chan struct{}
}

func (a *serverUDPAssoc) enqueue(dst proxy.Addr, payload []byte) {
	select {
	case a.dgrams <- serverUDPPkt{dst: dst, payload: payload}:
	default:
		// Drop newest on burst overflow; UDP is unreliable and PING/PONG must never block.
	}
}

type serverUDPAssocs struct {
	mu sync.RWMutex
	m  map[quic.StreamID]*serverUDPAssoc
}

func newServerUDPAssocs() *serverUDPAssocs {
	return &serverUDPAssocs{m: make(map[quic.StreamID]*serverUDPAssoc)}
}

func (s *serverUDPAssocs) set(id quic.StreamID, a *serverUDPAssoc) {
	s.mu.Lock()
	s.m[id] = a
	s.mu.Unlock()
}

func (s *serverUDPAssocs) get(id quic.StreamID) *serverUDPAssoc {
	s.mu.RLock()
	a := s.m[id]
	s.mu.RUnlock()
	return a
}

func (s *serverUDPAssocs) del(id quic.StreamID) {
	s.mu.Lock()
	delete(s.m, id)
	s.mu.Unlock()
}

// relayQUICUDP serves a hybrid-UDP association (Decision 4A): normal packets travel as
// QUIC DATAGRAMs tagged with streamID; oversized packets fall back to the 0x11 stream.
func (o *outbound) relayQUICUDP(qs *proxy.QUICStream, conn *quic.Conn, assocs *serverUDPAssocs) {
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		log.Printf("udp: %v", err)
		proxy.WriteResult(qs, proxy.ResultServerError, err.Error())
		return
	}
	defer udp.Close()

	sid := qs.StreamID()
	assoc := &serverUDPAssoc{
		dgrams: make(chan serverUDPPkt, 256),
		stop:   make(chan struct{}),
	}
	// Register before sending RESULT OK so datagrams sent once the client sees OK never race.
	assocs.set(sid, assoc)
	defer func() {
		assocs.del(sid)
		close(assoc.stop)
	}()

	if err := proxy.WriteResult(qs, proxy.ResultOK, ""); err != nil {
		return
	}

	// Destination -> client: prefer QUIC DATAGRAM, fall back to stream on DatagramTooLargeError.
	go func() {
		defer qs.Close()
		buf := make([]byte, proxy.MaxPacket)
		var dgram []byte
		for {
			n, from, err := udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			source := proxy.Addr{IP: from.Addr().Unmap(), Port: from.Port()}
			var tooLarge *quic.DatagramTooLargeError
			dgram, err = proxy.AppendUDPDatagram(dgram[:0], sid, source, buf[:n])
			if err == nil {
				err = conn.SendDatagram(dgram)
				if err == nil {
					continue
				}
				if !errors.As(err, &tooLarge) {
					if conn.Context().Err() != nil {
						return
					}
					continue
				}
			}
			if err := proxy.WritePacket(qs, source, buf[:n]); err != nil {
				if errors.Is(err, proxy.ErrBadPacket) {
					continue
				}
				return
			}
		}
	}()

	var resolveMu sync.Mutex
	resolved := make(map[string]netip.Addr)
	sendTarget := func(dst proxy.Addr, payload []byte) {
		resolveMu.Lock()
		to, ok := o.udpTarget(dst, resolved)
		resolveMu.Unlock()
		if ok {
			udp.WriteToUDPAddrPort(payload, to)
		}
	}

	// Client QUIC DATAGRAMs -> destination.
	go func() {
		for {
			select {
			case pkt := <-assoc.dgrams:
				sendTarget(pkt.dst, pkt.payload)
			case <-assoc.stop:
				return
			}
		}
	}()

	// Client stream (first-RTT packets, oversized fallback, and association close) -> destination.
	buf := make([]byte, proxy.MaxPacket)
	for {
		dst, payload, err := proxy.ReadPacket(qs, buf)
		if errors.Is(err, proxy.ErrBadPacket) {
			continue
		}
		if err != nil {
			return
		}
		sendTarget(dst, payload)
	}
}

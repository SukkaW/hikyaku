package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/SukkaLab/quic-go"
	"github.com/SukkaLab/quic-go/congestion"
	"github.com/SukkaLab/quic-go/quicvarint"
)

const (
	// QUIC flow-control windows derived from target BDP (8 MiB covers 500 Mbit/s at
	// 50 ms even with delayed updates; 128 MiB connection limit stays non-binding so
	// stalled streams cannot freeze a carrier).
	quicInitialStreamWindow = 4 << 20
	quicMaxStreamWindow     = 8 << 20
	quicInitialConnWindow   = 8 << 20
	quicMaxConnWindow       = 128 << 20

	quicIdleTimeout      = 60 * time.Second
	quicHandshakeTimeout = 10 * time.Second
	quicMaxStreams       = 1 << 16
	quicClientUniStreams = 16
)

// QUICConfig returns the standard QUIC transport configuration for a Hikyaku client or
// server carrier.
func QUICConfig(isServer bool, ccFactory congestion.Factory) *quic.Config {
	maxUni := int64(quicClientUniStreams)
	if isServer {
		maxUni = -1
	}
	return &quic.Config{
		HandshakeIdleTimeout:           quicHandshakeTimeout,
		MaxIdleTimeout:                 quicIdleTimeout,
		KeepAlivePeriod:                0, // Hikyaku sends its own DATAGRAM PINGs
		InitialStreamReceiveWindow:     quicInitialStreamWindow,
		MaxStreamReceiveWindow:         quicMaxStreamWindow,
		InitialConnectionReceiveWindow: quicInitialConnWindow,
		MaxConnectionReceiveWindow:     quicMaxConnWindow,
		MaxIncomingStreams:             quicMaxStreams,
		MaxIncomingUniStreams:          maxUni,
		EnableDatagrams:                true,
		Allow0RTT:                      isServer,
		DisablePathMTUDiscovery:        false,
		NewCongestionController:        ccFactory,
	}
}

// AppendPingDatagram appends a QUIC DATAGRAM PING payload: [0x01][id u32be].
func AppendPingDatagram(b []byte, id uint32) []byte {
	b = append(b, CtrlPing)
	return binary.BigEndian.AppendUint32(b, id)
}

// AppendPongDatagram appends a QUIC DATAGRAM PONG payload: [0x02][id u32be].
func AppendPongDatagram(b []byte, id uint32) []byte {
	b = append(b, CtrlPong)
	return binary.BigEndian.AppendUint32(b, id)
}

// ParsePingPongDatagram parses a 5-byte PING or PONG QUIC DATAGRAM.
func ParsePingPongDatagram(b []byte) (cmd byte, id uint32, ok bool) {
	if len(b) != 5 || (b[0] != CtrlPing && b[0] != CtrlPong) {
		return 0, 0, false
	}
	return b[0], binary.BigEndian.Uint32(b[1:5]), true
}

// AppendGoAway appends a GOAWAY frame for a server-initiated unidirectional stream:
// [0x03][code u8][length u8][reason].
func AppendGoAway(b []byte, code byte, reason string) []byte {
	if len(reason) > 255 {
		reason = reason[:255]
	}
	b = append(b, CtrlGoAway, code, byte(len(reason)))
	return append(b, reason...)
}

// ReadGoAway reads a GOAWAY frame from a server-initiated unidirectional stream.
func ReadGoAway(r io.Reader) (code byte, reason string, err error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	if hdr[0] != CtrlGoAway {
		return 0, "", fmt.Errorf("unexpected control command 0x%02x", hdr[0])
	}
	if hdr[2] == 0 {
		return hdr[1], "", nil
	}
	msg := make([]byte, hdr[2])
	if _, err := io.ReadFull(r, msg); err != nil {
		return hdr[1], "", nil
	}
	return hdr[1], string(msg), nil
}

// AppendUDPDatagram appends a hybrid-UDP QUIC DATAGRAM payload:
// [0x11][varint streamID][ADDR][PAYLOAD].
func AppendUDPDatagram(b []byte, streamID quic.StreamID, addr Addr, payload []byte) ([]byte, error) {
	b = append(b, cmdUDP)
	b = quicvarint.Append(b, uint64(streamID))
	b, err := appendAddr(b, addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadPacket, err)
	}
	return append(b, payload...), nil
}

// ParseUDPDatagram parses a hybrid-UDP QUIC DATAGRAM payload. The returned payload slice
// aliases b.
func ParseUDPDatagram(b []byte) (quic.StreamID, Addr, []byte, error) {
	if len(b) < 2 || b[0] != cmdUDP {
		return 0, Addr{}, nil, ErrBadPacket
	}
	id, n, err := quicvarint.Parse(b[1:])
	if err != nil {
		return 0, Addr{}, nil, fmt.Errorf("%w: %v", ErrBadPacket, err)
	}
	rest := b[1+n:]
	rd := bytes.NewReader(rest)
	addr, err := readAddr(rd)
	if err != nil {
		return 0, Addr{}, nil, fmt.Errorf("%w: %v", ErrBadPacket, err)
	}
	return quic.StreamID(id), addr, rest[len(rest)-rd.Len():], nil
}

// QUICStream adapts a *quic.Stream to net.Conn with Hikyaku's half-close, reset, and
// relay hooks (NoDRS, CloseWrite, Abort, GetDieCh).
type QUICStream struct {
	*quic.Stream
	local  net.Addr
	remote net.Addr

	closeOnce sync.Once
	onRead    func(int)
	onWrite   func(int)
	onClose   func()
}

// NewQUICStream wraps a bidirectional QUIC stream as a net.Conn.
func NewQUICStream(s *quic.Stream, local, remote net.Addr) *QUICStream {
	return &QUICStream{Stream: s, local: local, remote: remote}
}

// SetCallbacks installs optional I/O and close callbacks for carrier activity tracking.
func (s *QUICStream) SetCallbacks(onRead, onWrite func(int), onClose func()) {
	s.onRead = onRead
	s.onWrite = onWrite
	s.onClose = onClose
}

func mapQUICStreamErr(err error) error {
	var se *quic.StreamError
	if errors.As(err, &se) && se.Remote && se.ErrorCode == quic.StreamErrorCode(ResetAborted) {
		return ErrReset
	}
	return err
}

func (s *QUICStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if n > 0 && s.onRead != nil {
		s.onRead(n)
	}
	if err != nil {
		err = mapQUICStreamErr(err)
	}
	return n, err
}

func (s *QUICStream) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	if n > 0 && s.onWrite != nil {
		s.onWrite(n)
	}
	if err != nil {
		err = mapQUICStreamErr(err)
	}
	return n, err
}

// CloseWrite half-closes the stream by sending a QUIC FIN while keeping reads open.
func (s *QUICStream) CloseWrite() error {
	return s.Stream.Close()
}

// Close shuts down both directions of the stream and wakes any flow-control-blocked Write.
func (s *QUICStream) Close() error {
	s.Stream.CancelRead(0)
	err := s.Stream.Close()
	_ = s.Stream.SetWriteDeadline(time.Now())
	s.closeOnce.Do(func() {
		if s.onClose != nil {
			s.onClose()
		}
	})
	return err
}

// Abort resets both directions with ResetAborted so the peer sees ErrReset.
func (s *QUICStream) Abort() {
	code := quic.StreamErrorCode(ResetAborted)
	s.Stream.CancelWrite(code)
	s.Stream.CancelRead(code)
	s.closeOnce.Do(func() {
		if s.onClose != nil {
			s.onClose()
		}
	})
}

// GetDieCh closes when the peer cancels the stream or the connection closes.
func (s *QUICStream) GetDieCh() <-chan struct{} {
	return s.Stream.Context().Done()
}

// NoDRS signals proxy.Relay to copy straight through without TCP dynamic record sizing.
func (s *QUICStream) NoDRS() bool { return true }

func (s *QUICStream) LocalAddr() net.Addr  { return s.local }
func (s *QUICStream) RemoteAddr() net.Addr { return s.remote }

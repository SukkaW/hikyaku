// Package client dials TCP and UDP through a hikyaku server.
package client

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

// Level is the severity of a logged event.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

// Config configures a Client.
type Config struct {
	// Server is the host name or IP address of the hikyaku server.
	Server string
	Port   uint16
	PSK    string
	// Transport selects the carrier transport: "tcp" (default when empty) or "quic".
	Transport string
	// MaxCarriers caps the connections to the server; 0 means 4.
	MaxCarriers int
	// IdleTimeout closes a connection to the server that has carried no stream for
	// this long. 0 keeps idle connections open, each pinged every 15 seconds.
	IdleTimeout time.Duration
	// Dialer opens each TCP connection to the server, with network "tcp" and address
	// Server:Port. nil uses a net.Dialer.
	Dialer func(ctx context.Context, network, address string) (net.Conn, error)
	// PacketDialer opens the local UDP socket for each QUIC carrier, with network
	// "udp4" or "udp6" and an empty address. nil uses net.ListenUDP.
	PacketDialer func(ctx context.Context, network, address string) (net.PacketConn, error)
	// Logf receives the client's events. nil discards them.
	Logf func(level Level, format string, args ...any)
}

// ResultError is a failure the server reported reaching a destination.
type ResultError = proxy.ResultError

// Client connects to destinations through a hikyaku server. It opens connections to
// the server as streams need them. Its methods are safe for concurrent use.
type Client struct {
	pool *pool
}

// New returns a Client for cfg. It does not connect to the server.
func New(cfg Config) (*Client, error) {
	switch {
	case cfg.Server == "":
		return nil, errors.New("client: Server is required")
	case cfg.Port == 0:
		return nil, errors.New("client: Port is required")
	case cfg.PSK == "":
		return nil, errors.New("client: PSK is required")
	case cfg.MaxCarriers < 0:
		return nil, errors.New("client: MaxCarriers must not be negative")
	case cfg.Transport != "" && cfg.Transport != "tcp" && cfg.Transport != "quic":
		return nil, errors.New("client: unsupported Transport " + strconv.Quote(cfg.Transport))
	}
	p := newPool(net.JoinHostPort(cfg.Server, strconv.Itoa(int(cfg.Port))), []byte(cfg.PSK), cmp.Or(cfg.MaxCarriers, 4))
	p.transport = cmp.Or(cfg.Transport, "tcp")
	if p.transport == "quic" {
		qs, err := newQUICState([]byte(cfg.PSK))
		if err != nil {
			return nil, err
		}
		p.quic = qs
	}
	if cfg.Dialer != nil {
		p.dialer = cfg.Dialer
	}
	if cfg.PacketDialer != nil {
		p.packetDialer = cfg.PacketDialer
	}
	if cfg.Logf != nil {
		p.logf = cfg.Logf
	}
	p.idleTimeout = cfg.IdleTimeout
	return &Client{pool: p}, nil
}

// DialContext connects to address, a host:port whose host the server resolves.
//
// For "tcp", "tcp4" and "tcp6" it returns as soon as a stream is open, before the
// server has reached the destination; if the server cannot reach it, the first Read
// returns a *ResultError. For "udp", "udp4" and "udp6" it returns a UDP association
// that sends to address only.
//
// ctx bounds only the wait for a connection to the server; cancelling it later does
// not affect the returned connection.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dst, err := parseAddr(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		r, err := newReplayStream(ctx, c.pool, dst)
		if err != nil {
			return nil, err
		}
		return r, nil
	case "udp", "udp4", "udp6":
		pc, err := c.listenPacket(ctx)
		if err != nil {
			return nil, err
		}
		return &boundConn{udpAssoc: pc, to: dst}, nil
	}
	return nil, net.UnknownNetworkError(network)
}

// ListenPacket opens a UDP association. Each packet names its own destination, and
// WriteTo takes any net.Addr whose String is host:port, a host name included.
//
// ctx bounds only the wait for a connection to the server.
func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	pc, err := c.listenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return pc, nil
}

func (c *Client) listenPacket(ctx context.Context) (udpAssoc, error) {
	// Decision 3C-1: UDP associations never send 0-RTT early data.
	carrier, s, err := c.pool.openStreamMode(ctx, false)
	if err != nil {
		return nil, err
	}
	return carrier.link.newUDPAssoc(s)
}

// Warm opens the first connection to the server now, instead of on the first dial.
func (c *Client) Warm() { c.pool.warm() }

// Reset closes every connection to the server, ending the streams on them, as after a
// network change. The client then reconnects.
func (c *Client) Reset() { c.pool.reset() }

// SetKeepIdleConnections sets whether connections to the server stay open while they
// carry no stream. While false, idle connections close at once, and each other one
// closes shortly after its last stream ends.
func (c *Client) SetKeepIdleConnections(keep bool) {
	c.pool.closeIdle.Store(!keep)
	if !keep {
		c.pool.closeIdleCarriers()
	}
}

// CloseIdleConnections closes the connections to the server that carry no stream.
func (c *Client) CloseIdleConnections() { c.pool.closeIdleCarriers() }

// Close closes every connection to the server and stops the client, without waiting
// for the network. Dials after Close fail with net.ErrClosed.
func (c *Client) Close() error {
	c.pool.close()
	return nil
}

func parseAddr(address string) (proxy.Addr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return proxy.Addr{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return proxy.Addr{}, errors.New("invalid port " + strconv.Quote(port))
	}
	if host == "" {
		return proxy.Addr{}, errors.New("missing host in " + strconv.Quote(address))
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return proxy.Addr{IP: ip.Unmap(), Port: uint16(n)}, nil
	}
	return proxy.Addr{Domain: host, Port: uint16(n)}, nil
}

// packetConn is a UDP association over one stream.
type packetConn struct {
	stream  *carrierStream
	writeMu sync.Mutex
	readMu  sync.Mutex
	buf     []byte // guarded by readMu
}

func (c *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		source, payload, err := proxy.ReadPacket(c.stream, c.buf)
		if errors.Is(err, proxy.ErrBadPacket) {
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		return copy(b, payload), netAddr(source), nil
	}
}

func (c *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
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

func (c *packetConn) write(dst proxy.Addr, b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := proxy.WritePacket(c.stream, dst, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *packetConn) Close() error                       { return c.stream.Close() }
func (c *packetConn) LocalAddr() net.Addr                { return c.stream.LocalAddr() }
func (c *packetConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *packetConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *packetConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// boundConn is a UDP association that sends to one address, as DialContext returns.
// It reads packets from every source.
type boundConn struct {
	udpAssoc
	to proxy.Addr
}

func (c *boundConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

func (c *boundConn) Write(b []byte) (int, error) { return c.write(c.to, b) }
func (c *boundConn) RemoteAddr() net.Addr        { return netAddr(c.to) }

func netAddr(a proxy.Addr) net.Addr {
	if a.Domain != "" {
		return hostAddr(a.String())
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(a.IP, a.Port))
}

// hostAddr is a UDP address that keeps its host name.
type hostAddr string

func (hostAddr) Network() string  { return "udp" }
func (a hostAddr) String() string { return string(a) }

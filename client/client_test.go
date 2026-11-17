package client

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

func newTestClient(t *testing.T, server, psk string, edit func(*Config)) *Client {
	t.Helper()
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Server: host, Port: uint16(n), PSK: psk}
	if edit != nil {
		edit(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func echoUDP(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func TestDialContext(t *testing.T) {
	psk := "dial-context-test"
	c := newTestClient(t, startServer(t, psk), psk, nil)
	ctx := context.Background()

	t.Run("tcp", func(t *testing.T) {
		conn, err := c.DialContext(ctx, "tcp", echoTCP(t))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
			t.Fatalf("read %q, %v; want the echo", got, err)
		}
	})
	t.Run("unreachable destination fails the first read", func(t *testing.T) {
		closed, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := closed.Addr().String()
		closed.Close()
		conn, err := c.DialContext(ctx, "tcp", address)
		if err != nil {
			t.Fatalf("dial %v; want it to return before the server reaches the destination", err)
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		var failed *ResultError
		if !errors.As(err, &failed) || failed.Code != proxy.ResultRefused {
			t.Fatalf("read %v; want a *ResultError for a refused connection", err)
		}
	})
	t.Run("udp", func(t *testing.T) {
		echo := echoUDP(t)
		conn, err := c.DialContext(ctx, "udp", echo.String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 64)
		n, err := conn.Read(got)
		if err != nil || string(got[:n]) != "ping" {
			t.Fatalf("read %q, %v; want the echo", got[:n], err)
		}
	})
	t.Run("listen packet", func(t *testing.T) {
		echo := echoUDP(t)
		pc, err := c.ListenPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		pc.SetDeadline(time.Now().Add(5 * time.Second))
		// A host name is resolved by the server.
		if _, err := pc.WriteTo([]byte("ping"), hostAddr(net.JoinHostPort("localhost", strconv.Itoa(echo.Port)))); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 64)
		n, from, err := pc.ReadFrom(got)
		if err != nil || string(got[:n]) != "ping" {
			t.Fatalf("read %q, %v; want the echo", got[:n], err)
		}
		if from.String() != echo.String() {
			t.Fatalf("reply from %s, want %s", from, echo)
		}
	})
	t.Run("bad address", func(t *testing.T) {
		if _, err := c.DialContext(ctx, "tcp", "no-port"); err == nil {
			t.Fatal("dialed an address without a port")
		}
		if _, err := c.DialContext(ctx, "unix", "/tmp/x:1"); err == nil {
			t.Fatal("dialed an unsupported network")
		}
	})
}

func TestNew(t *testing.T) {
	for _, cfg := range []Config{
		{Port: 1, PSK: "x"},
		{Server: "a", PSK: "x"},
		{Server: "a", Port: 1},
		{Server: "a", Port: 1, PSK: "x", MaxCarriers: -1},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) accepted an incomplete config", cfg)
		}
	}

	psk := "new-test"
	server := startServer(t, psk)
	var dials atomic.Int32
	var mu sync.Mutex
	var addresses, logs []string
	c := newTestClient(t, server, psk, func(cfg *Config) {
		cfg.Dialer = func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			mu.Lock()
			addresses = append(addresses, network+" "+address)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
		cfg.Logf = func(_ Level, format string, args ...any) {
			mu.Lock()
			logs = append(logs, format)
			mu.Unlock()
		}
	})
	if n := len(c.pool.carriers); n != 4 {
		t.Fatalf("%d slots, want the default 4", n)
	}
	time.Sleep(100 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("%d dials before any request, want none", n)
	}
	c.Warm()
	waitFor(t, "the warm carrier acknowledged", func() bool { return c.pool.acked() == 1 })
	mu.Lock()
	defer mu.Unlock()
	if len(addresses) != 1 || addresses[0] != "tcp "+server {
		t.Fatalf("dialed %q, want one tcp dial to %s", addresses, server)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "ready") {
		t.Fatalf("logged %q, want the carrier reported ready", logs)
	}
}

func TestDialContextCancelled(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := closed.Addr().String()
	closed.Close() // every carrier dial is refused, so no carrier ever comes
	c := newTestClient(t, server, "cancel-test", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = c.DialContext(ctx, "tcp", "example.com:443")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial %v; want the context's deadline", err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("dial returned %s after its context ended", waited)
	}
}

func TestClose(t *testing.T) {
	psk := "close-test"
	server := startServer(t, psk)
	echo := echoTCP(t)
	before := runtime.NumGoroutine()
	c := newTestClient(t, server, psk, nil)
	conn, err := c.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the carrier acknowledged", func() bool { return c.pool.acked() == 1 })
	c.Close()
	if _, err := io.ReadFull(conn, make([]byte, 1)); err == nil {
		t.Fatal("a stream survived Close")
	}
	conn.Close()
	if _, err := c.DialContext(context.Background(), "tcp", echo); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial after Close: %v, want net.ErrClosed", err)
	}
	waitFor(t, "the client's goroutines to end", func() bool { return runtime.NumGoroutine() <= before })
}

func TestIdleTimeout(t *testing.T) {
	psk := "idle-timeout-test"
	c := newTestClient(t, startServer(t, psk), psk, func(cfg *Config) {
		cfg.MaxCarriers = 1
		cfg.IdleTimeout = time.Second
	})
	echo := echoTCP(t)
	conn, err := c.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the carrier acknowledged", func() bool { return c.pool.acked() == 1 })
	conn.Close()
	waitFor(t, "the idle carrier closed", func() bool { return c.pool.openSlots() == 0 })
	conn, err = c.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("dial after the idle carrier closed: %v", err)
	}
	conn.Close()
}

func TestSetKeepIdleConnections(t *testing.T) {
	psk := "keep-idle-test"
	c := newTestClient(t, startServer(t, psk), psk, nil)
	c.Warm()
	waitFor(t, "the warm carrier acknowledged", func() bool { return c.pool.acked() == 1 })
	c.SetKeepIdleConnections(false)
	waitFor(t, "the idle carrier closed", func() bool { return c.pool.openSlots() == 0 })

	conn, err := c.DialContext(context.Background(), "tcp", echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the carrier acknowledged", func() bool { return c.pool.acked() == 1 })
	time.Sleep(2 * healthCheck)
	if n := c.pool.openSlots(); n != 1 {
		t.Fatalf("%d carriers for one stream, want no spare while idle carriers are not kept", n)
	}
	conn.Close()
	waitFor(t, "the carrier closed after its last stream", func() bool { return c.pool.openSlots() == 0 })
}

func TestReset(t *testing.T) {
	psk := "reset-test"
	c := newTestClient(t, startServer(t, psk), psk, nil)
	c.Warm()
	waitFor(t, "the warm carrier acknowledged", func() bool { return c.pool.acked() == 1 })
	c.pool.mu.Lock()
	old := c.pool.carriers[0]
	c.pool.mu.Unlock()
	c.Reset()
	if !old.down() {
		t.Fatal("the carrier stayed up after Reset")
	}
	waitFor(t, "a new carrier acknowledged", func() bool {
		c.pool.mu.Lock()
		defer c.pool.mu.Unlock()
		now := c.pool.carriers[0]
		return now != nil && now != old && now.conn.Acked()
	})
}

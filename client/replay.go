package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SukkaLab/quic-go"
	"github.com/SukkaW/hikyaku/proxy"
)

const (
	maxReplayBuffer = 64 << 10
	maxReplays      = 2
	// requestDelay is how long a new stream's request waits to share one write with
	// the app's first bytes. Client-first protocols (TLS, HTTP) send theirs sooner;
	// server-first ones (SSH, SMTP) get the request alone after this long.
	requestDelay = 10 * time.Millisecond
)

// replayStream relays one app connection over a carrier stream. Until the first
// response byte arrives it keeps a copy of what the app sent, so a stream whose
// carrier dies or goes silent can move to another carrier without the app noticing.
// Only streams that start with a TLS handshake record replay: resending one just
// starts a fresh TLS session at the origin, while a plain request could run twice.
type replayStream struct {
	pool        *pool
	destination proxy.Addr

	stream     atomic.Pointer[carrierStream]
	carrier    atomic.Pointer[carrier]
	replayable atomic.Bool
	answered   atomic.Bool
	moving     atomic.Bool // the carrier went silent, so the stream should move
	closed     atomic.Bool
	closeCh    chan struct{}
	closeOnce  sync.Once

	mu      sync.Mutex // serializes Write, buffering and replays
	started bool
	request []byte // not sent yet: waiting to ride with the app's first bytes
	flush   *time.Timer
	sent    []byte
	replays int
	// writeClosed records that the app half-closed, so a replay half-closes again.
	writeClosed bool
}

func newReplayStream(ctx context.Context, p *pool, destination proxy.Addr) (*replayStream, error) {
	r := &replayStream{pool: p, destination: destination, closeCh: make(chan struct{})}
	if err := r.attach(ctx, true); err != nil {
		return nil, err
	}
	return r, nil
}

// attach opens a stream on the best carrier. A replay resends the request with what
// the app already sent; a new stream holds its request for the app's first bytes.
func (r *replayStream) attach(ctx context.Context, allowEarly bool) error {
	c, s, err := r.pool.openStreamMode(ctx, allowEarly)
	if err != nil {
		return err
	}
	request, err := proxy.AppendConnect(nil, r.destination)
	if err != nil {
		s.Close()
		return err
	}
	if len(r.sent) > 0 {
		if _, err := s.Write(append(request, r.sent...)); err != nil {
			s.Close()
			return err
		}
	}
	r.stream.Store(s)
	r.carrier.Store(c)
	r.moving.Store(false)
	if len(r.sent) == 0 {
		// Armed only once the stream is stored, since flushRequest writes to it.
		r.request = request
		r.flush = time.AfterFunc(requestDelay, r.flushRequest)
	}
	if r.replayable.Load() {
		c.track(r)
	}
	return nil
}

// flushRequest sends a request the app gave no bytes to ride with.
func (r *replayStream) flushRequest() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.request != nil && !r.closed.Load() {
		r.started = true
		s, err := r.ensureNonEarlyStreamLocked()
		if err != nil {
			r.request = nil
			return
		}
		// A failed write shows up on the stream's next Read or Write.
		s.Write(r.request)
		r.request = nil
	}
}

// ensureNonEarlyStreamLocked enforces Decision 3C-1: non-TLS streams wait for QUIC
// 1-RTT handshake completion before sending any bytes, swapping in a fresh 1-RTT stream
// if 0-RTT was rejected before anything went on the wire. Caller holds r.mu.
func (r *replayStream) ensureNonEarlyStreamLocked() (*carrierStream, error) {
	c := r.carrier.Load()
	s := r.stream.Load()
	if !c.link.isEarly() {
		return s, nil
	}
	select {
	case <-c.link.handshakeDone():
	case <-r.closeCh:
		return nil, net.ErrClosed
	case <-r.pool.ctx.Done():
		return nil, net.ErrClosed
	}
	if r.closed.Load() {
		return nil, net.ErrClosed
	}
	if !c.link.was0RTTRejected() && !c.down() {
		return s, nil
	}
	s.Close()
	nc, ns, err := r.pool.openStreamMode(r.pool.ctx, false)
	if err != nil {
		return nil, err
	}
	r.stream.Store(ns)
	r.carrier.Store(nc)
	return ns, nil
}

func (r *replayStream) Write(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		r.started = true
		if len(b) >= 2 && b[0] == 0x16 && b[1] == 0x03 {
			r.replayable.Store(true)
			r.carrier.Load().track(r)
		} else if _, err := r.ensureNonEarlyStreamLocked(); err != nil {
			return 0, err
		}
	}
	if r.replayable.Load() && !r.answered.Load() {
		if len(r.sent)+len(b) <= maxReplayBuffer {
			r.sent = append(r.sent, b...)
		} else {
			r.stopReplay()
		}
	} else {
		r.sent = nil
	}
	s := r.stream.Load()
	out := b
	if r.request != nil {
		r.flush.Stop()
		out = append(r.request, b...)
		r.request = nil
	}
	_, err := s.Write(out)
	if err != nil && r.replayLocked(s, err) {
		// b went out with the buffer resent on the new stream.
		return len(b), nil
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (r *replayStream) Read(b []byte) (int, error) {
	for {
		s := r.stream.Load()
		n, err := s.Read(b)
		if n > 0 {
			r.markAnswered()
			return n, err
		}
		var failed *proxy.ResultError
		if errors.As(err, &failed) {
			r.pool.logf(LevelDebug, "%s: %v", r.destination, err)
			return n, err
		}
		r.mu.Lock()
		replayed := err != nil && r.replayLocked(s, err)
		r.mu.Unlock()
		if !replayed {
			return n, err
		}
	}
}

// replayLocked moves to another carrier if s failed before any response arrived
// because its carrier is down or went silent, and reports whether to carry on with
// the new stream. The caller holds r.mu.
func (r *replayStream) replayLocked(s *carrierStream, cause error) bool {
	if s != r.stream.Load() {
		return true
	}
	c := r.carrier.Load()
	rejected0RTT := errors.Is(cause, quic.Err0RTTRejected)
	if rejected0RTT && r.request != nil && !r.closed.Load() {
		// Zero bytes have left the client; wait for 1-RTT and replace the unused stream.
		if r.flush != nil {
			r.flush.Stop()
		}
		s.Close()
		if err := r.attach(r.pool.ctx, false); err != nil {
			return false
		}
		return true
	}
	if r.answered.Load() || !r.replayable.Load() || r.closed.Load() || r.replays >= maxReplays ||
		!(c.down() || r.moving.Load() || rejected0RTT) {
		return false
	}
	r.replays++
	c.untrack(r)
	if !r.moving.Load() {
		// abandon closes a moving stream itself, after its RESET.
		s.Close()
	}
	// The app's dial has returned, so only the client's lifetime bounds the move.
	if err := r.attach(r.pool.ctx, !rejected0RTT); err != nil {
		return false
	}
	if r.writeClosed {
		r.stream.Load().CloseWrite()
	}
	if r.closed.Load() {
		// Close ran while the stream moved; attach tracked it on the new carrier.
		r.carrier.Load().untrack(r)
		r.stream.Load().Close()
		return false
	}
	return true
}

// markAnswered must not wait for r.mu: a Write blocked on a full window holds it, and
// that Write may only drain once the app reads this response. The next Write drops
// the replay buffer if r.mu is busy now.
func (r *replayStream) markAnswered() {
	if r.answered.Swap(true) {
		return
	}
	r.carrier.Load().untrack(r)
	if r.mu.TryLock() {
		r.sent = nil
		r.mu.Unlock()
	}
}

// stopReplay gives up on replaying once the app sends more than the buffer holds.
// The caller holds r.mu.
func (r *replayStream) stopReplay() {
	r.replayable.Store(false)
	r.sent = nil
	r.carrier.Load().untrack(r)
}

// abandon moves an unanswered replayable stream off a carrier that went silent.
// The read deadline wakes the stream's reader to move now; the old stream is reset
// before its FIN, off the pool's path, as the carrier's writes may be stuck.
func (r *replayStream) abandon(c *carrier) {
	if r.carrier.Load() == c && r.replayable.Load() && !r.answered.Load() {
		r.moving.Store(true)
		s := r.stream.Load()
		s.SetReadDeadline(time.Now())
		go func() {
			s.Abort()
			s.Close()
		}()
	}
}

func (r *replayStream) Close() error {
	r.closed.Store(true)
	r.closeOnce.Do(func() { close(r.closeCh) })
	if r.flush != nil {
		r.flush.Stop()
	}
	r.carrier.Load().untrack(r)
	return r.stream.Load().Close()
}

// CloseWrite half-closes the stream, sending first a request that is still waiting
// for the app's first bytes.
func (r *replayStream) CloseWrite() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writeClosed = true
	if r.request != nil {
		r.flush.Stop()
		r.started = true
		if s, err := r.ensureNonEarlyStreamLocked(); err == nil {
			// A failed write shows up on the stream's next Read.
			s.Write(r.request)
		}
		r.request = nil
	}
	return r.stream.Load().CloseWrite()
}

func (r *replayStream) Abort()      { r.stream.Load().Abort() }
func (r *replayStream) NoDRS() bool { return r.stream.Load().NoDRS() }

func (r *replayStream) LocalAddr() net.Addr               { return r.stream.Load().LocalAddr() }
func (r *replayStream) RemoteAddr() net.Addr              { return r.stream.Load().RemoteAddr() }
func (r *replayStream) SetDeadline(t time.Time) error     { return r.stream.Load().SetDeadline(t) }
func (r *replayStream) SetReadDeadline(t time.Time) error { return r.stream.Load().SetReadDeadline(t) }
func (r *replayStream) SetWriteDeadline(t time.Time) error {
	return r.stream.Load().SetWriteDeadline(t)
}

func (c *carrier) track(r *replayStream) {
	c.mu.Lock()
	if c.unanswered == nil {
		c.unanswered = make(map[*replayStream]struct{})
	}
	c.unanswered[r] = struct{}{}
	c.mu.Unlock()
}

func (c *carrier) untrack(r *replayStream) {
	c.mu.Lock()
	delete(c.unanswered, r)
	c.mu.Unlock()
}

// moveUnanswered sends streams that have not heard back yet to another carrier.
func (c *carrier) moveUnanswered() {
	c.mu.Lock()
	streams := make([]*replayStream, 0, len(c.unanswered))
	for r := range c.unanswered {
		streams = append(streams, r)
	}
	c.mu.Unlock()
	for _, r := range streams {
		r.abandon(c)
	}
}

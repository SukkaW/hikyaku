package main

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// tuneCarrier limits unsent data in the kernel so smux keeps scheduling streams
// fairly, and asks for BBR; it reports which options the kernel refused.
func tuneCarrier(conn net.Conn) error {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return err
	}
	var lowatErr, bbrErr error
	if err := raw.Control(func(fd uintptr) {
		lowatErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 16384)
		bbrErr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
	}); err != nil {
		return err
	}
	var errs []error
	if lowatErr != nil {
		errs = append(errs, fmt.Errorf("TCP_NOTSENT_LOWAT: %w", lowatErr))
	}
	if bbrErr != nil {
		errs = append(errs, fmt.Errorf("TCP_CONGESTION bbr: %w", bbrErr))
	}
	return errors.Join(errs...)
}

const udpSocketBuffer = 7 << 20

// tuneUDPSocket requests 7 MiB send/receive buffers and reports if the kernel clamped
// them (e.g. net.core.rmem_max / net.core.wmem_max).
func tuneUDPSocket(conn *net.UDPConn) error {
	_ = conn.SetReadBuffer(udpSocketBuffer)
	_ = conn.SetWriteBuffer(udpSocketBuffer)
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var rcv, snd int
	var rErr, sErr error
	if err := raw.Control(func(fd uintptr) {
		rcv, rErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		snd, sErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
	}); err != nil {
		return err
	}
	var errs []error
	// Linux doubles SO_RCVBUF/SO_SNDBUF when reporting back via getsockopt.
	if rErr != nil {
		errs = append(errs, fmt.Errorf("SO_RCVBUF: %w", rErr))
	} else if rcv/2 < udpSocketBuffer {
		errs = append(errs, fmt.Errorf("receive buffer clamped to %d bytes (wanted %d; raise net.core.rmem_max)", rcv/2, udpSocketBuffer))
	}
	if sErr != nil {
		errs = append(errs, fmt.Errorf("SO_SNDBUF: %w", sErr))
	} else if snd/2 < udpSocketBuffer {
		errs = append(errs, fmt.Errorf("send buffer clamped to %d bytes (wanted %d; raise net.core.wmem_max)", snd/2, udpSocketBuffer))
	}
	return errors.Join(errs...)
}

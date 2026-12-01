//go:build !linux

package main

import (
	"errors"
	"fmt"
	"net"
)

func tuneCarrier(net.Conn) error { return nil }

const udpSocketBuffer = 7 << 20

func tuneUDPSocket(conn *net.UDPConn) error {
	var errs []error
	if err := conn.SetReadBuffer(udpSocketBuffer); err != nil {
		errs = append(errs, fmt.Errorf("receive buffer %d: %w", udpSocketBuffer, err))
	}
	if err := conn.SetWriteBuffer(udpSocketBuffer); err != nil {
		errs = append(errs, fmt.Errorf("send buffer %d: %w", udpSocketBuffer, err))
	}
	return errors.Join(errs...)
}

//go:build !linux

package main

import "net"

func tuneCarrier(net.Conn) error { return nil }

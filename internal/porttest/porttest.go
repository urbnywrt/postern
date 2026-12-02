// Package porttest hands tests TCP ports to listen on.
//
// A port that the kernel picks for a listener on port 0 is one of its ephemeral
// range, and so is the local port of every outgoing connection. A test that
// closes such a listener and binds the port again later may find it taken in
// between, by any socket of any process: go test runs the test binaries of
// several packages at once. The ports here come from below the ephemeral range
// of every system the tests run on (Linux starts it at 32768, Windows and macOS
// at 49152), where the kernel never picks a port by itself.
package porttest

import (
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"testing"
)

// Lo and Hi bound the ports that Free and FreeDual return: [Lo, Hi). The
// integration tests of the engines pick theirs from 20000 up.
const (
	Lo = 10000
	Hi = 20000
)

// given are the ports that this process has handed out or found in use; none
// is handed out again.
var given sync.Map

// Free returns n different TCP ports that nothing listens on now on 127.0.0.1.
func Free(t testing.TB, n int) []uint32 {
	t.Helper()
	ports := make([]uint32, 0, n)
	for range n {
		ports = append(ports, pick(t, "tcp4", "127.0.0.1"))
	}
	return ports
}

// FreeDual returns a TCP port that nothing listens on now on any address, IPv4
// and IPv6.
func FreeDual(t testing.TB) uint32 {
	t.Helper()
	return pick(t, "tcp", "")
}

// pick returns a random port of [Lo, Hi) that this process has not handed out
// and that a listener of the network can bind on the host now. Another process
// may pick the same port at the same moment, but with ten thousand to pick
// from that is rare.
func pick(t testing.TB, network, host string) uint32 {
	t.Helper()
	for range 1000 {
		port := Lo + rand.IntN(Hi-Lo) //nolint:gosec // a port number for a test, not a secret
		if _, taken := given.LoadOrStore(port, true); taken {
			continue
		}
		ln, err := net.Listen(network, net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			continue // in use: it stays in given, and is not tried again
		}
		if err := ln.Close(); err != nil {
			t.Fatalf("porttest: closing the listener of port %d: %v", port, err)
		}
		return uint32(port)
	}
	t.Fatalf("porttest: no free port in %d-%d", Lo, Hi-1)
	return 0
}

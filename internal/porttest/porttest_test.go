package porttest

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestFreeGivesDifferentPortsThatCanBeBound(t *testing.T) {
	ports := Free(t, 50)
	seen := map[uint32]bool{}
	for _, p := range ports {
		if p < Lo || p >= Hi {
			t.Errorf("port %d is not in [%d, %d)", p, Lo, Hi)
		}
		if seen[p] {
			t.Errorf("port %d is given twice", p)
		}
		seen[p] = true
		ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p))))
		if err != nil {
			t.Errorf("port %d cannot be bound: %v", p, err)
			continue
		}
		_ = ln.Close()
	}
	for _, p := range Free(t, 50) {
		if seen[p] {
			t.Errorf("port %d is given again by a later call", p)
		}
	}
}

func TestFreeDualCanBeBoundOnEveryAddress(t *testing.T) {
	p := FreeDual(t)
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(int(p)))
	if err != nil {
		t.Fatalf("port %d cannot be bound on every address: %v", p, err)
	}
	_ = ln.Close()
}

// The ports are below the ephemeral range of this machine, where the kernel
// never picks one for a listener on port 0 or an outgoing connection.
func TestPortsAreBelowTheEphemeralRange(t *testing.T) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		t.Skip("no ephemeral range to read here:", err)
	}
	low, err := strconv.Atoi(strings.Fields(string(data))[0])
	if err != nil {
		t.Fatalf("the ephemeral range %q: %v", data, err)
	}
	if Hi > low {
		t.Errorf("the ports go up to %d, into the ephemeral range, which starts at %d", Hi-1, low)
	}
}

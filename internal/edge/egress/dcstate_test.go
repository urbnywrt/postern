package egress

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	edgev1 "github.com/urbnywrt/postern/gen/go/postern/edge/v1"
)

// The datacenters of these tests: two in 149.154.167.0/24 and one in
// 149.154.175.0/24.
const (
	dcA  = "149.154.167.51:443"
	dcA2 = "149.154.167.91:443"
	dcB  = "149.154.175.50:443"
)

// dcScript is a member's view of the datacenters: each answers after its delay,
// or refuses the connection while it is set to fail.
type dcScript struct {
	mu      sync.Mutex
	delays  map[string]time.Duration
	failing map[string]bool
}

func newDCScript(delays map[string]time.Duration) *dcScript {
	return &dcScript{delays: delays, failing: make(map[string]bool)}
}

func (s *dcScript) fail(dcs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.failing)
	for _, dc := range dcs {
		s.failing[dc] = true
	}
}

func (s *dcScript) dialer() *fakeDialer {
	return &fakeDialer{fn: func(ctx context.Context, addr string) (net.Conn, error) {
		s.mu.Lock()
		delay, failing := s.delays[addr], s.failing[addr]
		s.mu.Unlock()
		if failing {
			return nil, opErr(syscall.ECONNREFUSED)
		}
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return dcPipe(dcAnswers), nil
	}}
}

func dcCheck(dcs ...string) checkConfig {
	return checkConfig{timeout: time.Second, failThreshold: 3, recoverThreshold: 2, dcAddrs: dcs}
}

// dcRound probes m through r and records the result, as a round of the checks
// does.
func dcRound(r *Router, m *member, c checkConfig) probeResult {
	res := r.probeMember(context.Background(), m, c)
	m.record(res, c, r.d.clock.Now())
	return res
}

func TestProbeChecksEveryDatacenterAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dcs := []string{dcA, dcA2, dcB}
		s := newDCScript(map[string]time.Duration{dcA: 300 * time.Millisecond, dcA2: 300 * time.Millisecond, dcB: 300 * time.Millisecond})
		r := newProbeRouter(realClock{})
		m := &member{key: "m", dialer: s.dialer()}
		start := time.Now()
		res := dcRound(r, m, dcCheck(dcs...))
		if took := time.Since(start); took >= 600*time.Millisecond {
			t.Errorf("the round took %v, want the 300 ms of one datacenter", took)
		}
		if !res.ok || len(res.dcs) != 3 {
			t.Fatalf("result %+v, want a success with 3 datacenters", res)
		}
		for _, d := range res.dcs {
			if !d.ok {
				t.Errorf("datacenter %s did not answer: %v", d.addr, d.err)
			}
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, dc := range dcs {
			if st := m.dcs[dc]; st == nil || !st.answered {
				t.Errorf("datacenter %s is not recorded as answered: %+v", dc, st)
			}
		}
	})
}

func TestLatencyIsTheLowestOfTheDatacenters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newDCScript(map[string]time.Duration{dcA: 300 * time.Millisecond, dcA2: 40 * time.Millisecond, dcB: 120 * time.Millisecond})
		r := newProbeRouter(realClock{})
		m := &member{key: "m", dialer: s.dialer()}
		dcRound(r, m, dcCheck(dcA, dcA2, dcB))
		if got := m.report("c").GetLatencyMs(); got < 30 || got > 50 {
			t.Errorf("latency %d ms, want 40", got)
		}
	})
}

func TestDatacenterUnreachableAfterTwoRounds(t *testing.T) {
	s := newDCScript(nil)
	r := newProbeRouter(newFakeClock())
	m := &member{key: "m", dialer: s.dialer()}
	c := dcCheck(dcA, dcB)
	inA, inB := netip.MustParseAddr("149.154.167.99"), netip.MustParseAddr("149.154.175.7")

	s.fail(dcA)
	dcRound(r, m, c)
	if !m.reachable(inA) || !m.reachable(inB) {
		t.Errorf("after one failed round: %v %v, want both reachable", m.reachable(inA), m.reachable(inB))
	}
	dcRound(r, m, c)
	if m.reachable(inA) {
		t.Error("after two failed rounds the subnet of DC A is reachable")
	}
	if !m.reachable(inB) {
		t.Error("the subnet of DC B, which answers, is unreachable")
	}
	s.fail()
	dcRound(r, m, c)
	if !m.reachable(inA) || !m.reachable(inB) {
		t.Errorf("after DC A answered again: %v %v, want both reachable", m.reachable(inA), m.reachable(inB))
	}
}

func TestReachableNeedsEveryDatacenterOfTheSubnet(t *testing.T) {
	s := newDCScript(nil)
	r := newProbeRouter(newFakeClock())
	m := &member{key: "m", dialer: s.dialer()}
	c := dcCheck(dcA, dcA2, dcB)
	target := netip.MustParseAddr("149.154.167.5")

	s.fail(dcA)
	dcRound(r, m, c)
	dcRound(r, m, c)
	if !m.reachable(target) {
		t.Error("one datacenter of two in the subnet failed, and the subnet is unreachable")
	}
	s.fail(dcA, dcA2)
	dcRound(r, m, c)
	dcRound(r, m, c)
	if m.reachable(target) {
		t.Error("every datacenter of the subnet failed twice, and the subnet is reachable")
	}
}

func TestReachableForAnotherNetwork(t *testing.T) {
	s := newDCScript(nil)
	r := newProbeRouter(newFakeClock())
	m := &member{key: "m", dialer: s.dialer()}
	c := dcCheck(dcA, dcB, "dc.example:443")
	s.fail(dcA, dcB, "dc.example:443")
	for range 3 {
		dcRound(r, m, c)
	}
	for _, a := range []string{"203.0.113.5", "2001:db8::1"} {
		if !m.reachable(netip.MustParseAddr(a)) {
			t.Errorf("%s is unreachable", a)
		}
	}
	if m.reachable(netip.MustParseAddr("::ffff:149.154.167.9")) {
		t.Error("an IPv4 address in IPv6 form escapes the check of its subnet")
	}
}

func TestLatencyToTheTargetsDatacenter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newDCScript(map[string]time.Duration{dcA: 200 * time.Millisecond, dcB: 30 * time.Millisecond})
		r := newProbeRouter(realClock{})
		m := &member{key: "m", dialer: s.dialer()}
		if got := m.latencyTo(netip.MustParseAddr("149.154.167.7")); got != 0 {
			t.Errorf("latency %v before any check, want 0", got)
		}
		dcRound(r, m, dcCheck(dcA, dcB))
		near := func(got, want time.Duration) bool {
			return got >= want-10*time.Millisecond && got <= want+10*time.Millisecond
		}
		if got := m.latencyTo(netip.MustParseAddr("149.154.167.7")); !near(got, 200*time.Millisecond) {
			t.Errorf("latency to the subnet of DC A %v, want 200ms", got)
		}
		if got := m.latencyTo(netip.MustParseAddr("198.51.100.9")); !near(got, 30*time.Millisecond) {
			t.Errorf("latency to another network %v, want the member's 30ms", got)
		}
	})
}

func TestUnsettledFor15Minutes(t *testing.T) {
	clk := newFakeClock()
	c := dcCheck(dcA)
	m := &member{key: "m"}
	for range 3 {
		m.record(failProbe, c, clk.Now())
	}
	if !m.isDown() {
		t.Fatal("the member is not down after 3 failures")
	}
	t0 := clk.Now()
	if !m.unsettled(t0.Add(14*time.Minute + 59*time.Second)) {
		t.Error("not unsettled 14m59s after it went down")
	}
	if m.unsettled(t0.Add(15*time.Minute + time.Second)) {
		t.Error("still unsettled 15m01s after it went down")
	}
	fresh := &member{key: "f"}
	fresh.record(okProbe, c, clk.Now())
	if fresh.unsettled(clk.Now()) {
		t.Error("a member that never went down is unsettled")
	}
}

// A datacenter that the configuration no longer has leaves nothing behind.
func TestADatacenterThatIsGoneDropsItsState(t *testing.T) {
	s := newDCScript(nil)
	r := newProbeRouter(newFakeClock())
	m := &member{key: "m", dialer: s.dialer()}
	s.fail(dcA)
	dcRound(r, m, dcCheck(dcA, dcB))
	dcRound(r, m, dcCheck(dcA, dcB))
	m.keepDCs([]string{dcB})
	if !m.reachable(netip.MustParseAddr("149.154.167.99")) {
		t.Error("a datacenter that was removed still makes its subnet unreachable")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.dcs[dcA]; ok {
		t.Error("the state of a removed datacenter is kept")
	}
}

// Apply drops the state of a datacenter that the new health check does not
// have, at once and not at the next round.
func TestApplyDropsTheStateOfADatacenterThatIsGone(t *testing.T) {
	s := newDCScript(nil)
	noExit := func(context.Context, *member, checkConfig) exitResult { return exitResult{aborted: true} }
	r := newRouter(quiet, deps{
		clock:     newFakeClock(),
		newDialer: func(*edgev1.ChainMember, time.Duration) (Dialer, error) { return s.dialer(), nil },
		exit:      noExit,
	})
	chains := []*edgev1.Chain{chainOf("c", &edgev1.ChainMember{Key: "m", Kind: KindDirect})}
	if err := r.Apply(chains, &edgev1.HealthCheck{DcAddrs: []string{dcA, dcB}}); err != nil {
		t.Fatal(err)
	}
	s.fail(dcA)
	r.probeRound(context.Background(), false)
	r.probeRound(context.Background(), false)
	m := r.cur.Load().members[0]
	target := netip.MustParseAddr("149.154.167.99")
	if m.reachable(target) {
		t.Fatal("DC A failed two rounds, and its subnet is reachable")
	}
	if err := r.Apply(chains, &edgev1.HealthCheck{DcAddrs: []string{dcB}}); err != nil {
		t.Fatal(err)
	}
	if r.cur.Load().members[0] != m {
		t.Fatal("the member was not kept")
	}
	if !m.reachable(target) {
		t.Error("a datacenter that the health check dropped still makes its subnet unreachable")
	}
}

// A round dials every datacenter through every member: the list is bounded.
func TestNewCheckConfigTakesAtMost8Datacenters(t *testing.T) {
	var dcs []string
	for i := 1; i <= 9; i++ {
		dcs = append(dcs, fmt.Sprintf("192.0.2.%d:443", i))
	}
	if _, err := newCheckConfig(&edgev1.HealthCheck{DcAddrs: dcs[:8]}); err != nil {
		t.Errorf("8 datacenters: %v", err)
	}
	_, err := newCheckConfig(&edgev1.HealthCheck{DcAddrs: dcs})
	if err == nil || !strings.Contains(err.Error(), "dc_addrs") || !strings.Contains(err.Error(), "8") {
		t.Errorf("9 datacenters: error %v, want one about dc_addrs that names the limit", err)
	}
}

// A datacenter that the list repeats is checked once a round, and so still
// needs two failed rounds to be unreachable.
func TestARepeatedDatacenterIsCheckedOnce(t *testing.T) {
	c, err := newCheckConfig(&edgev1.HealthCheck{DcAddrs: []string{dcA, dcB, dcA}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.dcAddrs, ","); got != dcA+","+dcB {
		t.Errorf("datacenters %s, want %s,%s", got, dcA, dcB)
	}
	s := newDCScript(nil)
	s.fail(dcA)
	r := newProbeRouter(newFakeClock())
	d := s.dialer()
	m := &member{key: "m", dialer: d}
	target := netip.MustParseAddr("149.154.167.99")
	dcRound(r, m, c)
	if !m.reachable(target) {
		t.Error("unreachable after one failed round")
	}
	if n := len(d.calls()); n != 2 {
		t.Errorf("%d dials in a round, want 2", n)
	}
	dcRound(r, m, c)
	if m.reachable(target) {
		t.Error("reachable after two failed rounds")
	}
}

// A datacenter that turns unreachable through a member, and back, is logged at
// info once per transition; the rounds in between say nothing above debug.
func TestDatacenterTransitionsAreLogged(t *testing.T) {
	var lb logBuf
	ds := newDialers("a")
	sp := newScriptedProbe()
	r := newRouter(lb.logger(), deps{newDialer: ds.factory(), probe: sp.probe, exit: sp.exit, clock: newFakeClock()})
	const dcA, dcB = "149.154.167.51:443", "149.154.175.50:443"
	if err := r.Apply([]*edgev1.Chain{chainOf("c1", mem("a", "direct")), chainOf("c2", mem("a", "direct"))},
		&edgev1.HealthCheck{DcAddrs: []string{dcA, dcB}}); err != nil {
		t.Fatal(err)
	}
	round := func(aOK bool) {
		sp.set("a", probeResult{ok: true, latency: time.Millisecond, dcs: []dcResult{
			{addr: dcA, ok: aOK, latency: time.Millisecond}, {addr: dcB, ok: true, latency: time.Millisecond},
		}})
		r.probeRound(context.Background(), false)
	}
	count := func(msg string) []map[string]any { return find(lb.records(t), "INFO", msg) }
	const lost, back = "egress: datacenter unreachable through member", "egress: datacenter reachable again through member"

	round(true)
	round(true)
	round(false)
	if got := count(lost); len(got) != 0 {
		t.Fatalf("logged after one failed round: %v", got)
	}
	round(false)
	round(false)
	round(false)
	got := count(lost)
	if len(got) != 1 {
		t.Fatalf("%d logs of the datacenter turning unreachable, want 1: %s", len(got), lb.String())
	}
	if got[0]["member"] != "a" || got[0]["dc"] != dcA {
		t.Errorf("the log: %v", got[0])
	}
	if chains, _ := got[0]["chains"].([]any); len(chains) != 2 || chains[0] != "c1" || chains[1] != "c2" {
		t.Errorf("the log names the chains %v", got[0]["chains"])
	}
	round(true)
	round(true)
	if got := count(back); len(got) != 1 || got[0]["dc"] != dcA || got[0]["member"] != "a" {
		t.Errorf("the logs of the datacenter coming back: %v", got)
	}
	if got := count(lost); len(got) != 1 {
		t.Errorf("%d logs of turning unreachable in the end, want 1", len(got))
	}
}

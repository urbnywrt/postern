package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	edgev1 "github.com/urbnywrt/postern/gen/go/postern/edge/v1"
)

// ---------------------------------------------------------------------------
// Members on real loopback sockets.
// ---------------------------------------------------------------------------

// peer is the far side of one connection to a test member: what it received,
// and whether its stream from the race has ended (a close or a half-close).
type peer struct {
	c     net.Conn
	mu    sync.Mutex
	got   []byte
	ended bool
}

func (p *peer) data() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.got)
}

func (p *peer) isEnded() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ended
}

// pump reads until the stream ends, and calls onData with each chunk and all
// that came so far.
func (p *peer) pump(onData func(chunk, all []byte)) {
	buf := make([]byte, 32<<10)
	for {
		n, err := p.c.Read(buf)
		if n > 0 {
			p.mu.Lock()
			p.got = append(p.got, buf[:n]...)
			all := append([]byte(nil), p.got...)
			p.mu.Unlock()
			if onData != nil {
				onData(buf[:n], all)
			}
		}
		if err != nil {
			p.mu.Lock()
			p.ended = true
			p.mu.Unlock()
			return
		}
	}
}

// memberSrv is a member's far end on a loopback port: every connection is a
// peer served by behave.
type memberSrv struct {
	addr  string
	mu    sync.Mutex
	peers []*peer
}

func startMember(t *testing.T, behave func(p *peer)) *memberSrv {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(freePort(t))))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &memberSrv{addr: addr}
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, p := range s.peers {
			_ = p.c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p := &peer{c: c}
			s.mu.Lock()
			s.peers = append(s.peers, p)
			s.mu.Unlock()
			go behave(p)
		}
	}()
	return s
}

func (s *memberSrv) peer(i int) *peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= len(s.peers) {
		return nil
	}
	return s.peers[i]
}

func (s *memberSrv) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.peers)
}

// dialTo is the dial of a member that connects to addr, whatever the target.
func dialTo(addr string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

// The behaviours of members.
var (
	// silentPeer takes the connection and never answers: a way out that is dead
	// behind a proxy that acknowledged the CONNECT.
	silentPeer = func(p *peer) { p.pump(nil) }
	// echoPeer answers every chunk with itself.
	echoPeer = func(p *peer) { p.pump(func(chunk, _ []byte) { _, _ = p.c.Write(chunk) }) }
	// hangsUp reads once and hangs up without a byte.
	hangsUp = func(p *peer) {
		buf := make([]byte, 1024)
		n, _ := p.c.Read(buf)
		p.mu.Lock()
		p.got = append(p.got, buf[:n]...)
		p.mu.Unlock()
		_ = p.c.Close()
	}
)

// answerAt answers reply once it has received n bytes.
func answerAt(n int, reply string) func(p *peer) {
	return func(p *peer) {
		done := false
		p.pump(func(_, all []byte) {
			if !done && len(all) >= n {
				done = true
				_, _ = p.c.Write([]byte(reply))
			}
		})
	}
}

// raceRouter returns a router with the chain "c" of direct members keys, the
// dials of which ds answers, on clk.
func raceRouter(t *testing.T, clk clock, ds *dialers, keys ...string) *Router {
	t.Helper()
	sp := newScriptedProbe()
	r := newRouter(quiet, deps{newDialer: ds.factory(), probe: sp.probe, exit: sp.exit, clock: clk})
	var ms []*edgev1.ChainMember
	for _, k := range keys {
		ms = append(ms, mem(k, "direct"))
	}
	if err := r.Apply([]*edgev1.Chain{chainOf("c", ms...)}, nil); err != nil {
		t.Fatal(err)
	}
	return r
}

// advanceUntil moves clk forward by step until cond holds, and returns how far
// it moved. A dial on a real socket takes real time, so the clock waits a
// moment between steps.
func advanceUntil(t *testing.T, clk *fakeClock, step time.Duration, cond func() bool, what string) time.Duration {
	t.Helper()
	var moved time.Duration
	deadline := time.Now().Add(ioTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s (the clock moved %v)", what, moved)
		}
		clk.Advance(step)
		moved += step
		time.Sleep(5 * time.Millisecond)
	}
	return moved
}

func readN(t *testing.T, c net.Conn, n int) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(ioTimeout))
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(b)
}

func write(t *testing.T, c net.Conn, s string) {
	t.Helper()
	_ = c.SetWriteDeadline(time.Now().Add(ioTimeout))
	if _, err := c.Write([]byte(s)); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func dialRace(t *testing.T, r *Router) (net.Conn, string) {
	t.Helper()
	conn, key, err := r.Dial(context.Background(), "c", target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, key
}

// ---------------------------------------------------------------------------
// The race
// ---------------------------------------------------------------------------

func TestRaceFirstMemberAnswers(t *testing.T) {
	a := startMember(t, echoPeer)
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "a", "b")

	conn, key := dialRace(t, r)
	if key != "a" {
		t.Errorf("key %q, want a", key)
	}
	if got := roundTrip(t, conn, "ping"); got != "ping" {
		t.Fatalf("answer %q", got)
	}
	// Long past any stagger: the race is won, and b is not added.
	clk.Advance(time.Minute)
	time.Sleep(50 * time.Millisecond)
	if got := ds.get("b").calls(); len(got) != 0 {
		t.Errorf("b was dialed %v although a answered", got)
	}
}

func TestRaceSilentFirstMemberLosesAfterStagger(t *testing.T) {
	a := startMember(t, silentPeer)
	b := startMember(t, echoPeer)
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	r := raceRouter(t, realClock{}, ds, "a", "b")

	conn, key := dialRace(t, r)
	if key != "a" {
		t.Errorf("key %q, want a", key)
	}
	start := time.Now()
	_ = conn.SetDeadline(start.Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("no answer within 3s: %v", err)
	}
	if string(got) != "ping" {
		t.Errorf("answer %q", got)
	}
	waitFor(t, func() bool { return a.peer(0) != nil && a.peer(0).isEnded() }, "a's connection to be closed after the win")
	if got := a.peer(0).data(); got != "ping" {
		t.Errorf("a received %q, want ping", got)
	}
}

func TestRaceEarlyEndMovesOnAtOnce(t *testing.T) {
	a := startMember(t, hangsUp)
	b := startMember(t, echoPeer)
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	// The clock never moves: no stagger passes, and only the end of a can add b.
	r := raceRouter(t, newFakeClock(), ds, "a", "b")
	var lb logBuf
	r.log = lb.logger()

	conn, _ := dialRace(t, r)
	if got := roundTrip(t, conn, "ping"); got != "ping" {
		t.Fatalf("answer %q", got)
	}
	if got := b.peer(0).data(); got != "ping" {
		t.Errorf("b received %q, want ping", got)
	}
	recs := find(lb.records(t), "DEBUG", "egress: race won")
	if len(recs) != 1 || recs[0]["winner"] != "b" || recs[0]["first"] != "a" || recs[0]["chain"] != "c" || recs[0]["target"] != target {
		t.Errorf("the log of the win: %v", recs)
	}
}

func TestRaceReplaysEveryByteOnce(t *testing.T) {
	chunks := []string{"one-", "two-", "three"}
	all := strings.Join(chunks, "")
	a := startMember(t, silentPeer)
	b := startMember(t, answerAt(len(all), "ok"))
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "a", "b")

	conn, _ := dialRace(t, r)
	for _, c := range chunks {
		write(t, conn, c)
	}
	waitFor(t, func() bool { return a.peer(0) != nil && a.peer(0).data() == all }, "a to get the chunks")
	advanceUntil(t, clk, 100*time.Millisecond, func() bool { return b.count() > 0 }, "b to be added")
	if got := readN(t, conn, 2); got != "ok" {
		t.Fatalf("answer %q", got)
	}
	if got := b.peer(0).data(); got != all {
		t.Errorf("b received %q, want %q", got, all)
	}
	write(t, conn, "post")
	waitFor(t, func() bool { return b.peer(0).data() == all+"post" }, "b to get what came after the win (has %q)", b.peer(0).data())
	waitFor(t, func() bool { return a.peer(0).isEnded() }, "a to be closed")
	if got := a.peer(0).data(); got != all {
		t.Errorf("a received %q, want only what came before the win", got)
	}
	time.Sleep(20 * time.Millisecond)
	if got := b.peer(0).data(); got != all+"post" {
		t.Errorf("b received %q in the end", got)
	}
}

func TestRaceReplayLimit(t *testing.T) {
	a := startMember(t, silentPeer)
	b := startMember(t, echoPeer)
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "a", "b")

	conn, _ := dialRace(t, r)
	chunk := strings.Repeat("x", 7<<10)
	for range 10 { // 70 KiB
		write(t, conn, chunk)
	}
	waitFor(t, func() bool { return a.peer(0) != nil && len(a.peer(0).data()) == 70<<10 }, "a to get everything")
	for range 20 {
		clk.Advance(500 * time.Millisecond) // 10 s in all, short of the 15 s
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := ds.get("b").calls(); len(got) != 0 {
		t.Errorf("b was added after more than 64 KiB: %v", got)
	}
}

func TestRaceHalfCloseBeforeWin(t *testing.T) {
	a := startMember(t, silentPeer)
	b := startMember(t, func(p *peer) {
		p.pump(nil)
		_, _ = p.c.Write([]byte("ans:" + p.data()))
		_ = p.c.Close()
	})
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "a", "b")

	conn, _ := dialRace(t, r)
	write(t, conn, "req")
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T has no CloseWrite", conn)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return a.peer(0) != nil && a.peer(0).isEnded() }, "a to see the half-close")
	advanceUntil(t, clk, 100*time.Millisecond, func() bool { return b.count() > 0 }, "b to be added")
	_ = conn.SetReadDeadline(time.Now().Add(ioTimeout))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "ans:req" {
		t.Errorf("answer %q, want ans:req", got)
	}
}

func TestRaceKeepsFirstLiveAfter15s(t *testing.T) {
	a, b, c := startMember(t, silentPeer), startMember(t, silentPeer), startMember(t, silentPeer)
	ds := newDialers("a", "b", "c")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	ds.get("c").fn = dialTo(c.addr)
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "a", "b", "c")

	conn, _ := dialRace(t, r)
	write(t, conn, "x")
	moved := advanceUntil(t, clk, 100*time.Millisecond, func() bool { return c.peer(0) != nil && c.peer(0).data() == "x" }, "c to be added")
	if moved >= 10*time.Second {
		t.Fatalf("c was added %v after the write", moved)
	}
	clk.Advance(14900*time.Millisecond - moved)
	time.Sleep(50 * time.Millisecond)
	for name, s := range map[string]*memberSrv{"a": a, "b": b, "c": c} {
		if s.peer(0).isEnded() {
			t.Fatalf("%s was closed before 15s", name)
		}
		if s.count() != 1 {
			t.Errorf("%s was dialed %d times", name, s.count())
		}
	}
	clk.Advance(200 * time.Millisecond)
	waitFor(t, func() bool { return b.peer(0).isEnded() && c.peer(0).isEnded() }, "b and c to be closed")
	if a.peer(0).isEnded() {
		t.Fatal("a, the first in order, was closed")
	}
	if _, err := a.peer(0).c.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, conn, 4); got != "late" {
		t.Errorf("read %q, want late", got)
	}
	write(t, conn, "more")
	waitFor(t, func() bool { return a.peer(0).data() == "xmore" }, "a to get what came after (has %q)", a.peer(0).data())
}

func TestRaceCloseLeavesNoGoroutines(t *testing.T) {
	a := startMember(t, silentPeer)
	before := settledGoroutines()

	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = hang
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "a", "b")
	conn, _, err := r.Dial(context.Background(), "c", target)
	if err != nil {
		t.Fatal(err)
	}
	write(t, conn, "x")
	advanceUntil(t, clk, 100*time.Millisecond, func() bool { return len(ds.get("b").calls()) > 0 }, "b to be dialed")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return runtime.NumGoroutine() <= before }, "the goroutines to return to %d (now %d)", before, runtime.NumGoroutine())
}

// The caller's context governs the dial, not the connection: a race that goes
// on after Dial returned keeps its racers and adds new ones.
func TestRaceOutlivesTheDialContext(t *testing.T) {
	a := startMember(t, silentPeer)
	b := startMember(t, echoPeer)
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "a", "b")

	ctx, cancel := context.WithCancel(context.Background())
	conn, _, err := r.Dial(ctx, "c", target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	cancel()
	write(t, conn, "ping")
	advanceUntil(t, clk, 100*time.Millisecond, func() bool { return b.count() > 0 }, "b to be added")
	if got := readN(t, conn, 4); got != "ping" {
		t.Errorf("answer %q", got)
	}
}

// When every racer ends without a byte and no candidate is left, Read says so.
func TestRaceEveryMemberEndsWithoutAByte(t *testing.T) {
	a, b := startMember(t, hangsUp), startMember(t, hangsUp)
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	r := raceRouter(t, newFakeClock(), ds, "a", "b")

	conn, _ := dialRace(t, r)
	write(t, conn, "ping")
	_ = conn.SetReadDeadline(time.Now().Add(ioTimeout))
	n, err := conn.Read(make([]byte, 8))
	var ne net.Error
	if n != 0 || err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Errorf("read %d, %v; want the end of the race", n, err)
	}
	if b.count() != 1 {
		t.Errorf("b was dialed %d times, want 1", b.count())
	}
}

// A read deadline ends a Read that waits for the race, and the race goes on.
func TestRaceReadDeadline(t *testing.T) {
	a := startMember(t, silentPeer)
	ds := newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = hang
	r := raceRouter(t, newFakeClock(), ds, "a", "b")

	conn, _ := dialRace(t, r)
	write(t, conn, "ping")
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err := conn.Read(make([]byte, 8))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read error %v, want a timeout", err)
	}
	waitFor(t, func() bool { return a.peer(0) != nil && a.peer(0).data() == "ping" }, "a to get the request")
	_ = conn.SetReadDeadline(time.Now().Add(ioTimeout))
	if _, err := a.peer(0).c.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, conn, 4); got != "pong" {
		t.Errorf("read %q", got)
	}
}

// ---------------------------------------------------------------------------
// The order of the candidates
// ---------------------------------------------------------------------------

// failDC makes every datacenter of the /24 of dc fail the rounds through m that
// make it unreachable.
func failDC(m *member, dc string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dcs == nil {
		m.dcs = map[string]*dcState{}
	}
	m.dcs[dc] = &dcState{subnet: dcSubnet(dc)}
	for _, st := range m.dcs {
		if st.subnet == dcSubnet(dc) {
			st.failStreak = dcFailRounds
		}
	}
}

func keysOf(ms []*member) string {
	var ks []string
	for _, m := range ms {
		ks = append(ks, m.key)
	}
	return strings.Join(ks, ",")
}

func TestDialOrderSkipsUnreachableAndUnsettled(t *testing.T) {
	ds := newDialers("A", "B", "C")
	clk := newFakeClock()
	r := raceRouter(t, clk, ds, "A", "B", "C")
	ch := r.cur.Load().byID["c"]
	A, B := ch.members[0], ch.members[1]
	failDC(A, "149.154.167.51:443")
	B.mu.Lock()
	B.downAt = clk.Now().Add(-time.Minute)
	B.mu.Unlock()

	if got := keysOf(r.candidates(ch, "149.154.167.91:443")); got != "C,B,A" {
		t.Errorf("order to the datacenter A cannot reach: %s, want C,B,A", got)
	}
	if got := keysOf(r.candidates(ch, "149.154.175.50:443")); got != "A,C,B" {
		t.Errorf("order to another network: %s, want A,C,B", got)
	}
	if got := keysOf(r.candidates(ch, "example.com:443")); got != "A,C,B" {
		t.Errorf("order to a name: %s, want A,C,B", got)
	}
	// B settles 15 minutes after it went down.
	clk.Advance(15 * time.Minute)
	if got := keysOf(r.candidates(ch, "149.154.175.50:443")); got != "A,B,C" {
		t.Errorf("order once B settled: %s, want A,B,C", got)
	}

	// To the datacenter A cannot reach the order is now B,C,A: Dial goes through B.
	conn, key, err := r.Dial(context.Background(), "c", "149.154.167.91:443")
	if err != nil || key != "B" {
		t.Fatalf("Dial: key %q, error %v; want B, the first candidate", key, err)
	}
	_ = conn.Close()
}

func TestDialTriesFilteredMembersLast(t *testing.T) {
	ds := newDialers("a", "b", "c")
	ds.get("a").fn = failing(opErr(syscall.ECONNREFUSED))
	r := raceRouter(t, newFakeClock(), ds, "a", "b", "c")
	ch := r.cur.Load().byID["c"]
	for _, m := range ch.members {
		failDC(m, "149.154.167.51:443")
	}
	const tg = "149.154.167.51:443"
	if got := keysOf(r.candidates(ch, tg)); got != "a,b,c" {
		t.Errorf("order %s, want the chain's", got)
	}
	conn, key, err := r.Dial(context.Background(), "c", tg)
	if err != nil || key != "b" {
		t.Fatalf("key %q, error %v; want b", key, err)
	}
	_ = conn.Close()
	if len(ds.get("a").calls()) != 1 || len(ds.get("c").calls()) != 0 {
		t.Errorf("calls: a %v, c %v", ds.get("a").calls(), ds.get("c").calls())
	}
}

func TestDialAllDownIsErrNoUsableMember(t *testing.T) {
	ds := newDialers("a", "b", "c")
	sp := newScriptedProbe()
	r := newTestRouter(t, ds, sp, []*edgev1.Chain{chainOf("c", mem("a", "direct"), mem("b", "direct"), mem("c", "direct"))}, nil)
	for _, k := range []string{"a", "b", "c"} {
		bringDown(t, r, sp, k)
	}
	if _, _, err := r.Dial(context.Background(), "c", target); !errors.Is(err, ErrNoUsableMember) {
		t.Fatalf("error %v, want ErrNoUsableMember", err)
	}
	for _, k := range []string{"a", "b", "c"} {
		if got := ds.get(k).calls(); len(got) != 0 {
			t.Errorf("%s is down and was dialed %v", k, got)
		}
	}
}

// With one candidate there is no race: the connection is the member's own.
func TestDialWithOneCandidateReturnsTheConnection(t *testing.T) {
	ds := newDialers("a", "b")
	sp := newScriptedProbe()
	r := newTestRouter(t, ds, sp, []*edgev1.Chain{chainOf("c", mem("a", "direct"), mem("b", "direct"))}, nil)
	bringDown(t, r, sp, "a")
	conn, key, err := r.Dial(context.Background(), "c", target)
	if err != nil || key != "b" {
		t.Fatalf("key %q, error %v", key, err)
	}
	defer func() { _ = conn.Close() }()
	if _, ok := conn.(*raceConn); ok {
		t.Error("a single candidate was raced")
	}
}

func TestStaggerFollowsTheLatency(t *testing.T) {
	for _, tc := range []struct {
		latency, want time.Duration
	}{
		{0, time.Second},
		{100 * time.Millisecond, 500 * time.Millisecond},
		{400 * time.Millisecond, 800 * time.Millisecond},
		{3 * time.Second, 2 * time.Second},
	} {
		m := &member{latency: tc.latency}
		if got := stagger(m, netip.MustParseAddr("203.0.113.5")); got != tc.want {
			t.Errorf("latency %v: stagger %v, want %v", tc.latency, got, tc.want)
		}
	}
}

// A panic in a dial of the race is logged with its stack and ends the race;
// the process lives.
func TestRaceContainsAPanic(t *testing.T) {
	var lb logBuf
	ds := newDialers("a", "b")
	ds.get("a").fn = func(context.Context, string) (net.Conn, error) { panic("a bug") }
	ds.get("b").fn = hang
	sp := newScriptedProbe()
	r := newRouter(lb.logger(), deps{newDialer: ds.factory(), probe: sp.probe, exit: sp.exit, clock: newFakeClock()})
	if err := r.Apply([]*edgev1.Chain{chainOf("c", mem("a", "direct"), mem("b", "direct"))}, nil); err != nil {
		t.Fatal(err)
	}
	conn, _, err := r.Dial(context.Background(), "c", target)
	if err == nil {
		_ = conn.Close()
		t.Fatal("Dial succeeded")
	}
	recs := find(lb.records(t), "ERROR", "egress: panic in a race")
	if len(recs) != 1 || !strings.Contains(fmt.Sprint(recs[0]["stack"]), "goroutine") {
		t.Errorf("the log of the panic: %v", recs)
	}
}

// lateConn is a racer's connection whose writes fail, and whose first bytes
// come only when the test releases them, after the race has dropped it.
type lateConn struct {
	net.Conn
	release chan struct{}
	read    chan struct{} // closed when Read has returned the bytes
}

func (c *lateConn) Write([]byte) (int, error) { return 0, syscall.ECONNRESET }
func (c *lateConn) Close() error              { return nil }
func (c *lateConn) Read(p []byte) (int, error) {
	<-c.release
	defer close(c.read)
	return copy(p, "late"), nil
}

// A racer that the race dropped never wins with bytes that come after: a
// write to it failed, so the stream through it misses a chunk.
func TestRaceDeadRacerNeverWins(t *testing.T) {
	var lb logBuf
	near, far := net.Pipe()
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	late := &lateConn{Conn: near, release: make(chan struct{}), read: make(chan struct{})}
	ds := newDialers("a", "b")
	ds.get("a").fn = func(context.Context, string) (net.Conn, error) { return late, nil }
	ds.get("b").fn = failing(opErr(syscall.ECONNREFUSED))
	r := raceRouter(t, newFakeClock(), ds, "a", "b")
	r.log = lb.logger()

	conn, _ := dialRace(t, r)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v (b was a candidate left)", err)
	}
	// a is dropped, b is added at once and refused: the race is lost.
	_ = conn.SetReadDeadline(time.Now().Add(ioTimeout))
	if n, err := conn.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Fatalf("read %d, %v; want the end of the race", n, err)
	}
	close(late.release)
	<-late.read
	time.Sleep(50 * time.Millisecond)
	if n, err := conn.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Errorf("read %d, %v after the dead racer's bytes; want the end of the race", n, err)
	}
	if recs := find(lb.records(t), "ERROR", "egress: panic in a race"); len(recs) != 0 {
		t.Errorf("the race panicked: %v", recs)
	}
}

// Write, CloseWrite, Close, Read and the deadlines, all at once against races
// that are under way: no panic, no deadlock, no goroutine left behind.
func TestRaceStress(t *testing.T) {
	a := startMember(t, silentPeer)
	b := startMember(t, func(p *peer) {
		p.pump(func(chunk, _ []byte) {
			time.Sleep(2 * time.Millisecond)
			_, _ = p.c.Write(chunk)
		})
	})
	c := startMember(t, hangsUp)
	before := settledGoroutines()

	var lb logBuf
	for i := range 30 {
		ds := newDialers("a", "b", "c")
		ds.get("a").fn = dialTo(a.addr)
		ds.get("b").fn = dialTo(b.addr)
		ds.get("c").fn = dialTo(c.addr)
		clk := newFakeClock()
		r := raceRouter(t, clk, ds, "a", "b", "c")
		r.log = lb.logger()
		conn, _, err := r.Dial(context.Background(), "c", target)
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		loop := func(f func(j int)) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; ; j++ {
					select {
					case <-stop:
						return
					default:
					}
					f(j)
				}
			}()
		}
		loop(func(int) { _, _ = conn.Write([]byte("chunk")) })
		loop(func(int) { _, _ = conn.Read(make([]byte, 64)) })
		loop(func(j int) {
			d := time.Duration(j%5-1) * time.Millisecond // some in the past
			switch j % 3 {
			case 0:
				_ = conn.SetDeadline(time.Now().Add(d))
			case 1:
				_ = conn.SetReadDeadline(time.Now().Add(d))
			default:
				_ = conn.SetWriteDeadline(time.Now().Add(d))
			}
		})
		loop(func(int) {
			clk.Advance(100 * time.Millisecond)
			time.Sleep(100 * time.Microsecond)
		})
		time.Sleep(time.Duration(i%7) * time.Millisecond)
		if i%2 == 0 {
			_ = conn.(*raceConn).CloseWrite()
		}
		time.Sleep(time.Duration(i%5) * time.Millisecond)
		_ = conn.Close()
		close(stop)
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(ioTimeout):
			t.Fatalf("iteration %d: the users of the connection are stuck after Close", i)
		}
	}
	if recs := find(lb.records(t), "ERROR", "egress: panic in a race"); len(recs) != 0 {
		t.Errorf("the race panicked: %v", recs)
	}
	waitFor(t, func() bool { return runtime.NumGoroutine() <= before }, "the goroutines to return to %d (now %d)", before, runtime.NumGoroutine())
}

// ---------------------------------------------------------------------------
// Middle-proxy connections: no race
// ---------------------------------------------------------------------------

// meThroughPort returns a SOCKS port over a chain [a, b] on the real clock,
// and the servers of the members.
func meThroughPort(t *testing.T) (r *Router, p uint32, a, b *memberSrv, ds *dialers) {
	t.Helper()
	a = startMember(t, silentPeer)
	b = startMember(t, echoPeer)
	ds = newDialers("a", "b")
	ds.get("a").fn = dialTo(a.addr)
	ds.get("b").fn = dialTo(b.addr)
	r = raceRouter(t, realClock{}, ds, "a", "b")
	p = freePort(t)
	s := newPorts(t, r, socksOptions{allow: allowAll})
	if err := s.Apply([]*edgev1.SocksPort{sockPort(p, "x", "c", nil)}); err != nil {
		t.Fatal(err)
	}
	return r, p, a, b, ds
}

// The NAT address of telemt is the exit address of the first member of the
// chain that is up, so a connection to a middle proxy stays on it.
func TestMiddleProxyConnectionsDoNotRace(t *testing.T) {
	_, p, a, b, ds := meThroughPort(t)
	c, err := engineDial(p, "me", target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	write(t, c, "ping")
	waitFor(t, func() bool { return a.peer(0) != nil && a.peer(0).data() == "ping" }, "a to get the request")
	time.Sleep(2500 * time.Millisecond) // past any stagger
	if n := len(ds.get("b").calls()); n != 0 || b.count() != 0 {
		t.Errorf("b was dialed %d times for a middle-proxy connection", n)
	}
	if a.peer(0).isEnded() {
		t.Error("a's connection was closed")
	}
}

func TestMiddleProxyConnectionsKeepTheChainOrder(t *testing.T) {
	r, p, a, b, _ := meThroughPort(t)
	A := r.cur.Load().byID["c"].members[0]
	const tg = "149.154.167.51:443"
	failDC(A, tg)
	A.mu.Lock()
	A.downAt = time.Now().Add(-time.Minute)
	A.mu.Unlock()
	if got := keysOf(r.candidates(r.cur.Load().byID["c"], tg)); got != "b,a" {
		t.Fatalf("the race would order %s", got)
	}
	c, err := engineDial(p, "me", tg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	write(t, c, "ping")
	waitFor(t, func() bool { return a.peer(0) != nil && a.peer(0).data() == "ping" }, "a to get the request")
	if b.count() != 0 {
		t.Error("b was dialed for a middle-proxy connection")
	}
}

// Ordered, a member that fails is followed by the next, in chain order.
func TestOrderedDialFallsBackInChainOrder(t *testing.T) {
	ds := newDialers("a", "b", "c")
	ds.get("a").fn = failing(opErr(syscall.ECONNREFUSED))
	r := raceRouter(t, newFakeClock(), ds, "a", "b", "c")
	conn, key, err := r.Dial(withOrderedDial(context.Background()), "c", target)
	if err != nil || key != "b" {
		t.Fatalf("key %q, error %v", key, err)
	}
	defer func() { _ = conn.Close() }()
	if _, ok := conn.(*raceConn); ok {
		t.Error("an ordered dial raced")
	}
	if len(ds.get("c").calls()) != 0 {
		t.Error("c was dialed")
	}
}

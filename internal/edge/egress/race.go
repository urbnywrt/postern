package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// The race of the members of a chain.
//
// A proxy member can acknowledge a connection that goes nowhere: the SOCKS
// inbound of Xray answers a CONNECT before its way out is up. So a connection
// is not given to the first member that connects. It races the members: the
// first candidate starts, and the next is added when the one before has not
// connected, or has not answered, within its stagger, or at once when every
// racer so far has failed or ended without a byte. What the engine writes before
// the answer goes to every racer, and is replayed to a racer that is added
// later. The first racer to send a byte wins, and the others are closed.
const (
	raceMaxLive   = 3                // racers that live at once at the most
	raceReplayMax = 64 << 10         // the bytes kept to replay; past them no racer is added
	raceCommit    = 15 * time.Second // after the engine's first write, the race is settled without an answer
	staggerMin    = 500 * time.Millisecond
	staggerMax    = 2 * time.Second
	staggerNone   = time.Second // the stagger of a member whose latency is not known
)

var (
	errWriteClosed = errors.New("egress: write after the write side was closed")
	// errReplayTooLarge ends a racer that connected after more was written than
	// the race keeps to replay.
	errReplayTooLarge = errors.New("egress: the racer connected after more than 64 KiB was written")
)

// candidates returns the members of ch that a connection to addr races, in
// order; the members that are down are left out. The order is
// the chain's, stably sorted: the members that can reach the target first, and
// within each part the members that are settled before those that went down
// lately. A target given by a name is reachable for every member.
func (r *Router) candidates(ch *chain, addr string) []*member {
	tgt := targetAddr(addr)
	now := r.d.clock.Now()
	type cand struct {
		m    *member
		rank int
	}
	var cs []cand
	for _, m := range ch.members {
		if m.isDown() {
			continue
		}
		rank := 0
		if !m.reachable(tgt) {
			rank += 2
		}
		if m.unsettled(now) {
			rank++
		}
		cs = append(cs, cand{m, rank})
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].rank < cs[j].rank })
	out := make([]*member, len(cs))
	for i, c := range cs {
		out[i] = c.m
	}
	return out
}

// targetAddr is the address of a target "host:port", or the zero address for a
// name.
func targetAddr(addr string) netip.Addr {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip
}

// stagger is how long a racer through m is given before the next is added:
// twice its latency to the target, from 0.5 to 2 s, and 1 s when it is not known.
func stagger(m *member, tgt netip.Addr) time.Duration {
	l := m.latencyTo(tgt)
	if l <= 0 {
		return staggerNone
	}
	return min(max(2*l, staggerMin), staggerMax)
}

// racer is one member's connection in a race.
type racer struct {
	m       *member
	idx     int // in the order of the candidates
	addedAt time.Time

	// Under raceConn.mu.
	conn        net.Conn // nil while it dials
	connectedAt time.Time
	ready       bool // connected, and the replay is written
	dead        bool // failed, ended without a byte, lost, or dropped

	// Written by the racer's goroutine before readDone is closed.
	first    []byte
	firstErr error
	readDone chan struct{}
}

// raceConn is a connection that races the members of a chain until one
// answers. It is safe for concurrent use as a net.Conn is.
//
// Locks: wmu serializes Write, CloseWrite and the replay to a new racer, and is
// held across those writes, so that every racer sees the bytes once and in
// order. dlmu serializes the application of deadlines. mu guards the state and
// is never held across a call to a connection. The order is wmu, dlmu, mu.
type raceConn struct {
	log     *slog.Logger
	r       *Router
	chainID string
	addr    string
	tgt     netip.Addr
	cands   []*member
	skip    int // the members of the chain that are down
	timeout time.Duration
	end     time.Time // the end of Dial's time, for the racers added before it returns
	ctx     context.Context
	cancel  context.CancelFunc // of ctx: the win, the commit, or Close
	kickCh  chan struct{}
	done    chan struct{} // closed by Close
	won     atomic.Pointer[racer]

	wmu  sync.Mutex
	dlmu sync.Mutex
	rmu  sync.Mutex // serializes Read

	mu         sync.Mutex
	racers     []*racer
	next       int // the next candidate to add
	attempts   []*MemberError
	lastErr    error
	winner     *racer
	firstConn  *racer // the first racer that connected
	buf        []byte // what the engine wrote before the win, to replay
	over       bool   // more than raceReplayMax was written: no racer is added
	wrote      bool
	firstWrite time.Time
	closeWrite bool
	noMore     bool // the race was settled without an answer: no racer is added
	lost       bool // every racer ended and no candidate is left
	closed     bool
	settled    chan struct{} // closed at the win, or when the race is lost (settleLocked)
	isSettled  bool
	returned   bool          // the result of Dial is in
	ready      chan struct{} // closed when the result of Dial is in
	dialErr    error
	rdl, wdl   time.Time
	dlch       chan struct{} // closed and replaced when the read deadline changes
	direct     net.Conn      // the winner, once Read goes to it

	// Read's own, under rmu.
	pending []byte
	rerr    error
	rconn   net.Conn
}

// race dials addr through the candidates, and returns when the first connects.
func (r *Router) race(ctx context.Context, cfg *config, chainID, addr string, cands []*member, skipped int) (net.Conn, string, error) {
	timeout := cfg.check.timeout
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := &raceConn{
		log: r.log, r: r, chainID: chainID, addr: addr, tgt: targetAddr(addr), cands: cands, skip: skipped,
		timeout: timeout, end: time.Now().Add(2 * timeout), ctx: rctx, cancel: cancel,
		kickCh: make(chan struct{}, 1), done: make(chan struct{}), settled: make(chan struct{}),
		ready: make(chan struct{}), dlch: make(chan struct{}),
	}
	go c.run()
	select {
	case <-c.ready:
	case <-ctx.Done():
		_ = c.Close()
		return nil, "", fmt.Errorf("egress: chain %q: %w", chainID, ctx.Err())
	}
	c.mu.Lock()
	err, first := c.dialErr, c.firstConn
	c.mu.Unlock()
	if err != nil {
		_ = c.Close()
		if cerr := ctx.Err(); cerr != nil {
			return nil, "", fmt.Errorf("egress: chain %q: %w", chainID, cerr)
		}
		return nil, "", err
	}
	return c, first.m.key, nil
}

func (c *raceConn) kick() {
	select {
	case c.kickCh <- struct{}{}:
	default:
	}
}

// liveLocked is the number of racers that dial or are connected.
func (c *raceConn) liveLocked() int {
	n := 0
	for _, r := range c.racers {
		if !r.dead {
			n++
		}
	}
	return n
}

// canAddLocked reports whether a racer may be added now, and when it may not
// only because Dial's time is up.
func (c *raceConn) canAddLocked() (ok, timeUp bool) {
	if c.next >= len(c.cands) || c.over || c.noMore || c.liveLocked() >= raceMaxLive {
		return false, false
	}
	if !c.returned && !time.Now().Before(c.end) {
		return false, true
	}
	return true, false
}

// staggerDueLocked returns when the next racer is due by the stagger of the
// last one, or false when the stagger adds none: before Dial returns, the
// stagger counts from the start of the last racer's dial; after, from the later
// of its connection and the engine's first write, and not before that write.
func (c *raceConn) staggerDueLocked() (time.Time, bool) {
	if len(c.racers) == 0 {
		return time.Time{}, false
	}
	last := c.racers[len(c.racers)-1]
	ref := last.addedAt
	if c.returned {
		if !c.wrote {
			return time.Time{}, false
		}
		if last.conn != nil {
			ref = last.connectedAt
		}
		if c.firstWrite.After(ref) {
			ref = c.firstWrite
		}
	}
	return ref.Add(stagger(last.m, c.tgt)), true
}

// run adds the racers, and settles the race when nobody answers. It ends with
// the win, the loss, or Close.
func (c *raceConn) run() {
	defer c.contain()
	clk := c.r.d.clock
	for {
		c.mu.Lock()
		if c.closed || c.winner != nil || c.lost || c.dialErr != nil {
			c.mu.Unlock()
			return
		}
		now := clk.Now()
		canAdd, timeUp := c.canAddLocked()
		live := c.liveLocked()
		if live == 0 && !canAdd {
			c.loseLocked(timeUp)
			c.mu.Unlock()
			return
		}
		due, staggered := c.staggerDueLocked()
		if canAdd && (live == 0 || staggered && !now.Before(due)) {
			r, end := c.addLocked(now)
			c.mu.Unlock()
			go c.runRacer(r, end)
			continue
		}
		var staggerC, commitC <-chan time.Time
		var timers []timer
		if canAdd && staggered {
			t := clk.NewTimer(due.Sub(now))
			timers = append(timers, t)
			staggerC = t.C()
		}
		if c.wrote && !c.noMore {
			t := clk.NewTimer(c.firstWrite.Add(raceCommit).Sub(now))
			timers = append(timers, t)
			commitC = t.C()
		}
		c.mu.Unlock()

		select {
		case <-c.kickCh:
		case <-c.done:
		case <-staggerC:
		case <-commitC:
			c.commit()
		}
		for _, t := range timers {
			t.Stop()
		}
	}
}

// addLocked adds the next candidate, and returns it with the end of its dial's
// time: Dial's, before Dial returns, and none after.
func (c *raceConn) addLocked(now time.Time) (*racer, time.Time) {
	r := &racer{m: c.cands[c.next], idx: c.next, addedAt: now, readDone: make(chan struct{})}
	c.next++
	c.racers = append(c.racers, r)
	var end time.Time
	if !c.returned {
		end = c.end
	}
	return r, end
}

// loseLocked ends a race that has no racer and nothing to add: Dial fails with
// a *DialError, or Read and Write give the last error.
func (c *raceConn) loseLocked(timeUp bool) {
	if !c.returned {
		attempts := slices.Clone(c.attempts)
		slices.SortStableFunc(attempts, func(a, b *MemberError) int { return c.indexOf(a.Key) - c.indexOf(b.Key) })
		untried := 0
		if timeUp {
			untried = len(c.cands) - c.next
		}
		c.dialErr = &DialError{ChainID: c.chainID, Attempts: attempts, Skipped: c.skip, Untried: untried}
		c.returned = true
		close(c.ready)
		return
	}
	c.lost = true
	c.settleLocked()
}

// settleLocked closes settled, once: the race is won or lost.
func (c *raceConn) settleLocked() {
	if !c.isSettled {
		c.isSettled = true
		close(c.settled)
	}
}

func (c *raceConn) indexOf(key string) int {
	for i, m := range c.cands {
		if m.key == key {
			return i
		}
	}
	return len(c.cands)
}

// runRacer dials r, writes the replay to it, and waits for its first bytes.
func (c *raceConn) runRacer(r *racer, end time.Time) {
	defer c.contain()
	ctx := c.ctx
	if !end.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, end)
		defer cancel()
	}
	if ctx.Err() != nil {
		c.dialFailed(r, ctx.Err())
		return
	}
	conn, err := dialMember(ctx, c.timeout, r.m, c.addr)
	if err != nil {
		c.dialFailed(r, err)
		return
	}
	if !c.connected(r, c.r.watch(r.m, conn)) {
		return
	}
	c.readFirst(r)
}

// contain keeps a panic in a goroutine of the race from taking the edge down:
// it is logged with its stack, and it ends the race, and Dial with an error when
// it has not returned yet.
func (c *raceConn) contain() {
	p := recover()
	if p == nil {
		return
	}
	c.log.Error("egress: panic in a race", "chain", c.chainID, "target", c.addr,
		"panic", fmt.Sprint(p), "stack", string(debug.Stack()))
	// A panic under mu leaves it locked: the race cannot be ended then, but the
	// process lives.
	if !c.mu.TryLock() {
		return
	}
	if !c.returned {
		c.dialErr = fmt.Errorf("egress: chain %q: panic in a race: %v", c.chainID, p)
		c.returned = true
		close(c.ready)
	}
	c.mu.Unlock()
	_ = c.Close()
}

func (c *raceConn) dialFailed(r *racer, err error) {
	c.mu.Lock()
	r.dead = true
	over := c.closed || c.winner != nil
	if !over {
		c.lastErr = err
		c.attempts = append(c.attempts, &MemberError{Key: r.m.key, Kind: r.m.spec.kind, Err: err, Answered: answered(err)})
		if !c.returned && errors.Is(err, ErrDestinationNotAllowed) {
			c.dialErr = fmt.Errorf("egress: chain %q, member %s: %w", c.chainID, r.m.key, err)
			c.returned = true
			close(c.ready)
		}
	}
	c.mu.Unlock()
	if !over {
		c.log.Debug("egress: member dial failed", "chain", c.chainID, "member", r.m.key, "target", c.addr,
			"answered", answered(err), "err", err)
	}
	c.kick()
}

// connected takes the connection of r into the race and writes it the replay.
// It reports false when r is out of the race, and then its connection is
// closed.
func (c *raceConn) connected(r *racer, conn net.Conn) bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.dlmu.Lock()
	c.mu.Lock()
	if c.closed || c.winner != nil || c.over || c.dialErr != nil {
		r.dead = true
		if c.over && !c.closed && c.winner == nil {
			c.lastErr = errReplayTooLarge
		}
		c.mu.Unlock()
		c.dlmu.Unlock()
		_ = conn.Close()
		c.kick()
		return false
	}
	r.conn, r.connectedAt = conn, c.r.d.clock.Now()
	if c.firstConn == nil {
		c.firstConn = r
		c.returned = true
		close(c.ready)
	}
	wdl, replay, cw := c.wdl, c.buf, c.closeWrite
	c.mu.Unlock()
	err := conn.SetWriteDeadline(wdl)
	c.dlmu.Unlock()

	// wmu keeps the buffer as it is while it is written.
	if err == nil && len(replay) > 0 {
		_, err = conn.Write(replay)
	}
	if err == nil && cw {
		err = closeWriteOf(conn)
	}
	c.mu.Lock()
	if err != nil && !r.dead {
		r.dead = true
		if !c.closed && c.winner == nil {
			c.lastErr = err
		}
	}
	ok := !r.dead
	r.ready = ok
	c.mu.Unlock()
	if !ok {
		_ = conn.Close()
	}
	c.kick()
	return ok
}

// readFirst waits for the first bytes of r, or its end.
func (c *raceConn) readFirst(r *racer) {
	buf := make([]byte, 16<<10)
	var n int
	var err error
	for n == 0 && err == nil {
		n, err = r.conn.Read(buf)
	}
	r.first, r.firstErr = buf[:n], err
	close(r.readDone)

	c.mu.Lock()
	var losers []net.Conn
	won := false
	// A racer that was dropped (a write to it failed) does not win: the stream
	// through it misses bytes. Neither does any racer once the race is over.
	open := c.winner == nil && !c.closed && !c.lost
	switch {
	case n > 0 && open && !r.dead:
		losers = c.winLocked(r)
		won = true
	case c.winner != r:
		r.dead = true
		if n == 0 && open {
			c.lastErr = err
		}
		losers = append(losers, r.conn)
	}
	c.mu.Unlock()
	for _, l := range losers {
		_ = l.Close()
	}
	if won {
		c.logWin(r)
	}
	c.kick()
}

// winLocked makes r the winner, and returns the connections of the others to
// close. Pending dials are cancelled.
func (c *raceConn) winLocked(r *racer) []net.Conn {
	c.winner = r
	c.won.Store(r)
	var losers []net.Conn
	for _, x := range c.racers {
		if x == r || x.dead {
			continue
		}
		x.dead = true
		if x.conn != nil {
			losers = append(losers, x.conn)
		}
	}
	c.cancel()
	c.settleLocked()
	c.buf = nil // the winner needs no replay
	return losers
}

func (c *raceConn) logWin(r *racer) {
	if r.idx != 0 {
		c.log.Debug("egress: race won", "chain", c.chainID, "target", c.addr, "winner", r.m.key, "first", c.cands[0].key)
	}
}

// commit settles a race that nobody answered for raceCommit: the first live
// racer in order is kept, and no other is added.
func (c *raceConn) commit() {
	c.mu.Lock()
	if c.winner != nil || c.closed || c.lost {
		c.mu.Unlock()
		return
	}
	c.noMore = true
	var keep *racer
	for _, r := range c.racers {
		if !r.dead && r.ready {
			keep = r
			break
		}
	}
	var losers []net.Conn
	if keep != nil {
		losers = c.winLocked(keep)
	}
	c.mu.Unlock()
	for _, l := range losers {
		_ = l.Close()
	}
	if keep != nil {
		c.logWin(keep)
	}
}

// ---------------------------------------------------------------------------
// net.Conn
// ---------------------------------------------------------------------------

// Read returns the winner's bytes. Before the win it waits for it, for the end
// of the race, or for the read deadline.
func (c *raceConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.rconn == nil {
		if err := c.waitWinner(); err != nil {
			return 0, err
		}
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	if c.rerr != nil {
		return 0, c.rerr
	}
	return c.rconn.Read(p)
}

// waitWinner waits until the winner and its first bytes are known, and then
// makes Read go to the winner.
func (c *raceConn) waitWinner() error {
	for {
		c.mu.Lock()
		w, closed, lost, lastErr := c.winner, c.closed, c.lost, c.lastErr
		dl, dlch, settled := c.rdl, c.dlch, c.settled
		c.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		if w == nil && lost {
			if lastErr == nil {
				lastErr = io.EOF
			}
			return lastErr
		}
		var wait <-chan struct{} = settled
		if w != nil {
			wait = w.readDone
		}
		var tc <-chan time.Time
		var t *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			tc = t.C
		}
		expired, settledNow := false, false
		select {
		case <-wait:
			settledNow = true
		case <-dlch:
		case <-c.done:
		case <-tc:
			expired = true
		}
		if t != nil {
			t.Stop()
		}
		if expired {
			return os.ErrDeadlineExceeded
		}
		if settledNow && w != nil {
			c.goDirect(w)
			return nil
		}
	}
}

// goDirect makes Read go to the winner, with the read deadline.
func (c *raceConn) goDirect(w *racer) {
	c.pending, c.rerr, c.rconn = w.first, w.firstErr, w.conn
	c.dlmu.Lock()
	defer c.dlmu.Unlock()
	c.mu.Lock()
	c.direct = w.conn
	dl := c.rdl
	c.mu.Unlock()
	_ = w.conn.SetReadDeadline(dl)
}

// WriteTo hands the winner's connection to w once Read goes to it, so that the
// relay keeps the splice of a bare TCP connection.
func (c *raceConn) WriteTo(w io.Writer) (int64, error) {
	var total int64
	buf := make([]byte, 32<<10)
	for {
		c.rmu.Lock()
		conn := c.rconn
		if len(c.pending) > 0 || c.rerr != nil {
			conn = nil
		}
		c.rmu.Unlock()
		if conn != nil {
			n, err := io.Copy(w, conn)
			return total + n, err
		}
		n, err := c.Read(buf)
		if n > 0 {
			wn, werr := w.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn < n {
				return total, io.ErrShortWrite
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// Write writes to the winner. Before the win it writes to every racer that is
// connected and keeps the bytes for the racers to come.
func (c *raceConn) Write(p []byte) (int, error) {
	if w := c.won.Load(); w != nil {
		return w.conn.Write(p)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	if w := c.winner; w != nil {
		c.mu.Unlock()
		return w.conn.Write(p)
	}
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if c.closeWrite {
		c.mu.Unlock()
		return 0, errWriteClosed
	}
	if !c.over {
		if len(c.buf)+len(p) <= raceReplayMax {
			c.buf = append(c.buf, p...)
		} else {
			c.over, c.buf = true, nil
		}
	}
	if !c.wrote {
		c.wrote, c.firstWrite = true, c.r.d.clock.Now()
	}
	ready := c.readyLocked()
	c.mu.Unlock()

	var failed []*racer
	var errs []error
	for _, r := range ready {
		if _, err := r.conn.Write(p); err != nil {
			failed, errs = append(failed, r), append(errs, err)
		}
	}
	c.mu.Lock()
	for i, r := range failed {
		if !r.dead {
			r.dead = true
			if c.winner == nil && !c.closed {
				c.lastErr = errs[i]
			}
		}
	}
	canAdd, _ := c.canAddLocked()
	ok := !c.closed && (c.winner != nil || c.liveLocked() > 0 || canAdd)
	err := c.lastErr
	c.mu.Unlock()
	for _, r := range failed {
		_ = r.conn.Close()
	}
	c.kick()
	if ok {
		return len(p), nil
	}
	if err == nil {
		err = net.ErrClosed
	}
	return 0, err
}

// readyLocked returns the racers that take writes.
func (c *raceConn) readyLocked() []*racer {
	var out []*racer
	for _, r := range c.racers {
		if r.ready && !r.dead {
			out = append(out, r)
		}
	}
	return out
}

// CloseWrite half-closes the winner, or before the win every racer, and the
// racers to come after their replay.
func (c *raceConn) CloseWrite() error {
	if w := c.won.Load(); w != nil {
		return closeWriteOf(w.conn)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	if w := c.winner; w != nil {
		c.mu.Unlock()
		return closeWriteOf(w.conn)
	}
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.closeWrite = true
	ready := c.readyLocked()
	c.mu.Unlock()
	for _, r := range ready {
		_ = closeWriteOf(r.conn)
	}
	return nil
}

func closeWriteOf(conn net.Conn) error {
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("egress: the connection cannot half-close")
	}
	return cw.CloseWrite()
}

// Close closes every racer and cancels the dials under way.
func (c *raceConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.done)
	c.cancel()
	var conns []net.Conn
	for _, r := range c.racers {
		if r.conn != nil {
			conns = append(conns, r.conn)
		}
		r.dead = true
	}
	c.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	return nil
}

func (c *raceConn) shown() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.winner != nil {
		return c.winner.conn
	}
	return c.firstConn.conn
}

func (c *raceConn) LocalAddr() net.Addr  { return c.shown().LocalAddr() }
func (c *raceConn) RemoteAddr() net.Addr { return c.shown().RemoteAddr() }

func (c *raceConn) SetDeadline(t time.Time) error { return c.setDeadlines(t, t, true, true) }
func (c *raceConn) SetReadDeadline(t time.Time) error {
	return c.setDeadlines(t, time.Time{}, true, false)
}
func (c *raceConn) SetWriteDeadline(t time.Time) error {
	return c.setDeadlines(time.Time{}, t, false, true)
}

// setDeadlines records the deadlines. The write deadline goes to every racer
// that is connected, and to the racers to come. The read deadline bounds Read's
// wait for the win and goes to the winner once Read goes to it: on a racer it
// would end the wait for the racer's first bytes, which is the race itself.
func (c *raceConn) setDeadlines(rd, wd time.Time, setR, setW bool) error {
	c.dlmu.Lock()
	defer c.dlmu.Unlock()
	c.mu.Lock()
	var rconn net.Conn
	var wconns []net.Conn
	if setR {
		c.rdl = rd
		close(c.dlch)
		c.dlch = make(chan struct{})
		rconn = c.direct
	}
	if setW {
		c.wdl = wd
		for _, r := range c.racers {
			if r.conn != nil && !r.dead {
				wconns = append(wconns, r.conn)
			}
		}
	}
	c.mu.Unlock()
	var err error
	if rconn != nil {
		err = rconn.SetReadDeadline(rd)
	}
	for _, conn := range wconns {
		if werr := conn.SetWriteDeadline(wd); werr != nil && err == nil {
			err = werr
		}
	}
	return err
}

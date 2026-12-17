package edge

import (
	"net/netip"
	"sync/atomic"
	"time"
)

// limits are the limits of a route, as edgev1.EdgeLimits has them; 0 is no
// limit.
//
// The limits are the proxy's, not the route's: the state they are checked
// against is kept by proxy id (see proxyStats), so that two routes of one proxy,
// on two listeners say, share one allowance.
type limits struct {
	devices    int // distinct client IPs, see proxyStats.isDevice
	connsTotal int // connections of the proxy at a time
	connsPerIP int // connections of one IP to the proxy at a time
}

// The reasons admit gives for a refusal, for the log.
const (
	overConnsTotal = "conns_total"
	overConnsPerIP = "conns_per_ip"
	overDevices    = "devices"
)

// The bounds of the panel's probes (EdgeConfig.probe_sources, Ruling R6-1).
const (
	// maxExemptPerProxy is the most connections from the panel's probe
	// sources that a proxy holds exempt from its limits at a time; one more
	// is an ordinary client.
	maxExemptPerProxy = 4
	// exemptLifetime is how long a connection is exempt from its accept: a
	// probe takes a few seconds. One that lasts longer is not a probe: it
	// becomes an ordinary connection of its address, under the limits of its
	// proxy, or is closed when they leave it no room (see promote). So the
	// devices behind the panel's address (a home NAT) are served as clients,
	// and whoever shares that address gets no lasting unlimited session.
	exemptLifetime = 30 * time.Second
)

// lease is a connection admitted for a proxy. It holds the place of the
// connection in the limits until release, and is where the bytes of the
// connection are counted.
type lease struct {
	p *proxyStats
	// ip is the state of the connection's IP: nil while the connection is
	// exempt, set once by promote. The counting of bytes reads it without p.mu.
	ip       atomic.Pointer[ipStats]
	backend  string // "" for a web connection: see busy
	released bool   // under p.mu: release has given the place back
}

// admitExempt lets in a connection from one of the panel's probe sources,
// relayed to backend ("" for a web route, as for admit), outside the limits:
// it takes no device slot and holds no place in conns_total or conns_per_ip,
// and its IP gets no state, so no counters; it counts in conns_total and its
// bytes in the totals of the proxy, and in backend_active. It returns nil when
// the proxy has maxExemptPerProxy exempt connections open already: the
// connection is then an ordinary client.
func (p *proxyStats) admitExempt(backend string) *lease {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.exempt >= maxExemptPerProxy {
		return nil
	}
	p.exempt++
	if backend != "" {
		p.backends[backend]++
	}
	p.connsTotal.Add(1)
	return &lease{p: p, backend: backend}
}

// promote makes the exempt connection of l, from ip, an ordinary connection of
// ip, as admit would let it in under lim at now, and reports true; or reports
// false and the limit it would be over, and leaves it as it is. It counts
// nothing new in conns_total, nor in backend_active: the connection was
// counted at its accept. A lease that is not exempt, or released already, is
// left as it is: false and no limit.
func (l *lease) promote(ip netip.Addr, lim limits, now time.Time, window time.Duration) (promoted bool, over string) {
	p := l.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if l.released || l.ip.Load() != nil {
		return false, ""
	}
	st, over := p.takeLocked(ip, lim, now, window)
	if st == nil {
		return false, over
	}
	p.exempt--
	l.ip.Store(st)
	return true, ""
}

// admit lets a connection from ip, relayed to backend, in under lim, or tells
// which limit it is over. now is the time of the edge's clock; window is the
// device idle window of the configuration in effect. The connection counts in
// backend_active for backend, but for a backend of ""; that of a web route
// is given "", since its requests are what keeps a backend busy (see busy).
//
// A connection is over the device limit only when it comes from an IP that is
// not a device already: a device may open as many connections as the other
// limits allow.
func (p *proxyStats) admit(ip netip.Addr, backend string, lim limits, now time.Time, window time.Duration) (*lease, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st, over := p.takeLocked(ip, lim, now, window)
	if st == nil {
		return nil, over
	}
	if backend != "" {
		p.backends[backend]++
	}
	p.connsTotal.Add(1)
	l := &lease{p: p, backend: backend}
	l.ip.Store(st)
	return l, ""
}

// takeLocked takes the place of a connection of ip under lim at now, and
// returns the state of ip; or nil and the limit it is over. p.mu must be held.
func (p *proxyStats) takeLocked(ip netip.Addr, lim limits, now time.Time, window time.Duration) (*ipStats, string) {
	if !now.Before(p.nextPrune) {
		p.pruneLocked(now, window)
		p.nextPrune = now.Add(pruneInterval)
	}
	st := p.ips[ip]
	switch {
	case lim.connsTotal > 0 && p.active >= lim.connsTotal:
		return nil, overConnsTotal
	case lim.connsPerIP > 0 && st != nil && st.active >= lim.connsPerIP:
		return nil, overConnsPerIP
	case lim.devices > 0 && !st.isDevice(now, window) && p.devicesLocked(now, window) >= lim.devices:
		return nil, overDevices
	}
	if st == nil {
		p.makeRoomLocked(now, window, lim.devices > 0)
		st = &ipStats{}
		p.ips[ip] = st
	}
	st.active++
	st.lastSeen = now
	p.active++
	return st, ""
}

// release gives the place of the connection back. now is the time it ended:
// its IP stays a device for the idle window from then on.
func (l *lease) release(now time.Time) {
	p := l.p
	p.mu.Lock()
	defer p.mu.Unlock()
	l.released = true
	if st := l.ip.Load(); st == nil {
		p.exempt--
	} else {
		st.active--
		st.lastSeen = now
		p.evictable = true // the IP may be one that can go now
		p.active--
	}
	if l.backend != "" {
		p.leaveLocked(l.backend)
	}
}

// busy counts a request of a web connection in backend_active for backend, and
// returns the function that ends it. The requests of a web connection go to
// whichever backend the route of its proxy has as each of them comes, so they,
// not the connection, are what keeps a backend busy: the agent sees a
// generation of an engine idle once its last request has ended.
func (p *proxyStats) busy(backend string) (done func()) {
	p.mu.Lock()
	p.backends[backend]++
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.leaveLocked(backend)
	}
}

// leaveLocked counts one connection or request fewer for backend. p.mu must be
// held.
func (p *proxyStats) leaveLocked(backend string) {
	if p.backends[backend]--; p.backends[backend] <= 0 {
		delete(p.backends, backend)
	}
}

// addUp counts n bytes from the client to the backend.
func (l *lease) addUp(n int) {
	l.p.bytesUp.Add(uint64(n))
	if st := l.ip.Load(); st != nil {
		st.bytes.Add(uint64(n))
	}
}

// addDown counts n bytes from the backend to the client.
func (l *lease) addDown(n int) {
	l.p.bytesDown.Add(uint64(n))
	if st := l.ip.Load(); st != nil {
		st.bytes.Add(uint64(n))
	}
}

// isDevice reports whether the IP of st is a device at now: it has a
// connection open, or had one that ended less than window ago. st may be nil,
// for an IP never seen or forgotten.
func (st *ipStats) isDevice(now time.Time, window time.Duration) bool {
	return st != nil && (st.active > 0 || now.Sub(st.lastSeen) < window)
}

// devicesLocked counts the devices of the proxy at now. p.mu must be held.
func (p *proxyStats) devicesLocked(now time.Time, window time.Duration) int {
	n := 0
	for _, st := range p.ips {
		if st.isDevice(now, window) {
			n++
		}
	}
	return n
}

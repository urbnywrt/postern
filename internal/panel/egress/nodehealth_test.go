package egress

import (
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	nodev1 "github.com/urbnywrt/postern/gen/go/postern/node/v1"
	panelv1 "github.com/urbnywrt/postern/gen/go/postern/panel/v1"
	"github.com/urbnywrt/postern/internal/panel/proxies"
	"github.com/urbnywrt/postern/internal/panel/store"
)

var allCaps = []string{
	proxies.CapEgressXray, proxies.CapEgressWARP, proxies.CapEgressPsiphon, proxies.CapEgressPsiphonAny,
	proxies.CapEgressInterface, proxies.CapEgressCheckAll,
}

// healthFixture is a node with a default chain Main = [direct d, WARP w] and a
// global PSIPHON p (any country) in no chain.
type healthFixture struct {
	in      nodeHealthInput
	d, w, p *store.Egress
	main    *store.EgressChain
}

func newHealthFixture(caps ...string) *healthFixture {
	now := time.Unix(1_800_000_000, 0)
	f := &healthFixture{
		d: &store.Egress{ID: "01D", Name: "d", Kind: store.EgressKindDirect},
		w: &store.Egress{ID: "01W", Name: "w", Kind: store.EgressKindWARP},
		p: &store.Egress{ID: "01P", Name: "p", Kind: store.EgressKindPsiphon},
	}
	f.main = &store.EgressChain{ID: "01MAIN", Name: "Main", Members: []string{f.d.ID, f.w.ID}}
	n := &store.Node{ID: "01N", Name: "n", DefaultChainID: f.main.ID}
	n.HostInfo.Capabilities = caps
	f.in = nodeHealthInput{
		node:     n,
		proxies:  []*store.Proxy{{ID: "01PA", NodeID: n.ID, Name: "a"}},
		chains:   map[string]*store.EgressChain{f.main.ID: f.main},
		egresses: []*store.Egress{f.p, f.w, f.d},
		params:   func(*store.Egress) (string, error) { return `{}`, nil },
		now:      now,
		limit:    2 * time.Minute,
	}
	return f
}

func (f *healthFixture) report(chain, key, status string) {
	f.in.members = append(f.in.members, &nodev1.EgressMemberHealth{
		ChainId: chain, MemberKey: key, Status: status, CheckedUnix: f.in.now.Unix() - 5,
	})
}

func rowIDs(rows []*panelv1.NodeEgress) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.GetEgressId())
	}
	return out
}

func row(t *testing.T, rows []*panelv1.NodeEgress, id string) *panelv1.NodeEgress {
	t.Helper()
	for _, r := range rows {
		if r.GetEgressId() == id {
			return r
		}
	}
	t.Fatalf("no row %q in %v", id, rowIDs(rows))
	return nil
}

func usesEqual(got []*panelv1.EgressUse, want ...*panelv1.EgressUse) bool {
	return slices.EqualFunc(got, want, func(a, b *panelv1.EgressUse) bool { return proto.Equal(a, b) })
}

func TestNodeHealthOneRowPerEgress(t *testing.T) {
	f := newHealthFixture(allCaps...)
	f.report(f.main.ID, f.d.ID, "up")
	f.report(f.main.ID, f.w.ID+"/warp", "unknown")
	f.report(proxies.CheckChainID, f.d.ID, "up")
	f.report(proxies.CheckChainID, f.w.ID+"/warp", "unknown")
	f.report(proxies.CheckChainID, f.p.ID+"/psiphon", "down")

	rows, _ := nodeHealth(f.in)
	if got, want := rowIDs(rows), []string{f.d.ID, f.w.ID, f.p.ID}; !slices.Equal(got, want) {
		t.Fatalf("rows = %v, want %v", got, want)
	}
	d, w, p := rows[0], rows[1], rows[2]
	if !usesEqual(d.GetUses(), &panelv1.EgressUse{ChainId: f.main.ID, ChainName: "Main", Position: 1}) {
		t.Errorf("d.uses = %v", d.GetUses())
	}
	if !usesEqual(w.GetUses(), &panelv1.EgressUse{ChainId: f.main.ID, ChainName: "Main", Position: 2}) {
		t.Errorf("w.uses = %v", w.GetUses())
	}
	if len(p.GetUses()) != 0 || p.GetCoverage() != proxies.CoverageChecked {
		t.Errorf("p: uses %v, coverage %q; want none, checked", p.GetUses(), p.GetCoverage())
	}
	if len(p.GetMembers()) != 1 || p.GetMembers()[0].GetStatus() != "down" || p.GetMembers()[0].GetMember() != "psiphon" {
		t.Errorf("p.members = %v, want one psiphon down", p.GetMembers())
	}
	if len(d.GetMembers()) != 1 || d.GetMembers()[0].GetMember() != "" || d.GetMembers()[0].GetStale() {
		t.Errorf("d.members = %v, want exactly one fresh", d.GetMembers())
	}
	if d.GetCoverage() != proxies.CoverageChecked || d.GetEgressName() != "d" || d.GetEgressKind() != store.EgressKindDirect {
		t.Errorf("d = %v", d)
	}
}

// A member reported in several chains is one, the latest checked.
func TestNodeHealthKeepsTheLatestOfAMember(t *testing.T) {
	f := newHealthFixture(allCaps...)
	f.report(f.main.ID, f.w.ID+"/warp", "unknown")
	f.report(proxies.CheckChainID, f.w.ID+"/warp", "up")
	f.in.members[1].CheckedUnix++
	f.in.members[0].CheckedUnix = f.in.now.Unix() - 600
	rows, _ := nodeHealth(f.in)
	if m := row(t, rows, f.w.ID).GetMembers(); len(m) != 1 || m[0].GetStatus() != "up" {
		t.Errorf("w.members = %v, want the later one, up", m)
	}
}

func TestNodeHealthActiveEgress(t *testing.T) {
	f := newHealthFixture(allCaps...)
	f.report(f.main.ID, f.d.ID, "down")
	f.report(f.main.ID, f.w.ID+"/warp", "up")
	f.report(proxies.CheckChainID, f.d.ID, "up") // not under Main: does not count
	_, chains := nodeHealth(f.in)
	if len(chains) != 1 || chains[0].GetChainId() != f.main.ID || !chains[0].GetNodeDefault() || chains[0].GetChainName() != "Main" {
		t.Fatalf("chains = %v", chains)
	}
	if chains[0].GetActiveEgressId() != f.w.ID || chains[0].GetActiveMember() != "warp" {
		t.Errorf("active = %q/%q, want %q/warp", chains[0].GetActiveEgressId(), chains[0].GetActiveMember(), f.w.ID)
	}
	f.in.members[1].Status = "down"
	_, chains = nodeHealth(f.in)
	if chains[0].GetActiveEgressId() != "" || chains[0].GetActiveMember() != "" {
		t.Errorf("active with both down = %q/%q, want none", chains[0].GetActiveEgressId(), chains[0].GetActiveMember())
	}
}

func TestNodeHealthWithoutTheCheckCapability(t *testing.T) {
	caps := slices.DeleteFunc(slices.Clone(allCaps), func(c string) bool { return c == proxies.CapEgressCheckAll })
	f := newHealthFixture(caps...)
	f.report(f.main.ID, f.d.ID, "up")
	f.report(f.main.ID, f.w.ID+"/warp", "unknown")
	rows, _ := nodeHealth(f.in)
	p := row(t, rows, f.p.ID)
	if p.GetCoverage() != proxies.CoverageAgentTooOld || len(p.GetMembers()) != 0 {
		t.Errorf("p: coverage %q, members %v; want agent_too_old, none", p.GetCoverage(), p.GetMembers())
	}
	if c := row(t, rows, f.w.ID).GetCoverage(); c != proxies.CoverageChecked {
		t.Errorf("w in Main: coverage %q, want checked", c)
	}
}

func TestNodeHealthUnsupported(t *testing.T) {
	caps := slices.DeleteFunc(slices.Clone(allCaps), func(c string) bool { return c == proxies.CapEgressPsiphonAny })
	f := newHealthFixture(caps...)
	f.in.params = func(*store.Egress) (string, error) { return `{"country":""}`, nil }
	rows, _ := nodeHealth(f.in)
	if c := row(t, rows, f.p.ID).GetCoverage(); c != proxies.CoverageUnsupported {
		t.Errorf("p: coverage %q, want unsupported", c)
	}
}

func TestNodeHealthImplicitDirect(t *testing.T) {
	f := newHealthFixture(allCaps...)
	f.in.node.DefaultChainID = ""
	f.report(proxies.ImplicitChainID, proxies.ImplicitEgressID, "up")
	rows, chains := nodeHealth(f.in)
	first := rows[0]
	if first.GetEgressId() != "direct" || first.GetEgressKind() != "direct" || first.GetCoverage() != proxies.CoverageChecked ||
		!usesEqual(first.GetUses(), &panelv1.EgressUse{ChainId: "default", Position: 1}) {
		t.Errorf("first row = %v", first)
	}
	if len(first.GetMembers()) != 1 || first.GetMembers()[0].GetStatus() != "up" {
		t.Errorf("direct.members = %v", first.GetMembers())
	}
	if len(chains) != 1 || chains[0].GetChainId() != "default" || !chains[0].GetNodeDefault() || chains[0].GetChainName() != "" ||
		chains[0].GetActiveEgressId() != "direct" || !slices.Equal(chains[0].GetProxyNames(), []string{"a"}) {
		t.Errorf("chains = %v", chains)
	}
	// Main is no longer in use: its members are the rest, by name.
	if got, want := rowIDs(rows), []string{"direct", f.d.ID, f.p.ID, f.w.ID}; !slices.Equal(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	if c := row(t, rows, f.w.ID).GetCoverage(); c != proxies.CoverageChecked || len(row(t, rows, f.w.ID).GetUses()) != 0 {
		t.Errorf("w: %v", row(t, rows, f.w.ID))
	}
}

func TestNodeHealthInstanceNotServing(t *testing.T) {
	f := newHealthFixture(allCaps...)
	f.in.instances = []proxies.EgressReport{
		{EgressID: f.w.ID, Phase: "serving", Reason: "fine"},
		{EgressID: f.p.ID, Phase: "failed", Reason: "no server in PL"},
	}
	rows, _ := nodeHealth(f.in)
	if p := row(t, rows, f.p.ID); p.GetInstancePhase() != "failed" || p.GetInstanceReason() != "no server in PL" {
		t.Errorf("p: phase %q, reason %q", p.GetInstancePhase(), p.GetInstanceReason())
	}
	if w := row(t, rows, f.w.ID); w.GetInstancePhase() != "" || w.GetInstanceReason() != "" {
		t.Errorf("w serving: phase %q, reason %q; want none", w.GetInstancePhase(), w.GetInstanceReason())
	}
}

func TestNodeHealthLeavesOutAnotherNodesEgress(t *testing.T) {
	f := newHealthFixture(allCaps...)
	mine := &store.Egress{ID: "01MINE", Name: "mine", Kind: store.EgressKindSOCKS5, NodeID: f.in.node.ID}
	theirs := &store.Egress{ID: "01THEIRS", Name: "theirs", Kind: store.EgressKindSOCKS5, NodeID: "01OTHER"}
	f.in.egresses = append(f.in.egresses, theirs, mine)
	rows, _ := nodeHealth(f.in)
	if got, want := rowIDs(rows), []string{f.d.ID, f.w.ID, mine.ID, f.p.ID}; !slices.Equal(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
}

func TestNodeHealthProxyNames(t *testing.T) {
	f := newHealthFixture(allCaps...)
	ps := &store.EgressChain{ID: "01PS", Name: "Ps", Members: []string{f.p.ID}}
	unused := &store.EgressChain{ID: "01UN", Name: "Aunused", Members: []string{f.p.ID}}
	f.in.chains[ps.ID], f.in.chains[unused.ID] = ps, unused
	f.in.proxies = append(f.in.proxies, &store.Proxy{ID: "01PB", NodeID: f.in.node.ID, Name: "b",
		EgressChainID: ps.ID, EgressScopeChains: map[string]string{"me": f.main.ID}})
	rows, chains := nodeHealth(f.in)
	if len(chains) != 2 || chains[0].GetChainId() != f.main.ID || chains[1].GetChainId() != ps.ID || chains[1].GetNodeDefault() {
		t.Fatalf("chains = %v", chains)
	}
	if got := chains[0].GetProxyNames(); !slices.Equal(got, []string{"a", "b (me)"}) {
		t.Errorf("Main.proxy_names = %v", got)
	}
	if got := chains[1].GetProxyNames(); !slices.Equal(got, []string{"b"}) {
		t.Errorf("Ps.proxy_names = %v", got)
	}
	if p := row(t, rows, f.p.ID); !usesEqual(p.GetUses(), &panelv1.EgressUse{ChainId: ps.ID, ChainName: "Ps", Position: 1}) {
		t.Errorf("p.uses = %v", p.GetUses())
	}
}

func TestNodeHealthNotReported(t *testing.T) {
	f := newHealthFixture(allCaps...)
	f.in.stale = true
	rows, chains := nodeHealth(f.in)
	if len(rows) != 3 || len(chains) != 1 {
		t.Fatalf("rows %v, chains %v", rowIDs(rows), chains)
	}
	for _, r := range rows {
		if len(r.GetMembers()) != 0 {
			t.Errorf("row %s has members %v", r.GetEgressId(), r.GetMembers())
		}
	}
	if chains[0].GetActiveEgressId() != "" {
		t.Errorf("active of a chain not reported = %q", chains[0].GetActiveEgressId())
	}
}

// The chain of a paused proxy carries no traffic: an egress that only it
// lists is checked only by the check chain (CheckCoverage), though the row
// still tells the use. That of an enabled proxy counts as in use.
func TestNodeHealthPausedProxyIsNotInUse(t *testing.T) {
	caps := slices.DeleteFunc(slices.Clone(allCaps), func(c string) bool { return c == proxies.CapEgressCheckAll })
	f := newHealthFixture(caps...)
	side := &store.EgressChain{ID: "01SIDE", Name: "Side", Members: []string{f.p.ID}}
	f.in.chains[side.ID] = side
	f.in.proxies = append(f.in.proxies, &store.Proxy{ID: "01PB", NodeID: f.in.node.ID, Name: "b", EgressChainID: side.ID})
	rows, _ := nodeHealth(f.in)
	p := row(t, rows, f.p.ID)
	if p.GetCoverage() != proxies.CoverageAgentTooOld || len(p.GetUses()) != 1 {
		t.Errorf("p in the chain of a paused proxy: coverage %q, uses %v; want agent_too_old, one use", p.GetCoverage(), p.GetUses())
	}
	f.in.proxies[1].Enabled = true
	rows, _ = nodeHealth(f.in)
	if c := row(t, rows, f.p.ID).GetCoverage(); c != proxies.CoverageChecked {
		t.Errorf("p in the chain of an enabled proxy: coverage %q, want checked", c)
	}
}

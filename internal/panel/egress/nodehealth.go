package egress

import (
	"cmp"
	"slices"
	"strings"
	"time"

	nodev1 "github.com/urbnywrt/postern/gen/go/postern/node/v1"
	panelv1 "github.com/urbnywrt/postern/gen/go/postern/panel/v1"
	"github.com/urbnywrt/postern/internal/panel/proxies"
	"github.com/urbnywrt/postern/internal/panel/store"
)

// nodeHealthInput is what nodeHealth makes the health of a node of.
type nodeHealthInput struct {
	node      *store.Node
	proxies   []*store.Proxy
	chains    map[string]*store.EgressChain
	egresses  []*store.Egress // every egress of the panel
	params    func(*store.Egress) (string, error)
	members   []*nodev1.EgressMemberHealth // as the node reported; nil when not reported
	instances []proxies.EgressReport
	now       time.Time
	limit     time.Duration // staleAfter of the node
	stale     bool          // the whole report is stale
}

// chainInUse is a chain that a node uses, with the proxies that use it.
type chainInUse struct {
	id, name    string
	members     []string // egress ids, in order
	nodeDefault bool
	proxyNames  []string
	// traffic: the chain carries traffic, as the node's default chain or a
	// chain of an enabled proxy; that of paused proxies only does not.
	traffic bool
}

// nodeHealth makes the health of a node by egress: one row per egress that
// the node can use (and the implicit direct one of a node without a default
// chain), and one line per chain that it uses.
func nodeHealth(in nodeHealthInput) ([]*panelv1.NodeEgress, []*panelv1.NodeChainUse) {
	used := chainsInUse(in)

	// The rows: the egresses that the node can use, by id.
	usable := map[string]*store.Egress{}
	for _, e := range in.egresses {
		if e.NodeID == "" || e.NodeID == in.node.ID {
			usable[e.ID] = e
		}
	}
	implicit := used[0].id == proxies.ImplicitChainID
	var order []string
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] && (usable[id] != nil || (implicit && id == proxies.ImplicitEgressID)) {
			seen[id] = true
			order = append(order, id)
		}
	}
	for _, c := range used {
		for _, id := range c.members {
			add(id)
		}
	}
	rest := make([]*store.Egress, 0, len(usable))
	for _, e := range usable {
		rest = append(rest, e)
	}
	slices.SortFunc(rest, func(a, b *store.Egress) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	for _, e := range rest {
		add(e.ID)
	}

	members := reportedMembers(in)
	rows := make([]*panelv1.NodeEgress, 0, len(order))
	for _, id := range order {
		row := &panelv1.NodeEgress{EgressId: id, Members: members[id]}
		traffic := false // a chain that carries traffic lists the egress
		for _, c := range used {
			for i, m := range c.members {
				if m == id {
					row.Uses = append(row.Uses, &panelv1.EgressUse{ChainId: c.id, ChainName: c.name, Position: uint32(i + 1)})
					traffic = traffic || c.traffic
				}
			}
		}
		e := usable[id]
		switch {
		case e == nil: // the implicit direct egress
			row.EgressKind, row.Coverage = store.EgressKindDirect, proxies.CoverageChecked
		case traffic:
			row.EgressName, row.EgressKind, row.Coverage = e.Name, e.Kind, proxies.CoverageChecked
		default:
			row.EgressName, row.EgressKind = e.Name, e.Kind
			params, err := in.params(e)
			row.Coverage = proxies.CheckCoverage(in.node, e, params, err)
		}
		for _, r := range in.instances {
			if r.EgressID == id && r.Phase != "" && r.Phase != "serving" {
				row.InstancePhase, row.InstanceReason = r.Phase, r.Reason
			}
		}
		rows = append(rows, row)
	}

	chains := make([]*panelv1.NodeChainUse, 0, len(used))
	for _, c := range used {
		out := &panelv1.NodeChainUse{ChainId: c.id, ChainName: c.name, NodeDefault: c.nodeDefault, ProxyNames: c.proxyNames}
		out.ActiveEgressId, out.ActiveMember = activeMember(c, in.members)
		chains = append(chains, out)
	}
	return rows, chains
}

// chainsInUse returns the chains that a node uses: its default chain (or the
// implicit one) first, then the others by name, with the proxies that use
// each, paused ones included. A chain that the panel no longer has is left
// out.
func chainsInUse(in nodeHealthInput) []*chainInUse {
	def := &chainInUse{id: proxies.ImplicitChainID, members: []string{proxies.ImplicitEgressID}, nodeDefault: true, traffic: true}
	if c := in.chains[in.node.DefaultChainID]; c != nil {
		def = &chainInUse{id: c.ID, name: c.Name, members: c.Members, nodeDefault: true, traffic: true}
	}
	byID := map[string]*chainInUse{def.id: def}
	var others []*chainInUse
	use := func(id, proxyName string, enabled bool) {
		u := byID[id]
		if u == nil {
			c := in.chains[id]
			if c == nil {
				return
			}
			u = &chainInUse{id: c.ID, name: c.Name, members: c.Members}
			byID[id] = u
			others = append(others, u)
		}
		u.proxyNames = append(u.proxyNames, proxyName)
		u.traffic = u.traffic || enabled
	}
	for _, p := range in.proxies {
		if p.EgressChainID == "" {
			def.proxyNames = append(def.proxyNames, p.Name)
		} else {
			use(p.EgressChainID, p.Name, p.Enabled)
		}
		for scope, id := range p.EgressScopeChains {
			use(id, p.Name+" ("+scope+")", p.Enabled)
		}
	}
	slices.SortFunc(others, func(a, b *chainInUse) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.id, b.id))
	})
	out := append([]*chainInUse{def}, others...)
	for _, c := range out {
		slices.Sort(c.proxyNames)
	}
	return out
}

// reportedMembers returns the members that the node reported by egress id,
// one per member across the chains, the latest checked of each.
func reportedMembers(in nodeHealthInput) map[string][]*panelv1.EgressMemberState {
	out := map[string][]*panelv1.EgressMemberState{}
	at := map[string]int{} // the index in out[egress id], by member key
	for _, m := range in.members {
		egressID, member, _ := strings.Cut(m.GetMemberKey(), "/")
		state := &panelv1.EgressMemberState{
			Member:      member,
			Status:      m.GetStatus(),
			LatencyMs:   m.GetLatencyMs(),
			ExitIp:      m.GetExitIp(),
			CheckedUnix: m.GetCheckedUnix(),
			Stale:       in.stale || (m.GetCheckedUnix() > 0 && in.now.Sub(time.Unix(m.GetCheckedUnix(), 0)) > in.limit),
		}
		i, ok := at[m.GetMemberKey()]
		switch {
		case !ok:
			at[m.GetMemberKey()] = len(out[egressID])
			out[egressID] = append(out[egressID], state)
		case state.GetCheckedUnix() > out[egressID][i].GetCheckedUnix():
			out[egressID][i] = state
		}
	}
	return out
}

// activeMember returns the member that chain c goes out through now, as the
// node reported it under c: the first, in the order of its egresses and of
// their members, whose status is not down; "" when there is none.
func activeMember(c *chainInUse, members []*nodev1.EgressMemberHealth) (egressID, member string) {
	for _, id := range c.members {
		for _, m := range members {
			if m.GetChainId() != c.id {
				continue
			}
			e, k, _ := strings.Cut(m.GetMemberKey(), "/")
			if e == id && m.GetStatus() != "down" {
				return e, k
			}
		}
	}
	return "", ""
}

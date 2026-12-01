package rollout

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urbnywrt/postern/internal/panel/proxies"
	"github.com/urbnywrt/postern/internal/panel/store"
)

// A node that applied the generation of its step but whose reports the panel
// does not have (it restarted) is not done: the step waits for a report,
// unless the node no longer runs the provider.
func TestProviderStepWaitsForAReport(t *testing.T) {
	f := newFixture(t, map[string][]string{"A": nil, "B": nil})
	ro := f.startRollout(f.providerRequest())
	f.set("A", silent)
	f.start()
	f.until("the canary verifying", func() bool { return f.step(ro.ID, 0).Status == store.StepVerifying })
	// The node has the state; the panel has no report of it.
	if _, err := f.db.ModifyNode(f.ctx, f.nodes["A"].ID, func(n *store.Node) error {
		n.AppliedGeneration = n.DesiredGeneration
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.reports.setEgress(f.nodes["A"].ID, nil)
	f.settle()
	if s := f.step(ro.ID, 0); s.Status != store.StepVerifying {
		t.Fatalf("the canary is %s without a report", s.Status)
	}
	// An egress that dropped the provider leaves nothing to report.
	f.mu.Lock()
	f.provs[f.nodes["A"].ID] = nil
	f.mu.Unlock()
	f.waitStatus(ro.ID, store.RolloutPaused, 1)
}

// A version that an admin gave a node after the rollout was planned is left
// alone: not overwritten by Apply, not cleared by a revert or the completion.
func TestProviderLeavesAnAdminVersion(t *testing.T) {
	f := newFixture(t, map[string][]string{"A": nil, "B": nil, "C": nil})
	ro := f.startRollout(f.providerRequest())
	const own = "v26.3.1"
	if err := f.db.SetNodeProviderVersion(f.ctx, f.nodes["B"].ID, proxies.EngineXray, own); err != nil {
		t.Fatal(err)
	}
	f.start()
	f.waitStatus(ro.ID, store.RolloutPaused, 1)
	if err := f.runner.Continue(f.ctx, ro.ID); err != nil {
		t.Fatal(err)
	}
	f.waitStatus(ro.ID, store.RolloutPaused, 2)
	if v := f.providerVersion("B"); v != own {
		t.Errorf("B at %q, want its own %q", v, own)
	}
	if evs := f.events(EventNodeKept); len(evs) != 1 || evs[0].NodeID != f.nodes["B"].ID {
		t.Errorf("node kept events %v", evs)
	}
	// An admin gives A, which went through, a version of its own; the abort
	// does not clear it.
	if err := f.db.SetNodeProviderVersion(f.ctx, f.nodes["A"].ID, proxies.EngineXray, own); err != nil {
		t.Fatal(err)
	}
	if err := f.runner.Abort(f.ctx, ro.ID); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"A": own, "B": own, "C": ""} {
		if v := f.providerVersion(name); v != want {
			t.Errorf("node %s at %q after the abort, want %q", name, v, want)
		}
	}
}

// An instance that only the check chain of a node takes carries no traffic:
// its failure neither fails the step nor reverts the rollout. A node that only
// checks the provider is in the rollout, and its step is done.
func TestProviderIgnoresCheckOnlyInstances(t *testing.T) {
	f := newFixture(t, map[string][]string{"A": nil, "B": nil})
	req := f.providerRequest()
	f.mu.Lock()
	f.checks[f.nodes["A"].ID] = []string{proxies.EngineXray}
	f.provs[f.nodes["B"].ID] = nil
	f.checks[f.nodes["B"].ID] = []string{proxies.EngineXray}
	f.mu.Unlock()
	ro := f.startRollout(req)
	if got := strings.Join(stepsOf(f, ro.ID), " "); got != "A: B:" {
		t.Errorf("steps %s, want both nodes", got)
	}
	f.start()
	f.waitStatus(ro.ID, store.RolloutPaused, 1)
	if s := f.step(ro.ID, 0); s.Status != store.StepDone {
		t.Fatalf("the canary %s %q", s.Status, s.Error)
	}
	if err := f.runner.Continue(f.ctx, ro.ID); err != nil {
		t.Fatal(err)
	}
	f.waitStatus(ro.ID, store.RolloutCompleted, -1)
	if s := f.step(ro.ID, 1); s.Status != store.StepDone {
		t.Errorf("the node that only checks xray: %s %q", s.Status, s.Error)
	}
}

// trafficEgresses are the egresses that carry traffic on every node, each
// with its provider.
type trafficEgresses map[string]string

func (t trafficEgresses) NodeProviders(context.Context, string) ([]string, error) {
	return slices.Compact(slices.Sorted(maps.Values(t))), nil
}

func (t trafficEgresses) NodeTrafficEgresses(context.Context, string) (map[string]string, error) {
	return maps.Clone(t), nil
}

// twoEgresses runs xray in traffic on two egresses: w and s.
var twoEgresses = trafficEgresses{"w": proxies.EngineXray, "s": proxies.EngineXray}

// checkProviderStep runs Check of a step of an xray rollout on node A, which
// applied the generation of the step, with the egress reports given.
func checkProviderStep(t *testing.T, nodes ProviderNodes, reps ...proxies.EgressReport) (bool, error) {
	t.Helper()
	f := newFixture(t, map[string][]string{"A": nil})
	const gen = 3
	n, err := f.db.ModifyNode(f.ctx, f.nodes["A"].ID, func(n *store.Node) error {
		n.DesiredGeneration, n.AppliedGeneration = gen, gen
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.reports.setEgress(n.ID, reps)
	e := NewProviderVersions(EngineConfig{DB: f.db, Catalog: f.catalog, Reports: f.reports, Writer: f.writer, Now: f.clock.Now}, nodes, f.reports)
	r := &store.Rollout{Component: proxies.EngineXray, Channel: xrayChannel, FromVersion: xrayFrom, ToVersion: xrayTo}
	return e.Check(f.ctx, r, &store.RolloutStep{NodeID: n.ID, Generation: gen})
}

const noSubscription = "the subscription has not been fetched yet"

// An egress that had no serving instance and tried no binary (a subscription
// never fetched) neither fails nor holds the step.
func TestProviderStepSkipsAnEgressWithNoInstance(t *testing.T) {
	done, err := checkProviderStep(t, twoEgresses,
		proxies.EgressReport{EgressID: "w", Provider: proxies.EngineXray, Phase: phaseServing, Version: xrayTo, Generation: 5, ReportGeneration: 3},
		proxies.EgressReport{EgressID: "s", Provider: proxies.EngineXray, Phase: phaseFailed, Generation: 0, FailedVersion: "", Reason: noSubscription, ReportGeneration: 3})
	if !done || err != nil {
		t.Fatalf("Check = %v, %v; want done", done, err)
	}
}

func TestProviderStepDoneWhenEveryEgressHasNoInstance(t *testing.T) {
	done, err := checkProviderStep(t, trafficEgresses{"s": proxies.EngineXray},
		proxies.EgressReport{EgressID: "s", Provider: proxies.EngineXray, Phase: phaseFailed, Generation: 0, FailedVersion: "", Reason: noSubscription, ReportGeneration: 3})
	if !done || err != nil {
		t.Fatalf("Check = %v, %v; want done", done, err)
	}
}

// An egress with no serving instance whose failure is of another version than
// the target is not the target's doing: skipped too.
func TestProviderStepSkipsAnEgressWithNoInstanceThatFailedAnotherVersion(t *testing.T) {
	done, err := checkProviderStep(t, trafficEgresses{"s": proxies.EngineXray},
		proxies.EgressReport{EgressID: "s", Provider: proxies.EngineXray, Phase: phaseFailed, Generation: 0, FailedVersion: xrayFrom, Reason: "it broke", ReportGeneration: 3})
	if !done || err != nil {
		t.Fatalf("Check = %v, %v; want done", done, err)
	}
}

// An egress whose container was lost has no generation; a start of the target
// for it that failed still fails the step.
func TestProviderStepFailsOnALostEgressThatFailsTheTarget(t *testing.T) {
	done, err := checkProviderStep(t, twoEgresses,
		proxies.EgressReport{EgressID: "w", Provider: proxies.EngineXray, Phase: phaseServing, Version: xrayTo, Generation: 5, ReportGeneration: 3},
		proxies.EgressReport{EgressID: "s", Provider: proxies.EngineXray, Phase: phaseFailed, Generation: 0, FailedVersion: xrayTo, Reason: "the trial of the binary failed", ReportGeneration: 3})
	if done || err == nil || !strings.Contains(err.Error(), "egress s") {
		t.Fatalf("Check = %v, %v; want an error naming egress s", done, err)
	}
}

// A new version that broke an egress which served still fails the step.
func TestProviderStepStillFailsOnABrokenServingEgress(t *testing.T) {
	done, err := checkProviderStep(t, twoEgresses,
		proxies.EgressReport{EgressID: "w", Provider: proxies.EngineXray, Phase: phaseServing, Version: xrayFrom, Generation: 4, FailedVersion: xrayTo, Reason: "the trial of the binary failed", ReportGeneration: 3})
	if done || err == nil || !strings.Contains(err.Error(), "egress w") {
		t.Fatalf("Check = %v, %v; want an error naming egress w", done, err)
	}
}

func TestProviderStepStillWaitsOnAStartingEgress(t *testing.T) {
	done, err := checkProviderStep(t, twoEgresses,
		proxies.EgressReport{EgressID: "w", Provider: proxies.EngineXray, Phase: phaseServing, Version: xrayTo, Generation: 5, ReportGeneration: 3},
		proxies.EgressReport{EgressID: "s", Provider: proxies.EngineXray, Phase: "starting", ReportGeneration: 3})
	if done || err != nil {
		t.Fatalf("Check = %v, %v; want waiting", done, err)
	}
}

// A failed report that names a generation is not one of an egress with no
// instance: it fails the step.
func TestProviderStepStillFailsOnAFailedEgressWithAGeneration(t *testing.T) {
	done, err := checkProviderStep(t, twoEgresses,
		proxies.EgressReport{EgressID: "s", Provider: proxies.EngineXray, Phase: phaseFailed, Generation: 2, FailedVersion: xrayTo, Reason: "it broke", ReportGeneration: 3})
	if done || err == nil || !strings.Contains(err.Error(), "egress s") {
		t.Fatalf("Check = %v, %v; want an error naming egress s", done, err)
	}
}

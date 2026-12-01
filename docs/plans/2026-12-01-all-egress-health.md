# Health of every egress on a node — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every node keeps and checks every egress it can use, and the node's «Выходы» tab shows one row per egress with its health, where it is used, and which egress each chain goes through now.

**Architecture:** The panel adds a chain marked `check_only` (id `check`) to the state of a node whose agent reports the capability `egress-check-all`. The agent starts provider instances for that chain too, the edge checks it like any chain, and diagnostics never see it. `GetNodeEgressHealth` turns the node's report into rows by egress, and the UI draws them.

**Tech Stack:** Go 1.27 (node agent, edge, panel; ConnectRPC; protobuf via buf), React 19 + Mantine 8 + TanStack Query (web), Vitest.

**Spec:** `docs/design/2026-12-01-all-egress-health.md` (Russian; approved by the owner on 2026-12-01).

## Global Constraints

- Commits: author `urbnywrt <14278436+urbnywrt@users.noreply.github.com>`, no `Co-Authored-By` or any other trailer, never `--no-verify`.
- No server IP address or domain goes into code, tests, docs or commits.
- Never mention, in code, docs or commits, any feature for moving nodes from another panel.
- Go runs only in WSL: `bash scripts/wsl '<command>'` from the repo root (e.g. `bash scripts/wsl 'go test ./internal/node/...'`).
- Regenerate Go protobuf code with `bash scripts/wsl 'bash scripts/gen.sh'`, and the web's with `cd web && npm run gen`. The generated code is committed.
- The capability is exactly `egress-check-all`, the chain id is exactly `check`, and the proto field is `bool check_only = 4;` in `nodev1.EgressChain`.
- A node whose agent does not report `egress-check-all` gets exactly the state it got before this plan.
- The check chain carries no traffic, and it is invisible to diagnostics (egress.member, automatic runs after a failover, before/after comparison of a rollout).
- UI copy is in Russian and English (`web/src/i18n/ru.json`, `en.json`). The Russian copy is given verbatim in Task 4.

## Review Focus

1. **Old agent.** A node without `egress-check-all` gets a state byte-for-byte equal to today's: no `check` chain and no extra egresses. Pinned in Task 2.
2. **Kind the node cannot run.** For example, a Psiphon egress without a country on a node without `egress-psiphon-any`. It stays out of the check chain, so `checkCapabilities` never refuses a change of that node because of it. Pinned in Task 2.
3. **Egress whose parameters cannot be opened.** It is left out of the check chain. The state of the node still builds. Pinned in Task 2.
4. **An egress in a chain in use and in the check chain.** It is one edge member with one state. The UI shows one row, and the history one series. Pinned in Tasks 1, 3 and 4.
5. **Agent upgrade.** The node reconnects reporting `egress-check-all`, and the panel raises its generation once. A reconnect with the same capabilities raises nothing. Pinned in Task 2.

---

### Task 1: Node protocol and agent

**Files:**
- Modify: `proto/postern/node/v1/node.proto`:
  - `EgressChain`: add `bool check_only = 4;`, with a comment: "a chain the node only checks: no proxy uses it, the node keeps the instances of its egresses, and diagnostics leave it out";
  - `GetInfoResponse.capabilities` comment: add `"egress-check-all"` in sorted place.
- Regenerate: `gen/go/postern/node/v1/*.go`.
- Modify: `internal/node/agent/server.go` (`capabilities`: add `"egress-check-all", // EgressChain.check_only: the node keeps and checks the egresses of a chain no proxy uses (v1.0.2)` in sorted place) and `internal/node/agent/server_test.go` (expected list).
- Modify: `internal/node/state/validate.go` (in `chains`/`settings`/`proxies`) and its test file.
- Modify: `internal/node/reconcile/egress.go`: `neededEgresses`, plus the package comment at the top, which says instances serve only chains in use.
- Test: `internal/node/reconcile/egress_test.go`, `internal/node/reconcile/edgecfg_test.go`, `internal/node/diag/egress_test.go`.

**Interfaces:**
- Produces: `nodev1.EgressChain.GetCheckOnly() bool`, and the agent capability string `"egress-check-all"`.

- [ ] **Step 1: Write the failing tests**
  - `TestValidateRefusesACheckOnlyChainInUse` (state package):
    - chain `{Id:"check", CheckOnly:true, MemberEgressIds:[d]}` as `Settings.DefaultChainId` → an error whose text contains `for checks only`;
    - the same chain as a proxy's `EgressChainId` → the same error;
    - the same chain as a proxy's scope chain → the same error;
    - the same chain used by nothing → no error.
  - `TestNeededEgressesTakesACheckOnlyChain` (reconcile), on a state with no proxies:
    - default chain `default` = [direct `d`];
    - chain `check` (check_only) = [WARP `w`, PSIPHON `p`];
    - chain `idle` (not check_only, unused) = [XRAY_URI `x`];
    - expect `neededEgresses(st)` keys == {`w`, `p`}.
  - `TestEdgeConfigHasTheCheckOnlyChain` (reconcile, edgecfg): the same state → the edge config's `Chains` include id `check`, and its members include `d`'s edge member when `d` is a member of `check`.
  - `TestACheckOnlyChainKeepsTheProxyHash` (reconcile):
    - `planProxy(pr).hash` of an enabled proxy (a middle-proxy one too, since its NAT address comes from its chain) is the same for a state without the `check` chain and the same state with it;
    - model it on the existing tests of `planProxy` and `instanceHash`.
  - `TestMemberTargetsLeaveOutACheckOnlyChain` (diag), on a Desired with:
    - default chain `c1` = [direct `d`];
    - chain `check` (check_only) = [`d`, socks5 `s`];
    - expect `memberTargets(env)` == [`MemberTarget("c1","d")`].
- [ ] **Step 2: Run them to see them fail**
  - Run: `bash scripts/wsl 'go test ./internal/node/state/ ./internal/node/reconcile/ ./internal/node/diag/ -run "CheckOnly|LeaveOutACheckOnly|KeepsTheProxyHash"'`
  - Expected: compile failure (`CheckOnly` undefined) before the proto change, then assertion failures.
- [ ] **Step 3: Implement**
  - Add the proto field and regenerate.
  - Validator: a `check_only` chain that is the default chain, a proxy's chain or a scope chain is an error, `"chain %q is for checks only: no proxy and no node default can use it"`.
  - `neededEgresses`: also takes the members of every chain with `GetCheckOnly()`. `usedChains` stays as it is (it means chains that carry traffic).
  - The edge config already takes every chain. Diag's `usedChains` already leaves the chain out. Only the tests pin both.
  - Add the capability.
- [ ] **Step 4: Run the package tests**
  - Run: `bash scripts/wsl 'go test ./internal/node/... ./internal/edge/...'`
  - Expected: PASS.
- [ ] **Step 5: Commit** — `feat(node): keep and check the egresses of a chain marked check_only`

### Task 2: The check chain in the desired state of a node

**Files:**
- Modify: `internal/panel/proxies/statebuilder.go`: `CheckChainID = "check"` beside `ImplicitChainID`.
- Modify: `internal/panel/proxies/egress.go`:
  - `CapEgressCheckAll`;
  - split `features` into a per-egress `egressFeatures(e *nodev1.Egress) map[string]string`, which `features` loops over;
  - `CheckCoverage`;
  - `addEgresses` adds the check chain.
- Modify: `internal/panel/nodes/connmgr.go`: `takeInfo` and its callers, `connected` and `storeInfo`.
- Test: `internal/panel/proxies/egress_test.go`, `internal/panel/nodes/connmgr_test.go`.

**Interfaces:**
- Consumes: `nodev1.EgressChain.CheckOnly` (Task 1).
- Produces (package `proxies`):
  ```go
  const CheckChainID = "check"
  const CapEgressCheckAll = "egress-check-all"
  const (
      CoverageChecked     = "checked"       // the node checks the egress
      CoverageAgentTooOld = "agent_too_old" // the node lacks CapEgressCheckAll
      CoverageUnsupported = "unsupported"   // the node lacks a capability the egress needs
      CoverageUnusable    = "unusable"      // the egress's parameters cannot be opened
  )
  // CheckCoverage says whether node n checks egress e in its check chain.
  // The caller has made sure that n can use e. paramsErr is the error of
  // opening e's parameters.
  func CheckCoverage(n *store.Node, e *store.Egress, paramsJSON string, paramsErr error) string
  ```
  - Order of the verdicts: `agent_too_old`, then `unusable`, then `unsupported` (an unknown kind counts too), else `checked`.

- [ ] **Step 1: Write the failing tests**
  - `TestStateHasNoCheckChainWithoutTheCapability`:
    - the node has every egress capability but not `egress-check-all`, and no default chain;
    - global egresses WARP `w` and PSIPHON `p` (country `PL`);
    - expect: `st.Chains` is exactly [`default`] and `st.Egresses` exactly [`direct`], as today.
  - `TestStateChecksEveryEgressTheNodeCanUse`:
    - the node has `egress-check-all`, `egress-warp`, `egress-psiphon-core` and `egress-psiphon-any`;
    - egresses: `w` (global WARP), `p` (global PSIPHON, country ""), `o` (SOCKS5 of this node), `x` (SOCKS5 of another node);
    - default chain `C` = [`w`];
    - expect:
      - a chain `check` with `CheckOnly` true and members = the sorted ids of {`w`, `p`, `o`};
      - `x` nowhere in the state;
      - each of `w`, `p`, `o` once in `st.Egresses`;
      - `C` unchanged;
      - `checkCapabilities(n, nil, st)` == nil.
  - `TestCheckChainLeavesOutWhatTheNodeCannotRun`:
    - the node has `egress-check-all` and `egress-psiphon-core`, but not `egress-psiphon-any`;
    - egresses: `p0` (PSIPHON, country ""), `p1` (PSIPHON, country `PL`), `bad` (an egress whose sealed params cannot be opened);
    - expect the check chain members == [`p1`] and the state builds without error.
  - `TestNoCheckChainWithoutEgresses`: the node has `egress-check-all`, the panel has no egresses → no chain `check`.
  - `TestCheckCoverage`: a table with one row per verdict and the order above. One row: a node without `egress-check-all` and an unopenable egress → `agent_too_old`.
  - `TestTakeInfoRestatesWhenTheCheckCapabilityChanges` (nodes): stored caps `[a]` →
    - info `[a, egress-check-all]`: restate true;
    - the same again: false;
    - info `[a, egress-check-all, zzz]`: false;
    - info `[a]`: true;
    - a change of the panel's address still restates, as today.
  - A test that `connected` raises `DesiredGeneration` by one when the node comes back reporting `egress-check-all` for the first time. Model it on the existing panel-address test of `panelMoved`.
- [ ] **Step 2: Run them to see them fail**
  - Run: `bash scripts/wsl 'go test ./internal/panel/proxies/ ./internal/panel/nodes/ -run "CheckChain|CheckCoverage|NoCheckChain|ChecksEvery|Restates|egress-check-all"'`
  - Expected: FAIL (undefined names).
- [ ] **Step 3: Implement**
  - `addEgresses`: after the chains in use, when `n` has `CapEgressCheckAll`, for every egress usable by the node (`usableBy`) in id order whose `CheckCoverage` is `checked`:
    - add it to the members of the `check` chain;
    - add it to `st.Egresses` unless it is already there, built as today: kind, `paramsOf`, `RefreshNonce`.
  - Append `&nodev1.EgressChain{Id: CheckChainID, MemberEgressIds: members, CheckOnly: true}` only when there are members.
  - Unlike a chain in use, an unopenable egress here is skipped, not an error.
  - `takeInfo`: return `(changed, restate bool)`, where restate = the panel's address moved, or `egress-check-all` appeared in or vanished from the capabilities.
  - Rename `panelMoved` to `restate`, and its log line to say what moved: the panel's address, or the capability.
- [ ] **Step 4: Run the package tests**
  - Run: `bash scripts/wsl 'go test ./internal/panel/...'`
  - Expected: PASS.
- [ ] **Step 5: Commit** — `feat(panel): give a node a chain that checks every egress it can use`

### Task 3: The panel's answer by egress

**Files:**
- Modify: `proto/postern/panel/v1/egress.proto`: replace the response's `members` (see below), and update the rpc comment.
- Regenerate: `gen/go/postern/panel/v1/*.go`, and `web/src/gen/postern/panel/v1/egress_pb.ts` (`cd web && npm run gen`).
- Create: `internal/panel/egress/nodehealth.go` and `internal/panel/egress/nodehealth_test.go`.
- Modify: `internal/panel/egress/service.go`, `GetNodeEgressHealth`. Update `TestGetNodeEgressHealth` and `TestNodeEgressHealthSaysWhatIsStale` in `service_test.go`.

**Interfaces:**
- Consumes: `proxies.CheckCoverage`, `proxies.Coverage*`, `proxies.CheckChainID`, `proxies.ImplicitChainID`, `proxies.ImplicitEgressID`, `proxies.OpenEgressParams`, and `(*proxies.Ingestor).EgressReports(nodeID) []proxies.EgressReport`.
- Produces: the proto below. Task 4 reads it as `GetNodeEgressHealthResponse.egresses` and `.chains`.
  ```proto
  message GetNodeEgressHealthResponse {
    reserved 1;
    reserved "members";
    int64 reported_unix = 2;
    string node_status = 3;
    bool stale = 4;
    // egresses: every egress the node can use, plus the implicit direct
    // egress of a node without a default chain, in the order to show.
    repeated NodeEgress egresses = 5;
    // chains: the chains the node uses, its default (or the implicit one) first,
    // then the others by name.
    repeated NodeChainUse chains = 6;
  }
  message NodeEgress {
    string egress_id = 1;        // "direct" for the implicit egress
    string egress_name = 2;
    string egress_kind = 3;
    string coverage = 4;         // checked | agent_too_old | unsupported | unusable
    string instance_phase = 5;   // the provider instance's phase while it does not serve ("starting", "failed", ...); "" otherwise
    string instance_reason = 6;
    repeated EgressUse uses = 7; // the chains the node uses that list it
    repeated EgressMemberState members = 8; // one per member, as reported; empty when not reported
  }
  message EgressUse {
    string chain_id = 1;
    string chain_name = 2;
    uint32 position = 3; // 1-based
  }
  message EgressMemberState {
    string member = 1;   // "" for an egress of one member, else its key (as today)
    string status = 2;   // up | down | unknown
    uint32 latency_ms = 3;
    string exit_ip = 4;
    int64 checked_unix = 5;
    bool stale = 6;
  }
  message NodeChainUse {
    string chain_id = 1;            // "default" for the implicit chain
    string chain_name = 2;          // "" for the implicit chain
    bool node_default = 3;
    repeated string proxy_names = 4; // sorted: "name" for its own or the default chain, "name (scope)" for a scope chain
    string active_egress_id = 5;     // "" when no member is usable
    string active_member = 6;
  }
  ```
  - Delete the old `EgressMemberHealth` message of the panel API.
  - In `nodehealth.go`:
  ```go
  type nodeHealthInput struct {
      node      *store.Node
      proxies   []*store.Proxy
      chains    map[string]*store.EgressChain
      egresses  []*store.Egress                  // every egress of the panel
      params    func(*store.Egress) (string, error)
      members   []*nodev1.EgressMemberHealth     // as the node reported; nil when not reported
      instances []proxies.EgressReport
      now       time.Time
      limit     time.Duration                    // staleAfter of the node
      stale     bool                             // the whole report is stale
  }
  func nodeHealth(in nodeHealthInput) ([]*panelv1.NodeEgress, []*panelv1.NodeChainUse)
  ```

The rules of `nodeHealth`:

- **Chains in use** are:
  - the node's default chain, or the implicit `default` = [`direct`] when it has none;
  - the own chain and the scope chains of every proxy of the node, paused ones included.
- **Rows** are made of:
  - every egress with `NodeID == ""` or `NodeID == node.ID`;
  - plus the implicit `direct` when the node has no default chain.
- **Row order:**
  - the implicit direct first;
  - then the default chain's members in order;
  - then the other chains in use by name, each in its order;
  - then the rest by name, then id.
- **`members` of a row:** the reported members of the egress, grouped by member key across chains, keeping the one with the latest `checked_unix`. Staleness is as today.
- **`coverage`:**
  - `checked` when a chain in use lists the egress;
  - otherwise `CheckCoverage(node, e, params(e))`;
  - `checked` for the implicit direct.
- **`instance_phase` and `instance_reason`:** from the `EgressReport` of the egress when its phase is not `serving`.
- **The active egress of a chain:** walk its member egresses in order and their members reported under that chain id in order. The first whose status is not `down` is active.
- **When the node has not reported:** the rows and chains still come back, with empty `members` and `stale` true.

- [ ] **Step 1: Write the failing tests** (in `nodehealth_test.go`, unless said otherwise)
  - `TestNodeHealthOneRowPerEgress`:
    - setup:
      - the node has every capability;
      - default chain `Main` = [direct `d`, WARP `w`];
      - global PSIPHON `p` is in no chain;
      - reported: (`Main`,`d`,up), (`Main`,`w/warp`,unknown), (`check`,`d`,up), (`check`,`w/warp`,unknown), (`check`,`p/psiphon`,down);
    - expect:
      - rows `d`, `w`, `p` in that order;
      - `d.uses` == [{`Main`,"Main",1}] and `w.uses` == [{`Main`,"Main",2}];
      - `p.uses` is empty, `p.coverage` == `checked`, and `p.members[0].status` == `down`;
      - `d` has exactly one member.
  - `TestNodeHealthActiveEgress`:
    - `Main` = [`d`, `w`]: `d` down and `w` up → `chains[0].active_egress_id` == `w`, `active_member` == `warp`;
    - both down → `""`.
  - `TestNodeHealthWithoutTheCheckCapability`: as the first test, but the node lacks `egress-check-all` and nothing is reported under `check` → `p.coverage` == `agent_too_old` and `p.members` is empty.
  - `TestNodeHealthUnsupported`: the node has `egress-check-all` but not `egress-psiphon-any`, and `p` has country "" → `unsupported`.
  - `TestNodeHealthImplicitDirect`:
    - setup: no default chain; reported (`default`,`direct`,up);
    - expect:
      - the first row is `egress_id` `direct`, `egress_kind` `direct`, `uses` [{`default`,"",1}];
      - `chains[0]` is `chain_id` `default` with `node_default` true.
  - `TestNodeHealthInstanceNotServing`: the report of `p` has phase `failed` and reason `no server in PL` → the row carries both.
  - `TestNodeHealthLeavesOutAnotherNodesEgress`.
  - `TestNodeHealthProxyNames`:
    - proxy `a` has no own chain;
    - proxy `b` has own chain `Ps` and scope `me` → `Main`;
    - expect `Main.proxy_names` == [`a`, `b (me)`] and `Ps.proxy_names` == [`b`].
  - In `service_test.go`: `GetNodeEgressHealth` of a node that has not reported returns its rows with empty members and `stale` true.
- [ ] **Step 2: Run them to see them fail**
  - Run: `bash scripts/wsl 'go test ./internal/panel/egress/ -run "NodeHealth|GetNodeEgressHealth|SaysWhatIsStale"'`
  - Expected: FAIL.
- [ ] **Step 3: Implement**
  - Implement the proto change and `nodeHealth` as above.
  - In `GetNodeEgressHealth`, load the node, its proxies, the chains and the egresses; open the params with `proxies.OpenEgressParams(s.key, e)`; take `s.ingestor.EgressHealth` and `s.ingestor.EgressReports`; and call `nodeHealth`.
  - Keep the `stale` and `limit` logic.
- [ ] **Step 4: Run the panel tests**
  - Run: `bash scripts/wsl 'go test ./internal/panel/...'` and `cd web && npx tsc --noEmit`.
  - Expected: Go PASS. tsc fails only in `EgressHealth.tsx`, the fakes and their tests, which Task 4 changes.
- [ ] **Step 5: Commit** — `feat(panel): report the health of a node by egress, with where each is used`

### Task 4: The «Состояние выходов» table and the history

**Files:**
- Modify:
  - `web/src/components/EgressHealth.tsx` and `EgressHealth.test.tsx`;
  - `web/src/components/EgressHistory.tsx` and its test, if it has one;
  - `web/src/i18n/ru.json` and `en.json` (`egressHealth.*`);
  - the fixtures `web/src/test/fakeEgress.ts` and `web/src/test/fakePanel.ts`;
  - `web/src/pages/NodeDetail.tabs.test.tsx`, where it asserts on the old fields;
  - any e2e spec under `test/` that reads the old table (grep `egressHealth`, `Состояние выходов`).
- Modify: the docs that describe the egress health or the agent's capabilities (grep `docs/`, `README*.md`). State that every egress is checked on every node with an agent of v1.0.2 or newer, and what that costs (an instance per egress).

**Interfaces:**
- Consumes: `GetNodeEgressHealthResponse.egresses` / `.chains` (Task 3), and the coverage values `checked`, `agent_too_old`, `unsupported`, `unusable`.

The UI:

- **Line per chain** (`chains`), above the table. ru first, en after:
  - default chain: `Цепочка по умолчанию «{{chain}}»: сейчас через {{egress}}` / `Default chain “{{chain}}”: now through {{egress}}`;
  - when there is a fallback, append `, если он упадёт — {{next}}` / `, then {{next}} if it fails`. The fallback is the next egress in that chain's order (from `uses.position`) after the active one whose members are not all down;
  - other chains: `«{{chain}}» ({{proxies}}): сейчас через {{egress}}` / `“{{chain}}” ({{proxies}}): now through {{egress}}`;
  - no active egress: `«{{chain}}»: ни один выход не работает` / `“{{chain}}”: no egress works`;
  - the implicit chain: `Цепочка не выбрана — нода выходит напрямую` / `No chain set: the node goes out directly`.
- **Table columns:** `Выход | Статус | Задержка | Внешний IP | Проверен | Где используется` / `Egress | Status | Latency | Exit IP | Checked | Used in`.
- **Egress cell:**
  - the name; the implicit one is `Напрямую (без цепочки)` / `Direct (no chain)`;
  - the experimental badge as today;
  - a subscription's servers as nested rows with their key, as today.
- **Status cell:**
  - a badge by member status, as today;
  - with no members and `instance_phase` `starting`: `Запускается` / `Starting`;
  - `failed`: `Ошибка` / `Failed`, with the reason dimmed under it;
  - coverage `checked` with no members and no phase: `ещё не проверен` / `not checked yet`;
  - `agent_too_old`: `не проверяется — обновите агент` / `not checked: update the agent`;
  - `unsupported`: `нода не умеет этот выход — обновите агент` / `the node cannot run this egress: update the agent`;
  - `unusable`: `параметры выхода не читаются` / `the egress's parameters cannot be read`.
- **Used-in cell:**
  - `{{chain}} · {{n}}-й` / `{{chain}} · #{{n}}`, joined by `, `;
  - none and coverage `checked`: `— только проверка` / `— checks only`;
  - otherwise `—`.
- **Stale handling:** the stale badge, notice and dimming are as today.
- **History:**
  - members of chain id `check` are titled `только проверка / {{member}}` / `checks only / {{member}}`;
  - a `check` member whose `memberKey` also appears under another chain is left out.

- [ ] **Step 1: Write the failing tests** (Vitest, Testing Library)
  - `EgressHealth.test.tsx` cases:
    1. The fixture of Task 3's first test renders three rows in order DIRECT, WARP, Psiphon. Their used-in cells read `Main · 1-й`, `Main · 2-й`, `— только проверка`. The line reads `Цепочка по умолчанию «Main»: сейчас через DIRECT, если он упадёт — WARP`.
    2. The implicit chain shows `Цепочка не выбрана — нода выходит напрямую` and the row `Напрямую (без цепочки)`.
    3. `agent_too_old`, `unsupported`, `unusable` and `failed` + reason each show their text.
    4. A subscription with two servers shows them as nested rows.
  - History test: a `check` member duplicating a `Main` member is not rendered twice. A `check`-only member is titled `только проверка / …`.
- [ ] **Step 2: Run to see them fail**
  - Run: `cd web && npx vitest run src/components/EgressHealth.test.tsx src/components/EgressHistory`
  - Expected: FAIL.
- [ ] **Step 3: Implement** the UI as specified. Update the fixtures and docs.
- [ ] **Step 4: Run the whole web suite and the checks**
  - Run: `cd web && npx tsc --noEmit && npx vitest run && npm run lint`
  - Expected: all PASS.
  - If linux-only flakes appear, reproduce them in docker `node:24`, as before.
- [ ] **Step 5: Commit** — `feat(web): show every egress of a node, where it is used and what each chain goes through`

### Task 5: Whole-branch check

**Files:** none new, unless something fails.

- [ ] **Step 1:** Run `bash scripts/wsl 'go vet ./... && go test ./...'` and `bash scripts/wsl 'bash scripts/race.sh'` (or the race command the repo documents).
  - Expected: PASS.
- [ ] **Step 2:** Run `cd web && npx tsc --noEmit && npx vitest run && npm run lint && npm run build`.
  - Expected: PASS.
- [ ] **Step 3:** Mark the design doc «Статус: реализовано», and commit `docs: the design of the health of every egress is done`.

## After the plan

Merge into `dev`, then release `v1.0.2` by the usual release flow. Update the panel and the nodes; that is the owner's step in the UI. Then measure the memory and CPU of the agent and the provider instances on a node before and after.

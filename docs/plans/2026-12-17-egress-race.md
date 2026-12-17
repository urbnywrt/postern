# Egress race and per-datacenter checks — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new connection through a chain stops waiting for the health checks: it goes to the next member when the first does not answer in time or ends without a byte, the first member to answer wins, members that cannot reach a datacenter get no connections to it, and a member that went down lately yields to stable ones.

**Architecture:** All in `internal/edge/egress`. Task 1: the health round checks every datacenter of `dc_addrs` through a member at once and keeps a per-datacenter state; the member's latency is the lowest; the member remembers when it last went down. Task 2: `Router.Dial` orders the candidates (eligible for the target's datacenter, settled before unsettled, then chain order) and returns a `*raceConn` that dials the first candidate, adds the next ones staggered, replays the client's first bytes to each, commits to the first that sends a byte, and closes the rest.

**Tech Stack:** Go 1.27.

**Spec:** `docs/design/2026-12-17-egress-race.md` (Russian; the owner asked for the fix and its release on 2026-12-17).

## Global Constraints

- Commits: author `urbnywrt <14278436+urbnywrt@users.noreply.github.com>`, no `Co-Authored-By` or any other trailer, never `--no-verify`.
- No server IP address or domain goes into code, tests, docs or commits. Tests use loopback and documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), except the Telegram datacenter addresses that `health.go` already has.
- Go runs only in WSL: `bash scripts/wsl '<command>'` from the repo root. WSL has no C compiler, so `-race` cannot run locally; CI runs it. Write code that is race-free by construction (state under one mutex, or atomics), and say in the report what you could not run.
- Free ports in tests come from `internal/porttest` (`porttest.Free`), never from a closed `:0` listener.
- Comments and docs follow the repo's plain style: short sentences, what and why, no marketing.
- Exact values (from the spec): a datacenter is unreachable for a member after **2** failed rounds in a row and reachable again after **1** success; "unsettled" lasts **15 min** after the member went down; at most **3** racers at once; the stagger before the next racer is **2 × the racer's latency to the target, clamped to [500 ms, 2 s], 1 s when no latency is known**; replay at most **64 KiB** of client data; with no answer **15 s** after the first client data, keep the first live racer in candidate order and close the others.

## Review Focus

1. **A member that acknowledges and never answers** (Xray whose way out is dead). New connections must reach a working member within the stagger, not after 60–90 s. Pinned in Task 2.
2. **The engine's first bytes.** The member that wins must have received every byte the engine wrote before the win, in order, exactly once, and nothing the engine wrote after the win may go to a loser. Pinned in Task 2.
3. **Half-close and close.** An engine that writes its request and half-closes still gets the answer; closing the race closes every racer and its pending dials, with no goroutine left. Pinned in Task 2.
4. **A target outside the datacenters' /24s** (a middle proxy on another network, an HTTPS fetch by name): no member is filtered for it; only down and unsettled ordering apply. Pinned in Tasks 1 and 2.
5. **Every member filtered for the target's datacenter.** They are still tried, last, rather than failing the dial. Pinned in Task 2.

---

### Task 1: Per-datacenter checks

**Files:**
- Modify: `internal/edge/egress/health.go` (`probeMember` checks every `dcAddrs` entry concurrently within the member's budget of 2 × timeout; `probeResult` gains per-datacenter results), `internal/edge/egress/router.go` (`member` state and `record`), their tests (`health_test.go`, `router_test.go` or a new `dcstate_test.go`).

**Interfaces:**
- Produces, in package `egress`, for Task 2:
  - `func (m *member) reachable(target netip.Addr) bool`: false only when at least one datacenter of the check config is an IP address in the same IPv4 /24 as `target`, and every such datacenter has failed in the last 2 rounds in a row for `m`. A datacenter never checked counts as reachable. Not an IPv4 address: true.
  - `func (m *member) latencyTo(target netip.Addr) time.Duration`: the lowest last latency among the datacenters in `target`'s /24 that answered in the last round; when none is in that /24 or none answered, the member's latency (below); 0 when nothing is known.
  - `func (m *member) unsettled(now time.Time) bool`: the member went to down at most 15 min before `now`.
  - `member.latency` (and so `MemberHealth.latency_ms`) is now the lowest latency among the datacenters that answered in the round.
- Status keeps its meaning: a round succeeds when at least one datacenter answers; `record`'s hysteresis is unchanged.

- [ ] **Step 1: Write the failing tests** (fake dialers as the existing health tests use; names are binding, bodies are yours):
  - `TestProbeChecksEveryDatacenterAtOnce`: 3 datacenters, each answers after 300 ms; the round takes well under 900 ms and all three are recorded as answered.
  - `TestLatencyIsTheLowestOfTheDatacenters`: datacenters answering in 300, 40 and 120 ms → `report().LatencyMs` is 40 (±10).
  - `TestDatacenterUnreachableAfterTwoRounds`: DC_A (in 149.154.167.0/24) fails, DC_B (149.154.175.0/24) answers. After round 1 `reachable(149.154.167.99)` is true; after round 2 false; `reachable(149.154.175.7)` true throughout; after one round where DC_A answers, true again.
  - `TestReachableNeedsEveryDatacenterOfTheSubnet`: two datacenters in one /24, one fails twice → still reachable; both fail twice → not.
  - `TestReachableForAnotherNetwork`: an address in 203.0.113.0/24 and an IPv6 address are always reachable.
  - `TestLatencyToTheTargetsDatacenter`: DC in /24 X answers in 200 ms, DC in /24 Y in 30 ms → `latencyTo(addr in X)` = 200 (±10), `latencyTo(addr in 198.51.100.0/24)` = 30 (±10).
  - `TestUnsettledFor15Minutes`: with the fake clock, a member that goes down at t is unsettled at t+14m59s and not at t+15m01s; a member that never went down is not.
  - Keep every existing health test passing; adjust only those that pinned the old sequential "first answer settles it" behaviour, and say which in the report.
- [ ] **Step 2: Run them and see them fail**: `bash scripts/wsl 'go test ./internal/edge/egress/ -run "TestProbeChecks|TestLatency|TestDatacenter|TestReachable|TestUnsettled" -count=1'`.
- [ ] **Step 3: Implement.** Per-datacenter state lives on `member` under `m.mu` (keyed by the datacenter string as configured); `record` updates it from the round's results and sets the time of the last transition to down. Datacenter strings that are not IP addresses take part in the check but never in `reachable`/`latencyTo`. A config change that removes a datacenter drops its state.
- [ ] **Step 4: Run the package**: `bash scripts/wsl 'gofmt -l internal/edge && go vet ./internal/edge/... && go test ./internal/edge/... -count=1'` → all pass.
- [ ] **Step 5: Commit** `feat(egress): check every datacenter through a member, and keep what each answered`.

### Task 2: The race

**Files:**
- Create: `internal/edge/egress/race.go` (the `raceConn` and its candidate order), `internal/edge/egress/race_test.go`.
- Modify: `internal/edge/egress/router.go` (`Dial` returns the race; its doc comment), `internal/edge/egress/socksports.go` only if its debug log needs the winner, `docs/design/2026-10-04-postern-design.md` §5.6 (the selection is the race now; keep the rest), and the egress section of the node README if it describes "first member that is up" (`grep -n "first" deploy/node/README.md` to find it).

**Interfaces:**
- Consumes Task 1: `reachable`, `latencyTo`, `unsettled`.
- `Router.Dial(ctx, chainID, addr string) (net.Conn, string, error)` keeps its signature and its errors (`ErrUnknownChain`, `ErrNoMembers`, `ErrNoUsableMember` when every member is down, `*DialError` when every candidate failed to connect, `ErrDestinationNotAllowed` stops at once, ctx errors). The string is the key of the member whose dial succeeded first.
- Candidates: the chain's members that are not down, in chain order, stably sorted so that members `reachable(target)` come before those that are not, and within each, settled before unsettled. A target given by name is reachable for every member.
- The returned `net.Conn` is a `*raceConn` when more than one candidate exists, otherwise the plain (watched) connection as today. `*raceConn` implements `net.Conn` and `CloseWrite() error`; `LocalAddr`/`RemoteAddr` are those of the first connected racer until a win, the winner's after; deadlines apply to every live racer.
- Behaviour, binding:
  - Dial starts candidate 1, and adds the next candidate when the stagger of the last added one passes without a connection (before the dial returns) or without a byte back (after), or at once when every added racer has failed or ended without a byte. At most 3 racers live at once. Dial returns when the first racer connects; when all candidates fail to connect it returns the `*DialError` as today. Each racer's dial has the check timeout (`DefaultDialTimeout` unless configured) and goes through `r.watch`, so early ends still ask for passive rounds.
  - Every byte the engine writes before the win is written to every live racer and kept (up to 64 KiB) to replay, in order, to a racer added later; past 64 KiB no racer is added. A racer that fails a write is dropped.
  - The first racer to return a byte wins: its bytes are what `Read` returns, every other racer and pending dial is closed, and later writes go to the winner only.
  - With no byte back 15 s after the engine's first write, the first live racer in candidate order is kept and the others closed (no more racers).
  - `CloseWrite` before the win half-closes every live racer and every racer added later after its replay; after the win, the winner. `Close` closes all, cancels pending dials, and returns; no goroutine of the race outlives `Close` plus the end of its dials.
  - When every racer has ended without a byte and no candidate is left, `Read` returns the last error (or `io.EOF`).
  - Log at Debug when a race is won by a member other than the first candidate (`"egress: race won"`, chain, target, winner, first), never at Info per connection.

- [ ] **Step 1: Write the failing tests** in `race_test.go` with real loopback TCP (porttest ports) and the package's fake dialers / SOCKS helpers; names binding:
  - `TestRaceFirstMemberAnswers`: one healthy member first → it wins, the second is never dialed.
  - `TestRaceSilentFirstMemberLosesAfterStagger`: member 1 accepts and never answers, member 2 echoes → the engine's request is answered through member 2 within 3 s; member 1's connection is closed after the win.
  - `TestRaceEarlyEndMovesOnAtOnce`: member 1 accepts, reads, closes without a byte → member 2 is added at once (well before the stagger) and answers.
  - `TestRaceReplaysEveryByteOnce`: the engine writes 3 chunks before any answer; member 2, added later, receives exactly their concatenation, in order, once; bytes written after the win reach only the winner.
  - `TestRaceReplayLimit`: more than 64 KiB written before any answer → no racer is added after that.
  - `TestRaceHalfCloseBeforeWin`: the engine writes and half-closes before the answer; a racer added later gets the bytes then EOF; the answer still reaches the engine.
  - `TestRaceKeepsFirstLiveAfter15s` (fake or shortened clock through a package variable): nobody answers → after 15 s the first racer in order is kept, the others closed.
  - `TestRaceCloseLeavesNoGoroutines`: close in the middle of a race with a pending dial → the package's goroutine check passes.
  - `TestDialOrderSkipsUnreachableAndUnsettled`: chain [A, B, C]: A unreachable for the target's datacenter, B unsettled, C fine → candidate order C, B, A; for a target on another network the order is A, C, B (A is reachable there, and B is unsettled, so last).
  - `TestDialTriesFilteredMembersLast`: every member unreachable for the target → they are tried in chain order and the dial works through the first that connects.
  - `TestDialAllDownIsErrNoUsableMember` and the existing Dial tests keep passing.
- [ ] **Step 2: Run them and see them fail**: `bash scripts/wsl 'go test ./internal/edge/egress/ -run "TestRace|TestDialOrder|TestDialTries" -count=1'`.
- [ ] **Step 3: Implement** `race.go` and the `Dial` change. One mutex guards the race state; no lock is held across a network call. Use the router's clock where timing is tested.
- [ ] **Step 4: Run the edge packages and the users of the router**: `bash scripts/wsl 'gofmt -l internal cmd && go vet ./... && go test ./internal/edge/... ./internal/node/... ./cmd/node/ -count=1'` → all pass.
- [ ] **Step 5: Commit** `feat(egress): a connection races the members of its chain, and the first to answer wins`, and the docs in the same or a separate `docs:` commit.

# Subscription User-Agent and provider rollouts past a dead egress — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The agent fetches a subscription as `postern-node/<version>` or as the User-Agent the egress sets, and a provider rollout no longer fails on an egress that had no working instance anyway.

**Architecture:** A new optional `user_agent` in the `params_json` of an xray-subscription egress, read by `state.ParseSubscriptionParams`. The agent passes it, or its default, to the fetch, and remembers what it fetched with; another value is fetched at once. The panel carries it as `EgressParams.user_agent`, and the web form has a field for it. `rollout.ProviderVersions.Check` skips an instance reported `failed` with no serving generation.

**Tech Stack:** Go 1.27 (node agent, panel; ConnectRPC; protobuf via buf), React 19 + Mantine 8 (web), Vitest.

**Spec:** `docs/design/2026-12-01-subscription-user-agent.md` (Russian; approved by the owner on 2026-12-01).

## Global Constraints

- Commits: author `urbnywrt <14278436+urbnywrt@users.noreply.github.com>`, no `Co-Authored-By` or any other trailer, never `--no-verify`.
- No server IP address or domain goes into code, tests, docs or commits; tests use documentation names (`sub.example.com`).
- Never mention, in code, docs or commits, any feature for moving nodes from another panel.
- Go runs only in WSL: `bash scripts/wsl '<command>'` from the repo root.
- Regenerate Go protobuf code with `bash scripts/wsl 'bash scripts/gen.sh'`, and the web's with `cd web && npm run gen`. The generated code is committed.
- The JSON field is exactly `user_agent`, written with `omitempty`: an egress without one has `params_json` byte-for-byte as before.
- A User-Agent is valid when, after trimming spaces, it has at most 256 bytes and only bytes 0x20–0x7E. Empty means the default.
- The default User-Agent of a subscription fetch is exactly `"postern-node/" + cmp.Or(version, "dev")`, the one `download.go` sends.
- The fetches from Telegram keep `User-Agent: Mozilla/5.0`: the middle-proxy list (`meaddrs.go`) and getProxySecret (`gate.go`).
- UI copy is in Russian and English (`web/src/i18n/ru.json`, `en.json`). The Russian copy is given verbatim in Task 2.

## Review Focus

1. **Egress without a User-Agent.** Its `params_json` and the node state stay exactly as today, so no node sees a change. Pinned in Tasks 1 and 2.
2. **A new User-Agent whose fetch fails.** The servers fetched before stay, and the egress keeps serving. Pinned in Task 1.
3. **The agent upgrade.** A subscription fetched before the upgrade has no recorded User-Agent, and it is fetched once again with `postern-node/<version>`. A failure keeps its servers. Pinned in Task 1.
4. **A User-Agent change with the same servers.** It does not restart the provider instance: the instance hash takes the rendered members, not the params. Pinned in Task 1. Like every egress edit, it still runs the before and after diagnostics hooks on the nodes that use the egress, and that is wanted.
5. **New version breaks an egress that served.** The old generation keeps serving and reports `failed_version` = target, and the step fails as before. Pinned in Task 3.

---

### Task 1: Agent — User-Agent of a subscription fetch

**Files:**
- Modify: `internal/node/state/egressparams.go` (`SubscriptionParams.UserAgent string`; parse and check `user_agent`; doc comments), `internal/node/state/egressparams_test.go`.
- Modify: `internal/node/state/runtime.go`: `EgressRecord.SubscriptionUserAgent string`, JSON `subscription_user_agent,omitempty`, documented with the other subscription fields.
- Modify: `internal/node/reconcile/subscriptions.go`:
  - `subKey` gets `ua string`;
  - `refreshLists` builds the key with the effective User-Agent;
  - `refreshSubscription` treats a recorded User-Agent different from the effective one as due, like another nonce, and records it on success;
  - `fetch`/`get` take the User-Agent as a parameter;
  - the constant `fetchUserAgent` becomes `telegramUserAgent = "Mozilla/5.0"`, used by `meaddrs.go` and `gate.go`.
- Modify: `internal/node/reconcile/meaddrs.go`, `internal/node/reconcile/gate.go` (pass or use `telegramUserAgent`).
- Modify: `internal/node/reconcile/egress.go:751` (copy `SubscriptionUserAgent` where the other subscription fields are copied).
- Test: `internal/node/reconcile/subscriptions_test.go`.

**Interfaces:**
- Produces: `state.SubscriptionParams{URL string; Select Select; UserAgent string}`, and `(r *Reconciler) subscriptionUserAgent(p state.SubscriptionParams) string`, which returns `p.UserAgent`, else `"postern-node/" + cmp.Or(r.Version, "dev")`.

- [ ] **Step 1: Write the failing tests**
  - `TestParseSubscriptionParamsUserAgent` (state):
    - `{"url":"https://sub.example.com/s","user_agent":"  v2rayA/2.2  "}` → `UserAgent == "v2rayA/2.2"`;
    - no `user_agent` → `""`;
    - 257 bytes of `a` → error containing `user_agent`;
    - `"bad\tua"` and `"ünicode"` → errors containing `user_agent`;
    - exactly 256 bytes → no error.
  - `TestSubscriptionUserAgentDefault` (reconcile): the fake subscription server sees `postern-node/v0.5.0` when the Reconciler `Version` is `v0.5.0` and the params have none. Extend the existing User-Agent assertion near `subscriptions_test.go:141`, which wants `Mozilla/5.0` today.
  - `TestSubscriptionUserAgentFromParams`: params with `user_agent: "v2rayA/2.2"` → the server sees `v2rayA/2.2`.
  - `TestSubscriptionRefetchedForAnotherUserAgent`:
    - after a fetch with UA `a`, the same state with UA `b` is fetched at once, within `subscriptionEvery` and with the same nonce, and `b` is recorded;
    - the same UA again → no fetch.
  - `TestSubscriptionKeptWhenAnotherUserAgentFails`: with UA `b` the server answers 502 → the cached body stays, the members are unchanged, and the event says `the servers fetched before stay`.
  - `TestSubscriptionRecordWithoutUserAgentIsFetchedAgain`: a runtime record with `SubscriptionURL` and nonce set and `SubscriptionUserAgent` empty, fetched 1 min ago → fetched again at once with the default.
  - `TestUserAgentChangeKeepsTheInstance`: a serving subscription egress is fetched again for a new UA, and the server returns the same body. The egress keeps its instance generation, and no `egress_starting` event comes.
  - `TestMEAddrsKeepMozilla`: the middle-proxy fetch still sends `Mozilla/5.0`.

- [ ] **Step 2: Run them, see them fail**

Run: `bash scripts/wsl 'go test ./internal/node/state/ ./internal/node/reconcile/ -run "UserAgent|MEAddrsKeepMozilla"'`
Expected: FAIL (no field, the default is still Mozilla/5.0).

- [ ] **Step 3: Implement as in Files.** `ParseSubscriptionParams` errors never quote the URL. They may quote neither the User-Agent nor its bytes.

- [ ] **Step 4: Run the package tests**

Run: `bash scripts/wsl 'go test ./internal/node/... && go vet ./internal/node/...'`
Expected: PASS.

- [ ] **Step 5: Commit** — `feat(node): fetch a subscription as postern-node or as the egress says`

---

### Task 2: Panel API and web form

**Files:**
- Modify: `proto/postern/panel/v1/egress.proto`:
  - `EgressParams` gets `string user_agent = 12;`, commented: "user_agent is the User-Agent that a node fetches the subscription of an xray-subscription egress with; empty for postern-node/<version>. At most 256 bytes of printable ASCII. Not a secret.";
  - the kinds table in the comment above the message lists `user_agent` for xray-subscription.
- Regenerate: `gen/go/...`, `web/src/gen/...`.
- Modify: `internal/panel/egress/params.go`:
  - `subscriptionJSON.UserAgent string` with JSON tag `user_agent,omitempty`;
  - `fieldsOf` for xray-subscription allows `user_agent`;
  - `paramsJSON` trims and takes it from the request (not from `stored`: it is not a secret, and an empty one clears it);
  - `paramsView` returns it.
- Test: `internal/panel/egress/params_test.go` (or the package's existing test file for params).
- Modify: `web/src/components/EgressForm.tsx` and `EgressForm.test.tsx`: a `TextInput` «User-Agent» under the servers select of an xray-subscription egress. The form state gets `userAgent`, and validation applies the same rule (≤ 256 bytes, printable ASCII).
- Modify: `web/src/i18n/ru.json` and `en.json` under `egress.form`:
  - `userAgent`: ru «User-Agent», en "User-Agent";
  - `userAgentHint`: ru «С каким User-Agent нода запрашивает подписку. Пусто — postern-node/<версия>. Заполните, если панель подписок отдаёт список ссылок только знакомым клиентам.», en "The User-Agent a node fetches the subscription with. Empty: postern-node/<version>. Set it when the subscription panel gives the list of links to known clients only.";
  - `userAgentInvalid`: ru «До 256 символов латиницей, цифрами и знаками, без переводов строки.», en "Up to 256 characters: Latin letters, digits and punctuation, no line breaks.".
- Modify: `README.md`, `README.ru.md`. Where subscriptions are described, say what the agent sends and that the egress can set its own User-Agent.

**Interfaces:**
- Consumes: Task 1's `user_agent` rule, through `state.ParseSubscriptionParams` (`checkParams` already calls it).
- Produces: `panelv1.EgressParams.GetUserAgent() string`.

- [ ] **Step 1: Write the failing tests**
  - `TestParamsJSONSubscriptionUserAgent` (Go):
    - with `UserAgent: " v2rayA/2.2 "` → JSON `{"url":"…","select":"all","user_agent":"v2rayA/2.2"}`;
    - without it → exactly `{"url":"…","select":"all"}`;
    - an update without `url` and with a UA keeps the stored URL;
    - `paramsView` returns the UA;
    - a UA with a tab → `errParams`.
  - Vitest:
    - the form of an xray-subscription egress shows «User-Agent», sends `userAgent`, and shows the stored value when editing;
    - a value with a line break shows `userAgentInvalid`;
    - other kinds have no such field.

- [ ] **Step 2: Run them, see them fail**

Run: `bash scripts/wsl 'go test ./internal/panel/egress/ -run "UserAgent"'` and `cd web && npx vitest run src/components/EgressForm.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement as in Files.**

- [ ] **Step 4: Run**

Run: `bash scripts/wsl 'go test ./internal/panel/... && go vet ./...'` and `cd web && npx tsc -b && npm run lint && npx vitest run`
Expected: PASS.

- [ ] **Step 5: Commit** — `feat(egress): a subscription can say which User-Agent fetches it`

---

### Task 3: Provider rollouts skip an egress with no working instance

**Files:**
- Modify: `internal/panel/rollout/providers.go`:
  - in `Check`, a report of a traffic egress of the provider with `Phase == "failed"` and `Generation == 0` is skipped, before the failure test;
  - it counts as reported, so the `done && !reported` fallback does not wait for it;
  - extend the doc comment of `Check`: such an egress had no working instance, since an instance that served keeps serving while a new generation fails, and the rollout leaves it be.
- Test: `internal/panel/rollout/providers_test.go`, using its helpers.

**Interfaces:** none new.

- [ ] **Step 1: Write the failing tests**
  - `TestProviderStepSkipsAnEgressWithNoInstance`:
    - a node with two xray traffic egresses: `w` reports `serving`, `Version` = target, `Generation` 5, `ReportGeneration` ≥ step generation;
    - `s` reports `failed`, `Generation` 0, `FailedVersion` = target, `Reason` "the subscription has not been fetched yet";
    - `Check` → done, no error.
  - `TestProviderStepDoneWhenEveryEgressHasNoInstance`: the only xray traffic egress reports `failed` with `Generation` 0 → done, no error, without waiting for the timeout.
  - `TestProviderStepStillFailsOnABrokenServingEgress`: `w` reports `serving` with `Version` = from, `Generation` 4 and `FailedVersion` = target → an error naming the egress (as today).
  - `TestProviderStepStillWaitsOnAStartingEgress`: `s` reports `starting` with `Generation` 0 → not done.

- [ ] **Step 2: Run them, see them fail**

Run: `bash scripts/wsl 'go test ./internal/panel/rollout/ -run "ProviderStep"'`
Expected: the first two FAIL.

- [ ] **Step 3: Implement as in Files.**

- [ ] **Step 4: Run**

Run: `bash scripts/wsl 'go test ./internal/panel/rollout/... && go vet ./internal/panel/...'`
Expected: PASS.

- [ ] **Step 5: Commit** — `fix(rollout): a provider rollout does not stop on an egress with no instance`

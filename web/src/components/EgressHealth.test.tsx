import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import type { EgressOptions } from "../test/fakeEgress";
import { createFakePanel } from "../test/fakePanel";
import { renderWithProviders } from "../test/render";
import { t } from "../test/t";
import { EgressHealth } from "./EgressHealth";

const NODE = { id: "node-a", name: "Frankfurt" };
const now = () => BigInt(Math.floor(Date.now() / 1000));
const DAY = 86_400n;

function open(health: EgressOptions["health"], { status = "online", egresses = [] }: { status?: string; egresses?: EgressOptions["egresses"] } = {}) {
  const panel = createFakePanel({ signedIn: true, nodes: [{ ...NODE, status }], health, egresses });
  renderWithProviders(<EgressHealth nodeId={NODE.id} />, { transport: panel.transport });
  return panel;
}

/** The rows of the table, without the header: `row(i)` asks within the i-th of them. */
async function egressRows() {
  const rows = (await screen.findAllByRole("row")).slice(1);
  const row = (i: number) => {
    const found = rows[i];
    if (found === undefined) {
      throw new Error(`no row ${String(i)}`);
    }
    return within(found);
  };
  return { count: rows.length, row };
}

type Row = ReturnType<Awaited<ReturnType<typeof egressRows>>["row"]>;

/** The cell of a row that holds a text. */
const cellOf = (row: Row, text: string) => row.getByText(text).closest("td");

const MAIN = { chainId: "chain-1", chainName: "Main" };

/** The report of a node whose default chain Main is DIRECT then WARP, and which checks Psiphon only (Task 3's first case). */
function mainAndPsiphon() {
  return {
    reportedUnix: now() - 5n,
    egresses: [
      {
        egressId: "eg-direct",
        egressName: "DIRECT",
        egressKind: "direct",
        coverage: "checked",
        uses: [{ ...MAIN, position: 1 }],
        members: [{ status: "up", latencyMs: 45, exitIp: "198.51.100.20", checkedUnix: now() - 10n }],
      },
      {
        egressId: "eg-warp",
        egressName: "WARP",
        egressKind: "warp",
        coverage: "checked",
        uses: [{ ...MAIN, position: 2 }],
        members: [{ member: "warp", status: "up", latencyMs: 120, exitIp: "203.0.113.44", checkedUnix: now() - 12n }],
      },
      {
        egressId: "eg-psiphon",
        egressName: "Psiphon",
        egressKind: "psiphon",
        coverage: "checked",
        members: [{ member: "psiphon", status: "down", checkedUnix: now() - 8n }],
      },
    ],
    chains: [{ ...MAIN, nodeDefault: true, proxyNames: ["a"], activeEgressId: "eg-direct" }],
  };
}

describe("EgressHealth", () => {
  it("shows every egress of the node in order, where it is used, and what the default chain goes through", async () => {
    open({ [NODE.id]: mainAndPsiphon() });

    const { count, row } = await egressRows();
    expect(count).toBe(3);
    const [direct, warp, psiphon] = [row(0), row(1), row(2)];
    expect(direct.getByText("DIRECT")).toBeInTheDocument();
    expect(direct.getByText(t("egressHealth.usedIn", { chain: "Main", n: 1 }))).toBeInTheDocument();
    expect(direct.getByText(t("egressHealth.status.up"))).toBeInTheDocument();
    expect(direct.getByText(t("egressHealth.latency", { ms: 45 }))).toBeInTheDocument();
    expect(direct.getByText("198.51.100.20")).toBeInTheDocument();
    expect(warp.getByText("WARP")).toBeInTheDocument();
    expect(warp.getByText(t("egressHealth.usedIn", { chain: "Main", n: 2 }))).toBeInTheDocument();
    expect(warp.getByText("203.0.113.44")).toBeInTheDocument();
    expect(psiphon.getByText("Psiphon")).toBeInTheDocument();
    expect(psiphon.getByText(t("egressHealth.checksOnly"))).toBeInTheDocument();
    expect(psiphon.getByText(t("egressHealth.status.down"))).toBeInTheDocument();
    expect(psiphon.getByText(t("egress.experimental"))).toBeInTheDocument();
    expect(warp.queryByText(t("egress.experimental"))).not.toBeInTheDocument();

    const line = t("egressHealth.chain.default", { chain: "Main", egress: "DIRECT" }) + t("egressHealth.chain.fallback", { next: "WARP" });
    expect(screen.getByText(line)).toBeInTheDocument();
    // Fresh: nothing is marked stale.
    expect(screen.queryByText(t("egressHealth.stale"))).not.toBeInTheDocument();
  });

  it("names the fallback only among the egresses that still work, and says when none works", async () => {
    const report = mainAndPsiphon();
    const warp = report.egresses[1]?.members[0];
    if (warp === undefined) throw new Error("no warp");
    warp.status = "down";
    report.chains.push({ chainId: "chain-2", chainName: "Spare", nodeDefault: false, proxyNames: ["b", "c (me)"], activeEgressId: "" });
    open({ [NODE.id]: report });

    expect(await screen.findByText(t("egressHealth.chain.default", { chain: "Main", egress: "DIRECT" }))).toBeInTheDocument();
    expect(screen.getByText(t("egressHealth.chain.none", { chain: "Spare" }))).toBeInTheDocument();
  });

  it("names the chain of a proxy with its proxies", async () => {
    const report = mainAndPsiphon();
    report.chains.push({ chainId: "chain-2", chainName: "Spare", nodeDefault: false, proxyNames: ["b", "c (me)"], activeEgressId: "eg-warp" });
    open({ [NODE.id]: report });

    expect(await screen.findByText(t("egressHealth.chain.other", { chain: "Spare", proxies: "b, c (me)", egress: "WARP" }))).toBeInTheDocument();
  });

  it("shows the implicit chain and its direct egress of a node without a default chain", async () => {
    open({
      [NODE.id]: {
        reportedUnix: now() - 5n,
        egresses: [
          {
            egressId: "direct",
            egressKind: "direct",
            coverage: "checked",
            uses: [{ chainId: "default", position: 1 }],
            members: [{ status: "up", checkedUnix: now() - 10n }],
          },
          { egressId: "eg-warp", egressName: "WARP", egressKind: "warp", coverage: "checked" },
        ],
        chains: [{ chainId: "default", nodeDefault: true, proxyNames: ["a"], activeEgressId: "direct" }],
      },
    });

    expect(await screen.findByText(t("egressHealth.chain.implicit"))).toBeInTheDocument();
    const { count, row } = await egressRows();
    expect(count).toBe(2);
    expect(row(0).getByText(t("egressHealth.directEgress"))).toBeInTheDocument();
    expect(row(0).getByText(t("egressHealth.usedIn", { chain: t("egressHealth.implicitChain"), n: 1 }))).toBeInTheDocument();
    // Checked, but nothing reported yet.
    expect(row(1).getByText(t("egressHealth.coverage.notYet"))).toBeInTheDocument();
    expect(row(1).getByText(t("egressHealth.checksOnly"))).toBeInTheDocument();
  });

  it("says why an egress is not checked, or what its instance is doing", async () => {
    const plain = (egressId: string, init: object) => ({ egressId, egressName: egressId, egressKind: "socks5", ...init });
    open({
      [NODE.id]: {
        reportedUnix: now() - 5n,
        egresses: [
          plain("old", { coverage: "agent_too_old" }),
          plain("unsupported", { coverage: "unsupported" }),
          plain("unusable", { coverage: "unusable" }),
          plain("failed", { coverage: "checked", instancePhase: "failed", instanceReason: "no server in PL" }),
          plain("starting", { coverage: "checked", instancePhase: "starting" }),
        ],
      },
    });

    const { row } = await egressRows();
    expect(row(0).getByText(t("egressHealth.coverage.agentTooOld"))).toBeInTheDocument();
    expect(row(0).getByText("—")).toBeInTheDocument();
    expect(row(0).queryByText(t("egressHealth.checksOnly"))).not.toBeInTheDocument();
    expect(row(1).getByText(t("egressHealth.coverage.unsupported"))).toBeInTheDocument();
    expect(row(2).getByText(t("egressHealth.coverage.unusable"))).toBeInTheDocument();
    expect(row(3).getByText(t("egressHealth.phase.failed"))).toBeInTheDocument();
    expect(row(3).getByText("no server in PL")).toBeInTheDocument();
    expect(row(4).getByText(t("egressHealth.phase.starting"))).toBeInTheDocument();
  });

  it("shows the servers of a subscription as nested rows with their keys", async () => {
    open({
      [NODE.id]: {
        reportedUnix: now() - 5n,
        egresses: [
          {
            egressId: "eg-sub",
            egressName: "Subscription",
            egressKind: "xray-subscription",
            coverage: "checked",
            uses: [{ ...MAIN, position: 1 }],
            members: [
              { member: "0123456789ab", status: "up", latencyMs: 87, exitIp: "198.51.100.20", checkedUnix: now() - 30n },
              { member: "ba9876543210", status: "down", exitIp: "198.51.100.21", checkedUnix: now() - 30n },
            ],
          },
        ],
        chains: [{ ...MAIN, nodeDefault: true, activeEgressId: "eg-sub", activeMember: "0123456789ab" }],
      },
    });

    const { count, row } = await egressRows();
    expect(count).toBe(3);
    expect(row(0).getByText("Subscription")).toBeInTheDocument();
    expect(row(0).getByText(t("egressHealth.usedIn", { chain: "Main", n: 1 }))).toBeInTheDocument();
    expect(row(1).getByText("0123456789ab")).toBeInTheDocument();
    expect(row(1).getByText(t("egressHealth.status.up"))).toBeInTheDocument();
    expect(row(1).getByText(t("egressHealth.latency", { ms: 87 }))).toBeInTheDocument();
    expect(row(2).getByText("ba9876543210")).toBeInTheDocument();
    expect(row(2).getByText(t("egressHealth.status.down"))).toBeInTheDocument();
    expect(row(2).getByText("198.51.100.21")).toBeInTheDocument();
  });

  it("marks a member that was checked long ago as stale, in words, and dims what it says", async () => {
    open({
      [NODE.id]: {
        reportedUnix: now() - 20n,
        egresses: [
          { egressId: "eg-old", egressName: "Old", coverage: "checked", members: [{ status: "up", latencyMs: 87, exitIp: "198.51.100.20", checkedUnix: now() - 3n * DAY }] },
          { egressId: "eg-new", egressName: "New", coverage: "checked", members: [{ status: "up", latencyMs: 40, exitIp: "203.0.113.44", checkedUnix: now() - 10n }] },
        ],
      },
    });

    const { row } = await egressRows();
    const [old, fresh] = [row(0), row(1)];
    expect(old.getByText(t("egressHealth.stale"))).toBeInTheDocument();
    for (const text of [t("egressHealth.status.up"), t("egressHealth.latency", { ms: 87 }), "198.51.100.20"]) {
      expect(cellOf(old, text), text).toHaveStyle({ opacity: "0.5" });
    }
    expect(fresh.queryByText(t("egressHealth.stale"))).not.toBeInTheDocument();
    for (const text of [t("egressHealth.status.up"), t("egressHealth.latency", { ms: 40 }), "203.0.113.44"]) {
      expect(cellOf(fresh, text), text).not.toHaveStyle({ opacity: "0.5" });
    }
    // The report itself is recent.
    expect(screen.queryByText(t("egressHealth.nodeOffline"))).not.toBeInTheDocument();
  });

  it("marks everything stale when the node is offline, and says why", async () => {
    open(
      {
        [NODE.id]: {
          reportedUnix: now() - 20n,
          egresses: [{ egressId: "eg-a", egressName: "Alpha", coverage: "checked", members: [{ status: "up", latencyMs: 87, exitIp: "198.51.100.20", checkedUnix: now() - 30n }] }],
        },
      },
      { status: "offline" },
    );

    const alpha = (await egressRows()).row(0);
    expect(alpha.getByText(t("egressHealth.stale"))).toBeInTheDocument();
    expect(cellOf(alpha, t("egressHealth.status.up"))).toHaveStyle({ opacity: "0.5" });
    expect(screen.getByText(t("egressHealth.nodeOffline"))).toBeInTheDocument();
  });

  it("says when the whole report is old", async () => {
    open({
      [NODE.id]: {
        reportedUnix: now() - DAY,
        egresses: [{ egressId: "eg-a", egressName: "Alpha", coverage: "checked", members: [{ status: "up", checkedUnix: now() - DAY }] }],
      },
    });

    const alpha = (await egressRows()).row(0);
    expect(alpha.getByText(t("egressHealth.stale"))).toBeInTheDocument();
    expect(screen.getByText(t("egressHealth.staleReport"))).toBeInTheDocument();
  });

  it("takes the kind of an egress from the panel when the report lacks it", async () => {
    open(
      {
        [NODE.id]: {
          reportedUnix: now() - 20n,
          egresses: [
            { egressId: "eg-psiphon", egressName: "Psiphon DE", coverage: "checked", members: [{ status: "up", checkedUnix: now() - 10n }] },
            { egressId: "eg-warp", egressName: "WARP", coverage: "checked", members: [{ status: "up", checkedUnix: now() - 10n }] },
          ],
        },
      },
      { egresses: [{ id: "eg-psiphon", name: "Psiphon DE", kind: "psiphon" }, { id: "eg-warp", name: "WARP", kind: "warp" }] },
    );

    const { row } = await egressRows();
    expect(row(0).getByText(t("egress.experimental"))).toBeInTheDocument();
    expect(row(1).queryByText(t("egress.experimental"))).not.toBeInTheDocument();
  });

  it("judges the age by the interval of the checks of the node: of its default chain, or else of the first chain it uses that has one", async () => {
    // The default chain has no check; the chain of a proxy of the node checks every 100 seconds: stale after 300.
    const panel = createFakePanel({
      signedIn: true,
      nodes: [{ ...NODE, defaultChainId: "chain-b" }],
      chains: [
        { id: "chain-a", name: "Checked", check: { intervalSeconds: 100 } },
        { id: "chain-b", name: "Default" },
        // First by id, but the node does not use it.
        { id: "chain-0", name: "Of nobody", check: { intervalSeconds: 5 } },
      ],
      listeners: [{ id: "listener-a", nodeId: NODE.id }],
      proxies: [{ id: "proxy-a", nodeId: NODE.id, listenerId: "listener-a", egressChainId: "chain-a" }],
      health: {
        [NODE.id]: {
          reportedUnix: now() - 20n,
          egresses: [
            { egressId: "eg-a", egressName: "Recent", coverage: "checked", members: [{ status: "up", checkedUnix: now() - 200n }] },
            { egressId: "eg-b", egressName: "Old", coverage: "checked", members: [{ status: "up", checkedUnix: now() - 400n }] },
          ],
        },
      },
    });
    renderWithProviders(<EgressHealth nodeId={NODE.id} />, { transport: panel.transport });

    const { row } = await egressRows();
    expect(row(0).queryByText(t("egressHealth.stale"))).not.toBeInTheDocument();
    expect(row(1).getByText(t("egressHealth.stale"))).toBeInTheDocument();
  });

  it("says when the node has reported nothing", async () => {
    open({});
    expect(await screen.findByText(t("egressHealth.empty"))).toBeInTheDocument();
  });

  it("says when the node has not reported since the panel started, and still shows the egresses", async () => {
    open({
      [NODE.id]: {
        reportedUnix: 0n,
        egresses: [{ egressId: "eg-warp", egressName: "WARP", egressKind: "warp", coverage: "checked" }],
      },
    });
    expect(await screen.findByText(t("egressHealth.empty"))).toBeInTheDocument();
    const { count, row } = await egressRows();
    expect(count).toBe(1);
    expect(row(0).getByText("WARP")).toBeInTheDocument();
  });

  it("translates an instance being replaced, and falls back to the coverage for a phase it does not know", async () => {
    const plain = (egressId: string, init: object) => ({ egressId, egressName: egressId, egressKind: "socks5", ...init });
    open({
      [NODE.id]: {
        reportedUnix: now() - 5n,
        egresses: [
          plain("eg-a", { coverage: "checked", instancePhase: "draining" }),
          plain("eg-b", { coverage: "agent_too_old", instancePhase: "warming" }),
        ],
      },
    });
    const { row } = await egressRows();
    expect(row(0).getByText(t("egressHealth.phase.draining"))).toBeInTheDocument();
    expect(row(0).queryByText("draining")).not.toBeInTheDocument();
    expect(row(1).getByText(t("egressHealth.coverage.agentTooOld"))).toBeInTheDocument();
    expect(row(1).queryByText("warming")).not.toBeInTheDocument();
  });
});

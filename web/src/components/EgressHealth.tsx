import { Badge, Group, Paper, Stack, Table, Text, Title } from "@mantine/core";
import type { TFunction } from "i18next";
import { useId } from "react";
import { useTranslation } from "react-i18next";

import { useNodeEgressHealth } from "../api/hooks/egress";
import { isExperimental } from "../app/egress";
import { formatRelative, orDash } from "../app/format";
import type { EgressMemberState, EgressUse, GetNodeEgressHealthResponse, NodeChainUse, NodeEgress } from "../gen/postern/panel/v1/egress_pb";
import { LastSeen } from "./NodeFacts";
import { QueryView } from "./QueryView";

/** The chain and the egress that a node without a default chain of its own has: it goes out directly. */
const IMPLICIT_CHAIN = "default";
const IMPLICIT_EGRESS = "direct";

const statusColors: Record<string, string> = { up: "teal", down: "red", unknown: "gray" };

/** What a stale member says is dimmed: it may no longer hold. */
const DIMMED = { opacity: 0.5 };

const egressName = (t: TFunction, egress: NodeEgress) =>
  egress.egressName || (egress.egressId === IMPLICIT_EGRESS ? t("egressHealth.directEgress") : egress.egressId);

const chainName = (t: TFunction, chain: { chainId: string; chainName: string }) =>
  chain.chainName || (chain.chainId === IMPLICIT_CHAIN ? t("egressHealth.implicitChain") : chain.chainId);

/**
 * The health of every egress that a node can use, as the node reported it
 * last: whether the edge got an answer of a datacenter of Telegram through each
 * member, how long it took, the address that the member goes out from (the exit
 * IP of a WARP egress, for one) and when it was checked; where each egress is
 * used, and what each chain of the node goes out through now. What the panel
 * calls stale (the node is not online, or the report or the check is older than
 * three intervals of the checks of the node) is marked so in words, and dimmed.
 */
export function EgressHealth({ nodeId }: { nodeId: string }) {
  const { t } = useTranslation();
  const titleId = useId();
  const health = useNodeEgressHealth(nodeId);
  const reported = health.data !== undefined && health.data.reportedUnix > 0n;
  return (
    <Paper component="section" aria-labelledby={titleId} withBorder p="lg" radius="md">
      <Group justify="space-between" align="baseline" mb="xs" wrap="wrap">
        <Title order={2} size="h3" id={titleId}>
          {t("egressHealth.title")}
        </Title>
        {health.data !== undefined && reported ? (
          <Group gap="xs">
            {health.data.stale ? <StaleBadge /> : null}
            <Text size="xs" c="dimmed">
              {t("egressHealth.reported", { when: formatRelative(health.data.reportedUnix) })}
            </Text>
          </Group>
        ) : null}
      </Group>
      <Text size="sm" c="dimmed" mb="md">
        {t("egressHealth.intro")}
      </Text>
      {health.data !== undefined && reported ? <StaleNotice report={health.data} /> : null}
      <QueryView query={health}>
        {(data) =>
          data.egresses.length === 0 ? (
            <Text size="sm" c="dimmed">
              {t("egressHealth.empty")}
            </Text>
          ) : (
            <Stack gap="md">
              {data.reportedUnix === 0n ? (
                <Text size="sm" c="dimmed">
                  {t("egressHealth.empty")}
                </Text>
              ) : null}
              {data.chains.length > 0 ? (
                <Stack gap={2}>
                  {data.chains.map((chain) => (
                    <Text key={chain.chainId} size="sm">
                      {chainLine(t, chain, data.egresses)}
                    </Text>
                  ))}
                </Stack>
              ) : null}
              <Table.ScrollContainer minWidth={720}>
                <Table verticalSpacing="xs">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>{t("egressHealth.columns.egress")}</Table.Th>
                      <Table.Th>{t("egressHealth.columns.status")}</Table.Th>
                      <Table.Th>{t("egressHealth.columns.latency")}</Table.Th>
                      <Table.Th>{t("egressHealth.columns.exitIp")}</Table.Th>
                      <Table.Th>{t("egressHealth.columns.checked")}</Table.Th>
                      <Table.Th>{t("egressHealth.columns.usedIn")}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {data.egresses.map((egress) => (
                      <EgressRows key={egress.egressId} egress={egress} />
                    ))}
                  </Table.Tbody>
                </Table>
              </Table.ScrollContainer>
            </Stack>
          )
        }
      </QueryView>
    </Paper>
  );
}

/**
 * What a chain goes out through now, and what it falls back to: the next
 * egress of the chain after the active one that has a member that is not down.
 */
function chainLine(t: TFunction, chain: NodeChainUse, egresses: NodeEgress[]): string {
  if (chain.chainId === IMPLICIT_CHAIN) {
    return t("egressHealth.chain.implicit");
  }
  const name = chainName(t, chain);
  if (chain.activeEgressId === "") {
    return t("egressHealth.chain.none", { chain: name });
  }
  const active = egresses.find((e) => e.egressId === chain.activeEgressId);
  const through = active === undefined ? chain.activeEgressId : egressName(t, active);
  const head = chain.nodeDefault
    ? t("egressHealth.chain.default", { chain: name, egress: through })
    : t("egressHealth.chain.other", { chain: name, proxies: chain.proxyNames.join(", "), egress: through });
  const positionIn = (e: NodeEgress) => e.uses.find((use) => use.chainId === chain.chainId)?.position ?? 0;
  const inOrder = egresses.filter((e) => positionIn(e) > 0).sort((a, b) => positionIn(a) - positionIn(b));
  const at = inOrder.findIndex((e) => e.egressId === chain.activeEgressId);
  const next = at < 0 ? undefined : inOrder.slice(at + 1).find((e) => e.members.some((m) => m.status !== "down"));
  return next === undefined ? head : head + t("egressHealth.chain.fallback", { next: egressName(t, next) });
}

/** Why the report says nothing of now, when it does not: the node is not online, or it has not reported for long. */
function StaleNotice({ report }: { report: GetNodeEgressHealthResponse }) {
  const { t } = useTranslation();
  if (!report.stale) {
    return null;
  }
  return (
    <Text size="sm" c="orange" mb="md">
      {report.nodeStatus !== "online" ? t("egressHealth.nodeOffline") : t("egressHealth.staleReport")}
    </Text>
  );
}

function StaleBadge() {
  const { t } = useTranslation();
  return (
    <Badge variant="outline" color="orange" size="sm" miw="max-content">
      {t("egressHealth.stale")}
    </Badge>
  );
}

/**
 * The row of an egress; an egress of several members (the servers of a
 * subscription) has a row of its own and one nested row per member.
 */
function EgressRows({ egress }: { egress: NodeEgress }) {
  const { t } = useTranslation();
  const name = (
    <Group gap="xs" wrap="nowrap">
      <Text size="sm">{egressName(t, egress)}</Text>
      {isExperimental(egress.egressKind) ? (
        <Badge variant="light" color="yellow" size="sm">
          {t("egress.experimental")}
        </Badge>
      ) : null}
    </Group>
  );
  const usedIn = <Table.Td>{usedInText(t, egress)}</Table.Td>;
  const [only] = egress.members;
  if (egress.members.length <= 1) {
    const key = only !== undefined && egress.egressKind === "xray-subscription" ? only.member : "";
    return (
      <Table.Tr>
        <Table.Td>
          <Stack gap={0}>
            {name}
            {key !== "" ? <MemberKey member={key} /> : null}
          </Stack>
        </Table.Td>
        {egress.instancePhase === "failed" || only === undefined ? (
          <>
            <Table.Td>
              <EgressState egress={egress} />
            </Table.Td>
            <Table.Td />
            <Table.Td />
            <Table.Td />
          </>
        ) : (
          <MemberCells member={only} />
        )}
        {usedIn}
      </Table.Tr>
    );
  }
  return (
    <>
      <Table.Tr>
        <Table.Td>{name}</Table.Td>
        <Table.Td>{egress.instancePhase === "failed" ? <EgressState egress={egress} /> : null}</Table.Td>
        <Table.Td />
        <Table.Td />
        <Table.Td />
        {usedIn}
      </Table.Tr>
      {egress.members.map((member) => (
        <Table.Tr key={member.member}>
          <Table.Td pl="xl">
            <MemberKey member={member.member} />
          </Table.Td>
          <MemberCells member={member} />
          <Table.Td />
        </Table.Tr>
      ))}
    </>
  );
}

function MemberKey({ member }: { member: string }) {
  return (
    <Text size="xs" c="dimmed" ff="monospace">
      {member}
    </Text>
  );
}

/** Where an egress is used: its places in the chains of the node, or that the node only checks it. */
function usedInText(t: TFunction, egress: NodeEgress): string {
  if (egress.uses.length > 0) {
    return egress.uses.map((use: EgressUse) => t("egressHealth.usedIn", { chain: chainName(t, use), n: use.position })).join(", ");
  }
  return egress.coverage === "checked" ? t("egressHealth.checksOnly") : "—";
}

/** The status, latency, exit IP and time of the check of a member. */
function MemberCells({ member }: { member: EgressMemberState }) {
  const { t } = useTranslation();
  const dim = member.stale ? DIMMED : undefined;
  return (
    <>
      <Table.Td style={dim}>
        <StatusOf status={member.status} />
      </Table.Td>
      <Table.Td style={dim}>{member.latencyMs > 0 ? t("egressHealth.latency", { ms: member.latencyMs }) : "—"}</Table.Td>
      <Table.Td style={dim}>
        <Text size="sm" ff="monospace">
          {orDash(member.exitIp)}
        </Text>
      </Table.Td>
      <Table.Td>
        <Group gap="xs" wrap="nowrap">
          {member.checkedUnix > 0n ? <LastSeen unix={member.checkedUnix} /> : "—"}
          {member.stale ? <StaleBadge /> : null}
        </Group>
      </Table.Td>
    </>
  );
}

/**
 * What an egress without a member to show is doing: its provider instance
 * starts or failed, it is not checked yet, or why the node does not check it.
 */
function EgressState({ egress }: { egress: NodeEgress }) {
  const { t } = useTranslation();
  if (egress.instancePhase === "failed") {
    return (
      <Stack gap={0}>
        <Badge variant="light" color="red" miw="max-content">
          {t("egressHealth.phase.failed")}
        </Badge>
        {egress.instanceReason !== "" ? (
          <Text size="xs" c="dimmed">
            {egress.instanceReason}
          </Text>
        ) : null}
      </Stack>
    );
  }
  if (egress.instancePhase === "starting" || egress.instancePhase === "draining") {
    return (
      <Badge variant="light" color="gray" miw="max-content">
        {t(egress.instancePhase === "starting" ? "egressHealth.phase.starting" : "egressHealth.phase.draining")}
      </Badge>
    );
  }
  const coverage: Record<string, string> = {
    checked: t("egressHealth.coverage.notYet"),
    agent_too_old: t("egressHealth.coverage.agentTooOld"),
    unsupported: t("egressHealth.coverage.unsupported"),
    unusable: t("egressHealth.coverage.unusable"),
  };
  return (
    <Text size="sm" c="dimmed">
      {coverage[egress.coverage] ?? egress.coverage}
    </Text>
  );
}

/** The status of a member; one that this version does not know is shown as it is. */
function StatusOf({ status }: { status: string }) {
  const { t } = useTranslation();
  const label =
    status === "up"
      ? t("egressHealth.status.up")
      : status === "down"
        ? t("egressHealth.status.down")
        : status === "unknown"
          ? t("egressHealth.status.unknown")
          : status;
  return (
    <Badge variant="light" color={statusColors[status] ?? "gray"} miw="max-content">
      {label}
    </Badge>
  );
}

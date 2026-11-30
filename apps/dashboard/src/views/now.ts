import { REFUSALS, refusalOfRecord } from "@custos/contracts";
import { escapeHtml, type Escaped } from "./escape.js";
import {
  agentsOf,
  ago,
  CHECKING,
  clock,
  cutOffsOf,
  didText,
  isoTime,
  labeller,
  panelOf,
  REFUSED_KEY,
  refusedKey,
  SERVICES,
  within,
  type AgentsAnswer,
  type ForgedPasses,
  type Health,
  type LedgerCheck,
  type Panel,
  type RevocationFreshness,
  type RevocationsAnswer,
  type ServiceName,
  type Source,
} from "./inputs.js";
import { chainRoots, ledgerVerdict, revokers, sentenceOf } from "./proof.js";

/**
 * The _Now_ view (dashboard plan, screen 1): "Is anything wrong right now?"
 *
 * Grey is normal, red is a problem (ADR 0022 §6). A refusal or a cut-off is
 * Custos working: grey, and counted. Red is only for a service not answering,
 * out-of-date revocation information, an audit record that does not verify,
 * and a refusal whose catalogue severity is `alarm`.
 */

/** "Recent" on Now (founder, 2026-11-16): one hour for refusals, 24 hours for cut-offs. */
export const REFUSAL_WINDOW_MS = 60 * 60 * 1000;
export const CUT_OFF_WINDOW_MS = 24 * 60 * 60 * 1000;
/** A new cut-off is highlighted this long (it replaces today's toast). */
export const HIGHLIGHT_MS = 10 * 1000;

export interface Problem {
  readonly text: Escaped;
  readonly next: Escaped;
}

export interface CutOffItem {
  readonly agent: Escaped;
  readonly did: Escaped;
  /** "cut off 5 s ago by alice@company.com". */
  readonly text: Escaped;
  readonly reason: Escaped | undefined;
  readonly highlight: boolean;
  readonly tone: "grey";
}

export interface RefusalItem {
  readonly time: Escaped;
  readonly text: Escaped;
  readonly tone: "grey" | "red";
  /**
   * Which entry this is, so a click opens Proof for that agent with the entry
   * marked (founder, 2026-11-27). Undefined for a refusal that names no agent.
   */
  readonly ref: { readonly did: Escaped; readonly seq: number } | undefined;
}

export interface NowView {
  readonly headline: {
    readonly tone: "green" | "red" | "grey";
    readonly text: Escaped;
    /** Under "All clear": what was checked. Under a problem count: one line per problem. */
    readonly detail: Escaped | undefined;
    readonly problems: readonly Problem[];
    /**
     * Grey, under the headline: the newest cut-off of the last 24 hours,
     * "billing-bot was cut off 5 s ago by alice@company.com" (founder,
     * 2026-11-27). A cut-off is intended, so "All clear" stays.
     */
    readonly cutOff: Escaped | undefined;
  };
  readonly cutOff: Panel<{
    readonly items: readonly CutOffItem[];
    readonly empty: Escaped | undefined;
  }>;
  readonly refusals: Panel<{
    readonly count: number;
    readonly text: Escaped;
    readonly items: readonly RefusalItem[];
  }>;
  /**
   * One grey line within the refusals: "12 forged or broken passes", from the
   * vault's in-memory count (ADR 0022 §6). No agent name and no proof link,
   * and grey however many. Undefined while loading or when there are none.
   */
  readonly forged: { readonly tone: "grey"; readonly text: Escaped } | undefined;
  readonly services: readonly {
    readonly name: Escaped;
    readonly tone: "grey" | "red";
    readonly text: Escaped;
  }[];
}

export interface NowInput {
  readonly now: Date;
  readonly health: Health;
  readonly freshness: Source<RevocationFreshness>;
  readonly agents: Source<AgentsAnswer>;
  readonly revocations: Source<RevocationsAnswer>;
  readonly ledger: Source<LedgerCheck>;
  readonly forged: Source<ForgedPasses>;
  /** Whether the dashboard has an accepted seal key (screen G). */
  readonly sealKeyConfigured: boolean;
  /** When each service that is down was first seen not answering (screen D). */
  readonly downSince?: Partial<Readonly<Record<ServiceName, string>>>;
}

/** "40 s", "3 min", "2 h": how long something has lasted. */
function lasting(since: string, now: Date): string {
  const seconds = Math.max(0, Math.floor((now.getTime() - Date.parse(since)) / 1000));
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
  return `${Math.floor(seconds / 3600)} h`;
}

const problem = (text: string, next: string): Problem => ({
  text: escapeHtml(text),
  next: escapeHtml(next),
});

export function nowView(input: NowInput): NowView {
  const { now } = input;
  const verdict = ledgerVerdict(input.ledger, input.sealKeyConfigured);
  const verified = verdict.kind === "verified" ? verdict.check.ledger : undefined;
  const label = labeller(input.agents.state === "ok" ? agentsOf(input.agents.data) : undefined);
  const problems: Problem[] = [];

  // --- services ---
  const down = new Set<ServiceName>(SERVICES.filter((s) => input.health[s] === "down"));
  for (const source of [
    input.freshness,
    input.agents,
    input.revocations,
    input.ledger,
    input.forged,
  ]) {
    if (source.state === "failed") down.add(source.service);
  }
  for (const service of SERVICES.filter((s) => down.has(s))) {
    const since = isoTime(input.downSince?.[service]);
    problems.push(
      problem(
        `The ${service} service is not answering${since === undefined ? "" : ` for ${lasting(since, now)}`}.${service === "audit" ? " Proof cannot be checked." : ""}`,
        `Check that the ${service} service is running.`,
      ),
    );
  }

  // --- revocation freshness ---
  if (input.freshness.state === "ok" && input.freshness.data.stale) {
    const checked = isoTime(input.freshness.data.checkedAt);
    problems.push(
      problem(
        `The vault's list of cut-off agents is out of date${checked !== undefined ? ` (last checked ${clock(checked)})` : input.freshness.data.checkedAt === null ? " (not checked yet)" : ""}, so it is refusing every call.`,
        REFUSALS.REVOCATION_STATE_STALE.nextStep,
      ),
    );
  }

  // --- the audit record ---
  if (verdict.kind === "tampered" || verdict.kind === "needs-a-person") {
    problems.push(
      problem(
        `${verdict.kind === "tampered" ? "The audit record was tampered with" : "The audit record needs a person"}: ${verdict.meaning}`,
        verdict.nextStep,
      ),
    );
  } else if (verdict.kind === "cannot-check" && !down.has("audit")) {
    problems.push(
      problem(`The audit record cannot be checked: ${verdict.meaning}`, verdict.nextStep),
    );
  }

  // --- refusals in the last hour ---
  const recentRefusals =
    verified?.records.filter(
      ({ record }) =>
        record.policy.decision === "deny" &&
        isoTime(record.recordedAt) !== undefined &&
        within(record.recordedAt, now, REFUSAL_WINDOW_MS),
    ) ?? [];
  const alarms = new Map<string, { count: number; meaning: string; next: string }>();
  for (const { record } of recentRefusals) {
    const refusal = refusalOfRecord(record);
    if (refusal?.entry.severity !== "alarm") continue;
    const seen = alarms.get(refusal.code);
    alarms.set(refusal.code, {
      count: (seen?.count ?? 0) + 1,
      meaning: refusal.entry.meaning,
      next: refusal.entry.nextStep,
    });
  }
  for (const { count, meaning, next } of alarms.values()) {
    problems.push(
      problem(
        `${count} ${count === 1 ? "call was" : "calls were"} refused in the last hour: ${meaning}`,
        next,
      ),
    );
  }

  // --- the headline ---
  const loading =
    SERVICES.some((s) => input.health[s] === "unknown") ||
    [input.freshness, input.revocations, input.ledger, input.forged].some(
      (s) => s.state === "loading",
    );
  const checkedAt = input.freshness.state === "ok" ? input.freshness.data.checkedAt : undefined;
  const checkedTime = isoTime(checkedAt);
  const freshnessWords =
    checkedAt === null
      ? " · revocation list not checked yet"
      : checkedTime !== undefined
        ? ` · revocation list checked ${ago(checkedTime, now)}`
        : "";
  const unseen = [
    ...(input.freshness.state === "forbidden" ? ["how fresh the revocation list is"] : []),
    ...(input.revocations.state === "forbidden" ? ["cut-off agents"] : []),
    ...(verdict.kind === "forbidden" ? ["the audit record"] : []),
    ...(input.forged.state === "forbidden" ? ["forged or broken passes"] : []),
  ];
  // A key a service refused: grey, "sign in again", never "All clear".
  const keyRefused =
    verdict.kind === "refused" ||
    [input.freshness, input.agents, input.revocations, input.forged].some(
      (s) => s.state === "refused",
    );
  const headlineBase: Omit<NowView["headline"], "cutOff"> =
    problems.length > 0
      ? {
          tone: "red",
          text: escapeHtml(
            `⚠ ${problems.length} ${problems.length === 1 ? "problem needs" : "problems need"} attention`,
          ),
          detail: undefined,
          problems,
        }
      : keyRefused
        ? { tone: "grey", text: escapeHtml(REFUSED_KEY), detail: undefined, problems }
        : loading
          ? { tone: "grey", text: CHECKING, detail: undefined, problems }
          : unseen.length > 0
            ? {
                // Never a green "All clear" over data the person cannot see.
                tone: "grey",
                text: escapeHtml("Your group cannot see everything needed to say all is clear."),
                detail: escapeHtml(
                  `It cannot see ${unseen.join(" or ")}. Ask whoever runs Custos.`,
                ),
                problems,
              }
            : {
                tone: "green",
                text: escapeHtml("✓ All clear"),
                detail: escapeHtml(`Every service answering${freshnessWords}`),
                problems,
              };

  // --- cut off recently ---
  const by = verified === undefined ? undefined : revokers(verified.records);
  const newest =
    input.revocations.state === "ok"
      ? cutOffsOf(input.revocations.data)?.find((c) => within(c.revokedAt, now, CUT_OFF_WINDOW_MS))
      : undefined;
  const newestBy = newest === undefined ? undefined : by?.get(newest.agentDid);
  const headline: NowView["headline"] = {
    ...headlineBase,
    cutOff:
      newest === undefined
        ? undefined
        : escapeHtml(
            `${label(newest.agentDid)} was cut off ${ago(newest.revokedAt, now)}${newestBy === undefined ? "" : ` by ${newestBy}`}`,
          ),
  };
  const cutOff = panelOf(input.revocations, "cut-off agents", (answer) => {
    const cutOffs = cutOffsOf(answer);
    if (cutOffs === undefined) return undefined;
    const items = cutOffs
      .filter((c) => within(c.revokedAt, now, CUT_OFF_WINDOW_MS))
      .map((c): CutOffItem => {
        const who = by?.get(c.agentDid);
        return {
          agent: escapeHtml(label(c.agentDid)),
          did: didText(c.agentDid),
          text: escapeHtml(
            `cut off ${ago(c.revokedAt, now)}${who === undefined ? "" : ` by ${who}`}`,
          ),
          reason: c.reason === undefined ? undefined : escapeHtml(`"${c.reason}"`),
          highlight: now.getTime() - Date.parse(c.revokedAt) <= HIGHLIGHT_MS,
          tone: "grey",
        };
      });
    return {
      items,
      empty:
        items.length > 0 ? undefined : escapeHtml("No agent was cut off in the last 24 hours."),
    };
  });

  // --- the refusal panel ---
  const refusals: NowView["refusals"] =
    verdict.kind === "verified"
      ? (() => {
          const roots = chainRoots(verdict.check.ledger.records);
          const items = recentRefusals
            .map(({ seq, record }) => ({ seq, record }))
            .sort((a, b) => b.seq - a.seq)
            .map(({ seq, record }): RefusalItem => ({
              time: escapeHtml(clock(record.recordedAt)),
              text: escapeHtml(sentenceOf(record, label, roots)),
              tone: refusalOfRecord(record)?.entry.severity === "alarm" ? "red" : "grey",
              ref:
                record.agentDid === undefined ? undefined : { did: didText(record.agentDid), seq },
            }));
          return {
            state: "ok",
            data: {
              count: items.length,
              text: escapeHtml(
                items.length === 0
                  ? "Nothing refused in the last hour"
                  : `Refused in the last hour: ${items.length}   (normal, Custos doing its job)`,
              ),
              items,
            },
          };
        })()
      : verdict.kind === "loading"
        ? { state: "loading", text: CHECKING }
        : verdict.kind === "refused"
          ? refusedKey()
          : verdict.kind === "forbidden"
            ? {
                state: "forbidden",
                text: escapeHtml("Your group cannot see refusals. Ask whoever runs Custos."),
              }
            : {
                state: "unreadable",
                tone: "red",
                text: escapeHtml(
                  "Refusals cannot be counted until the audit record can be checked.",
                ),
              };

  // --- forged or broken passes (the vault's count, not the audit log) ---
  const grey = (text: string) => ({ tone: "grey" as const, text: escapeHtml(text) });
  const uncounted = "Forged or broken passes cannot be counted right now.";
  let forged: NowView["forged"];
  if (input.forged.state === "forbidden") {
    forged = grey("Your group cannot see forged or broken passes.");
  } else if (input.forged.state === "refused") {
    forged = grey(REFUSED_KEY);
  } else if (input.forged.state === "failed") {
    forged = grey(uncounted);
  } else if (input.forged.state === "ok") {
    const { lastHour, countingSince } = input.forged.data;
    const started = isoTime(countingSince);
    if (!Number.isSafeInteger(lastHour) || lastHour < 0) forged = grey(uncounted);
    else if (lastHour > 0) {
      const recent = started !== undefined && within(started, now, REFUSAL_WINDOW_MS);
      forged = grey(
        `${lastHour} forged or broken ${lastHour === 1 ? "pass" : "passes"}${recent ? ` since the vault started at ${clock(started)}` : ""}`,
      );
    }
  }

  const services = SERVICES.map((service) => ({
    name: escapeHtml(service),
    tone: down.has(service) ? ("red" as const) : ("grey" as const),
    text: escapeHtml(
      down.has(service)
        ? "not answering"
        : input.health[service] === "unknown"
          ? "checking"
          : "answering",
    ),
  }));

  return { headline, cutOff, refusals, forged, services };
}

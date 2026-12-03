import {
  checkDelegations,
  pullAuditLedger,
  resolvePinnedIssuer,
} from "@custos/audit-client/ledger";
import type { DashboardConfig } from "./env.js";
import type { ReadScope, Session } from "./sessions.js";
import { isObject, readJson, type ReadOutcome } from "./upstream.js";
import {
  SERVICES,
  type AgentsAnswer,
  type ForgedPasses,
  type Health,
  type LedgerCheck,
  type PoliciesAnswer,
  type RevocationFreshness,
  type RevocationsAnswer,
  type ServiceName,
  type Source,
} from "./views/inputs.js";

/**
 * What the dashboard reads from the services, for one signed-in person
 * (ADR 0022 §5). Each part is read with that person's key, on its own, and
 * may fail on its own; it keeps the time of its last good answer, so a view
 * can show that answer greyed "as of 14:05" (screen D).
 *
 * Each part is cached for its own interval and read once at a time, so
 * several open tabs share one read: the parts Now shows every 2 s, agents
 * and grants (Who can do what) 10 s, and the audit log, whose check reads
 * the whole log, 15 s (Proof). Now's sentences from the log therefore lag a
 * cut-off by up to 15 s; the cut-off itself shows within 2 s.
 */

export interface PartTypes {
  readonly agents: AgentsAnswer;
  readonly grants: PoliciesAnswer;
  readonly revocations: RevocationsAnswer;
  readonly freshness: RevocationFreshness;
  readonly forged: ForgedPasses;
  readonly ledger: LedgerCheck;
}
export type PartName = keyof PartTypes;

/** Which service each part comes from, and the read scope it needs (ADR 0022 §3). */
export const PARTS: Readonly<
  Record<
    PartName,
    { readonly service: ServiceName; readonly scope: ReadScope; readonly ttlMs: number }
  >
> = {
  agents: { service: "identity", scope: "agents:read", ttlMs: 10_000 },
  grants: { service: "vault", scope: "policies:read", ttlMs: 10_000 },
  revocations: { service: "revocation", scope: "revocations:read", ttlMs: 2_000 },
  freshness: { service: "vault", scope: "revocations:read", ttlMs: 2_000 },
  forged: { service: "vault", scope: "audit:read", ttlMs: 2_000 },
  ledger: { service: "audit", scope: "audit:read", ttlMs: 15_000 },
};

export const HEALTH_TTL_MS = 2_000;
/** Paged lists are read at the services' maximum page size, up to this many pages. */
export const PAGE_SIZE = 200;
export const MAX_PAGES = 50;

interface Part<T> {
  at?: number;
  source?: Source<T>;
  inflight?: Promise<Source<T>>;
  lastGood?: { readonly data: T; readonly readAt: string };
  /** When this part was first seen failing, since its last good answer. */
  failedSince?: string;
}

/** The parts one session has read. */
export type SessionReads = Map<PartName, Part<unknown>>;

export function newSessionReads(): SessionReads {
  return new Map();
}

export interface Reader {
  read<K extends PartName>(session: Session<SessionReads>, name: K): Promise<Source<PartTypes[K]>>;
  health(): Promise<{
    readonly health: Health;
    readonly downSince: Partial<Record<ServiceName, string>>;
  }>;
  /** When each service was first seen not answering, by health or by this session's reads. */
  downSince(
    session: Session<SessionReads>,
    fromHealth: Partial<Record<ServiceName, string>>,
  ): Partial<Record<ServiceName, string>>;
}

export function createReader(deps: {
  readonly config: DashboardConfig;
  /** Already bounded (timeout and size cap): see `boundedFetch`. */
  readonly fetch: typeof fetch;
  readonly clock: { now(): Date };
}): Reader {
  const { config, clock } = deps;
  const doFetch = deps.fetch;
  const urlOf = (service: ServiceName, path: string) => new URL(path, config.services[service]);

  // The newest seal each log was verified against, kept while this process
  // runs: a later rewrite (DIVERGED) or truncation (TRUNCATED) is caught
  // against it. Shared by every session: it is the same log.
  const heldSeals = new Map<string, { readonly seq: number; readonly seal: string }>();

  async function pages(
    service: ServiceName,
    path: string,
    field: string,
    key: string,
  ): Promise<ReadOutcome<unknown[]>> {
    const items: unknown[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const url = urlOf(service, path);
      url.searchParams.set("limit", String(PAGE_SIZE));
      if (cursor !== undefined) url.searchParams.set("cursor", cursor);
      const out = await readJson(doFetch, url, key, (body) =>
        isObject(body) &&
        Array.isArray(body[field]) &&
        (body.nextCursor === null || typeof body.nextCursor === "string")
          ? { items: body[field] as unknown[], next: body.nextCursor as string | null }
          : undefined,
      );
      if (out.kind !== "ok") return out;
      items.push(...out.data.items);
      if (out.data.next === null) return { kind: "ok", data: items };
      cursor = out.data.next;
    }
    // Never a short list: a list that did not end is unreadable.
    return { kind: "failed" };
  }

  async function checkLedger(key: string): Promise<ReadOutcome<LedgerCheck>> {
    const configured = config.sealKeys.length > 0;
    const pulled = await pullAuditLedger({
      auditUrl: config.services.audit,
      apiKey: key,
      fetch: doFetch,
      // Only the dashboard's configured keys, never what the service publishes (screen G).
      trustedKeys: () => config.sealKeys,
      heldSeals: (log) => {
        const held = heldSeals.get(log);
        return held === undefined ? [] : [held.seal];
      },
    });
    if (!pulled.ok) {
      const error = pulled.error;
      if (error.code === "UNREACHABLE") return { kind: "failed" };
      if (error.code === "BAD_RESPONSE") {
        if (error.status === 401) return { kind: "unauthorized" };
        if (error.status === 403) return { kind: "forbidden" };
        if (error.status !== undefined && error.status >= 500) return { kind: "failed" };
      }
      if (error.code === "SEAL_INVALID" && error.error.code === "UNTRUSTED_KEY") {
        return {
          kind: "ok",
          data: {
            ok: false,
            error: { code: "SEAL_KEY_NOT_ACCEPTED", key: error.error.key, configured },
          },
        };
      }
      return { kind: "ok", data: { ok: false, error } };
    }
    const ledger = pulled.value;
    if (!configured) {
      // Never "Verified" without a key a person chose, even for an unsealed log.
      return {
        kind: "ok",
        data: {
          ok: false,
          error: { code: "SEAL_KEY_NOT_ACCEPTED", key: ledger.publishedKey, configured: false },
        },
      };
    }
    const delegations = await checkDelegations({
      records: ledger.records,
      issuerDid: config.identityIssuerDid,
      resolveIssuer: (did) => resolvePinnedIssuer(did, doFetch),
    });
    if (!delegations.ok) return { kind: "ok", data: { ok: false, error: delegations.error } };
    // Every seal here verified; keep the newest, never stepping back. A
    // newer seal than the one held can only be the one the service served.
    const newest = ledger.newestSeal;
    const held = heldSeals.get(ledger.log);
    if (newest !== undefined && ledger.servedSeal !== null && newest.seq > (held?.seq ?? 0)) {
      heldSeals.set(ledger.log, { seq: newest.seq, seal: ledger.servedSeal });
    }
    return { kind: "ok", data: { ok: true, ledger, delegations: delegations.checked } };
  }

  function load<K extends PartName>(name: K, key: string): Promise<ReadOutcome<PartTypes[K]>> {
    const loaders: { [P in PartName]: () => Promise<ReadOutcome<PartTypes[P]>> } = {
      agents: async () => {
        const out = await pages("identity", "/agents", "agents", key);
        return out.kind === "ok" ? { kind: "ok", data: { agents: out.data } } : out;
      },
      grants: async () => {
        const out = await pages("vault", "/policies", "grants", key);
        return out.kind === "ok" ? { kind: "ok", data: { grants: out.data } } : out;
      },
      revocations: () =>
        readJson(doFetch, urlOf("revocation", "/revocations"), key, (body) =>
          isObject(body) && Array.isArray(body.tombstones)
            ? { tombstones: body.tombstones as unknown[], asOf: body.asOf }
            : undefined,
        ),
      freshness: () =>
        readJson(doFetch, urlOf("vault", "/revocations/freshness"), key, (body) =>
          isObject(body) &&
          (body.checkedAt === null || typeof body.checkedAt === "string") &&
          typeof body.stale === "boolean"
            ? { checkedAt: body.checkedAt as string | null, stale: body.stale }
            : undefined,
        ),
      forged: () =>
        readJson(doFetch, urlOf("vault", "/refusals/forged-passes"), key, (body) =>
          isObject(body) &&
          typeof body.lastHour === "number" &&
          typeof body.countingSince === "string"
            ? { lastHour: body.lastHour, countingSince: body.countingSince }
            : undefined,
        ),
      ledger: () => checkLedger(key),
    };
    return loaders[name]() as Promise<ReadOutcome<PartTypes[K]>>;
  }

  async function refresh<K extends PartName>(
    session: Session<SessionReads>,
    name: K,
    part: Part<PartTypes[K]>,
    options: { readonly keyAnswersOnly?: boolean } = {},
  ): Promise<Source<PartTypes[K]>> {
    const { service } = PARTS[name];
    const out = await load(name, session.key);
    const readAt = clock.now().toISOString();
    let source: Source<PartTypes[K]>;
    if (out.kind === "ok") {
      source = { state: "ok", data: out.data, readAt };
      part.lastGood = { data: out.data, readAt };
      delete part.failedSince;
    } else if (out.kind === "forbidden") {
      source = { state: "forbidden", service };
    } else if (out.kind === "unauthorized") {
      // A `401` on a read the session's scopes allow: the service refused
      // this key (revoked, or the services' per-address lockout). Said as a
      // key problem, grey, and the session is kept: the lockout is per
      // source address and every session reads from this one, so ending
      // sessions on it would let bad keys typed on this host sign everyone
      // out (each new sign-in minting a key nothing can revoke). The
      // session ends with its key's expiry or a sign-out (ADR 0022 §4).
      source = { state: "refused", service };
    } else {
      part.failedSince ??= readAt;
      source = {
        state: "failed",
        service,
        ...(part.lastGood === undefined ? {} : { lastGood: part.lastGood }),
      };
    }
    // On the shared part, an answer about this key is this session's alone.
    if (options.keyAnswersOnly && (source.state === "refused" || source.state === "forbidden")) {
      return source;
    }
    part.source = source;
    part.at = clock.now().getTime();
    return source;
  }

  let healthPart:
    | {
        at?: number;
        value?: { health: Health; downSince: Partial<Record<ServiceName, string>> };
        inflight?: Promise<{ health: Health; downSince: Partial<Record<ServiceName, string>> }>;
      }
    | undefined;
  const healthDownSince: Partial<Record<ServiceName, string>> = {};

  // The audit log is the same for every key with `audit:read`, and its check
  // reads the whole log: one pull and check per interval for the whole
  // dashboard, not one per session. The scope is still checked per session
  // before it is served. A key the audit service refuses gets that answer
  // alone; it is not cached for the others.
  const sharedLedger: Part<LedgerCheck> = {};

  function refreshShared(session: Session<SessionReads>): Promise<Source<LedgerCheck>> {
    return refresh(session, "ledger", sharedLedger, { keyAnswersOnly: true });
  }

  return {
    async read(session, name) {
      const spec = PARTS[name];
      // Gated by the session's own scopes, so closing the open reads later
      // changes nothing here (ADR 0022 §3).
      if (!session.scopes.has(spec.scope)) return { state: "forbidden", service: spec.service };
      if (name === "ledger") {
        const shared = sharedLedger;
        const fresh = shared.at !== undefined && clock.now().getTime() - shared.at < spec.ttlMs;
        if (fresh && shared.source !== undefined) {
          return shared.source as Source<PartTypes[typeof name]>;
        }
        const joined = shared.inflight !== undefined;
        shared.inflight ??= refreshShared(session).finally(() => {
          delete shared.inflight;
        });
        const result = await shared.inflight;
        // Another session's key was refused: that answer is not this one's.
        if (joined && (result.state === "refused" || result.state === "forbidden")) {
          return (await refreshShared(session)) as Source<PartTypes[typeof name]>;
        }
        return result as Source<PartTypes[typeof name]>;
      }
      const reads = session.state;
      let part = reads.get(name) as Part<PartTypes[typeof name]> | undefined;
      if (part === undefined) {
        part = {};
        reads.set(name, part as Part<unknown>);
      }
      const fresh = part.at !== undefined && clock.now().getTime() - part.at < spec.ttlMs;
      if (fresh && part.source !== undefined) return part.source;
      if (part.inflight !== undefined) return part.inflight;
      const current = part;
      current.inflight = refresh(session, name, current).finally(() => {
        delete current.inflight;
      });
      return current.inflight;
    },

    async health() {
      healthPart ??= {};
      const state = healthPart;
      if (
        state.value !== undefined &&
        state.at !== undefined &&
        clock.now().getTime() - state.at < HEALTH_TTL_MS
      ) {
        return state.value;
      }
      state.inflight ??= (async () => {
        const answers = await Promise.all(
          SERVICES.map(async (service) => {
            try {
              const response = await doFetch(urlOf(service, "/health"));
              return response.ok;
            } catch {
              return false;
            }
          }),
        );
        const at = clock.now().toISOString();
        const health = Object.fromEntries(
          SERVICES.map((service, i) => [service, answers[i] ? "answering" : "down"]),
        ) as Record<ServiceName, "answering" | "down">;
        for (const service of SERVICES) {
          if (health[service] === "down") healthDownSince[service] ??= at;
          else delete healthDownSince[service];
        }
        const value = { health, downSince: { ...healthDownSince } };
        state.value = value;
        state.at = clock.now().getTime();
        return value;
      })().finally(() => {
        delete state.inflight;
      });
      return state.inflight;
    },

    downSince(session, fromHealth) {
      const since: Partial<Record<ServiceName, string>> = { ...fromHealth };
      const parts: [PartName, Part<unknown>][] = [
        ...session.state,
        ["ledger", sharedLedger as Part<unknown>],
      ];
      for (const [name, part] of parts) {
        const service = PARTS[name].service;
        const failed = part.failedSince;
        if (failed === undefined) continue;
        const known = since[service];
        if (known === undefined || Date.parse(failed) < Date.parse(known)) since[service] = failed;
      }
      return since;
    },
  };
}

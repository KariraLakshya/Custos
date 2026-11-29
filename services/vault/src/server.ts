import {
  createLocalKeyProvider,
  type DelegationLimits,
  type KeyProvider,
  type SecretCipher,
  type SignedCredential,
} from "@custos/core";
import type { Connector } from "@custos/connectors";
import { principalOf, requireScope, type ControlPlaneGuard } from "@custos/control-plane-auth";
import { didSchema, PAGE_LIMIT_DEFAULT, pageLimitSchema } from "@custos/contracts";
import { createLogger } from "@custos/observability";
import Fastify from "fastify";
import { z } from "zod";
import { storeToolCredential } from "./credentials/store.js";
import { issueToolToken, type IssueToolTokenError } from "./tokens/issue.js";
import { createInMemoryReplayCache } from "./tokens/replay-cache.js";
import { createTrustedIssuer } from "./tokens/trusted-issuer.js";
import { invokeTool } from "./calls/invoke.js";
import { grantToolAccess } from "./policy/policy.js";
import { decodeGrantCursor, listGrants } from "./policy/list.js";
import { createRevocationCache, type RevocationCache } from "./revocation/cache.js";
import {
  createForgedPassCounter,
  isForgedPassAtCall,
  isForgedPassAtIssue,
} from "./forged-passes.js";
import {
  controlPlaneEvent,
  createHttpAuditReporter,
  type AuditReporter,
} from "@custos/audit-client";
import type { VaultDb } from "./db/client.js";

// Re-exported so other packages' e2e tests can boot a real instance of this
// service in-process (see services/identity/src/server.ts's identical note).
export { createDb } from "./db/client.js";

const storeCredentialSchema = z.object({
  tool: z.string().min(1),
  secret: z.string().min(1),
});

const issueTokenSchema = z.object({
  // Bounded as a token-request proof binds them (ADR 0015): 1 to 128 characters.
  tool: z.string().min(1).max(128),
  action: z.string().min(1).max(128),
  credential: z.object({ issuer: z.string().min(1) }).passthrough(),
  // Proof of possession of the agent's key (ADR 0007). Bounded before parsing.
  proof: z.string().min(1).max(4096),
  // A chain the requester acts under (ADR 0020). Only its outer shape is
  // bounded here; the size limit and everything else is the verifier's.
  delegation: z
    .object({
      handOffs: z.array(z.string()).max(16),
      credentials: z.array(z.unknown()).max(16),
    })
    .optional(),
});

const callSchema = z.object({
  token: z.string().min(1),
  action: z.string().min(1),
  input: z.unknown().optional(),
});

const grantPolicySchema = z.object({
  agentId: z.string().min(1),
  tool: z.string().min(1),
});

// `GET /policies` (ADR 0022 §1). Strict: an unknown parameter is refused, and
// a repeated one arrives as an array and fails its string check.
const listGrantsQuerySchema = z.strictObject({
  agent: didSchema.optional(),
  limit: pageLimitSchema.optional(),
  cursor: z.string().min(1).optional(),
});

const tombstoneSchema = z.object({
  tombstone: z.string().min(1),
});

const DEFAULT_DELEGATION_LIMITS = {
  maxLinks: 3,
  maxLifetimeSeconds: 3600,
  maxBytes: 16_384,
} as const;

/** The audit fields for a `/tokens` refusal that is a decision about a proven agent. */
function deniedAtIssue(
  error: IssueToolTokenError,
  tool: string,
): { agentId: string; rule: string; reason: string } | undefined {
  switch (error.code) {
    case "POLICY_DENIED":
      return {
        agentId: error.agentId,
        rule: "agent-tool-allowlist",
        reason: "no policy grant for this agent/tool pair",
      };
    case "AGENT_REVOKED":
      return {
        agentId: error.agentId,
        rule: "revocation",
        reason:
          error.revokedDid === undefined
            ? "agent is revoked"
            : `agent ${error.revokedDid} in its delegation chain is revoked`,
      };
    case "DELEGATION_DENIED":
      return {
        agentId: error.agentId,
        rule: `delegation:${tool}`,
        reason: `delegation chain refused: ${error.reason}`,
      };
    default:
      return undefined;
  }
}

function statusFor(code: string): number {
  if (code === "UNKNOWN_TOOL") return 404;
  if (
    code === "INVALID_AGENT_CREDENTIAL" ||
    code === "INVALID_PROOF_OF_POSSESSION" ||
    code === "INVALID_TOKEN" ||
    code === "ACTION_MISMATCH"
  ) {
    return 401;
  }
  // A revoked agent is authenticated but no longer permitted, and a stale
  // local view means we cannot safely say either way — both deny. A denied
  // policy grant is the same shape of decision: authenticated, not permitted.
  if (code === "AGENT_REVOKED" || code === "POLICY_DENIED" || code === "DELEGATION_DENIED") {
    return 403;
  }
  if (code === "REVOCATION_STATE_STALE" || code === "REVOCATION_STATE_UNKNOWN_AGENT") return 503;
  // The identity service's key could not be fetched: refused, and not the agent's fault.
  if (code === "UNVERIFIABLE_ISSUER") return 503;
  if (code === "UNKNOWN_ACTION" || code === "INVALID_INPUT") return 400;
  return 502;
}

/**
 * Requires a caller-provided `cipher` (no default: there is no safe default
 * symmetric key — see docs/adr/0004-vault-credential-encryption.md). The
 * vault's own token-signing keypair is generated once per server build, via
 * `keyProvider` (defaults to the same in-memory dev KMS stand-in identity
 * uses) — this is a Phase 2 vault-internal signing identity, not yet a
 * published did:web document (nothing outside this process verifies these
 * tokens today).
 */
function defaultAuditReporter(
  options: {
    readonly auditUrl?: string;
    readonly serviceKey?: string;
    readonly mtlsFetch?: typeof fetch;
  },
  app: { readonly log: { warn(obj: object, msg: string): void } },
): AuditReporter {
  // Without a key or a certificate every report would be refused, and audit
  // loss is a bug (CLAUDE.md section 3), so refuse to build instead.
  if (options.serviceKey === undefined && options.mtlsFetch === undefined) {
    throw new Error(
      "vault: serviceKey or mtlsFetch is required when auditReporter is not injected",
    );
  }
  return createHttpAuditReporter({
    auditUrl: options.auditUrl ?? "http://localhost:4004",
    ...(options.serviceKey === undefined ? {} : { serviceKey: options.serviceKey }),
    ...(options.mtlsFetch === undefined ? {} : { fetchImpl: options.mtlsFetch }),
    onError: (error) => app.log.warn({ err: error }, "audit report failed"),
  });
}

export async function buildServer(options: {
  readonly db: VaultDb;
  /** Required, no default: `/credentials` and `/policies` are never open (ADR 0008). */
  readonly controlPlaneAuth: ControlPlaneGuard;
  readonly cipher: SecretCipher;
  readonly connectors?: readonly Connector[];
  readonly keyProvider?: KeyProvider;
  readonly clock?: { now(): Date };
  readonly revocation?: RevocationCache;
  readonly revocationIssuerDid?: string;
  /**
   * DID of the identity service — the only issuer whose agent credentials
   * this vault accepts (ADR 0007). Must match `IDENTITY_DID_DOMAIN` there.
   */
  readonly trustedIssuerDid?: string;
  /**
   * This vault's public base URL, as agents reach it. A token-request proof
   * must name `<publicUrl>/tokens`. Taken from configuration, never from the
   * request's Host header, which a client or proxy controls.
   */
  readonly publicUrl?: string;
  readonly tokenProofMaxSkewSeconds?: number;
  /**
   * Limits on delegation chains (ADR 0020). Clock skew for hand-offs is
   * `tokenProofMaxSkewSeconds`: both are agent-signed times.
   */
  readonly delegationLimits?: Omit<DelegationLimits, "maxClockSkewSeconds">;
  readonly revocationUrl?: string;
  readonly revocationMaxStalenessMs?: number;
  /** Allowed clock difference with the revocation service, in ms (ADR 0013). */
  readonly revocationMaxClockSkewMs?: number;
  /** Omitted in tests, which drive the cache directly and deterministically. */
  readonly revocationResyncIntervalMs?: number;
  readonly auditUrl?: string;
  /** This vault's key for the audit service; required unless `auditReporter` is injected. */
  readonly serviceKey?: string;
  /**
   * Calls other Custos services through Envoy with this service's client
   * certificate (ADR 0009), instead of `serviceKey`.
   */
  readonly mtlsFetch?: typeof fetch;
  /** Injectable for tests; defaults to a fire-and-forget HTTP push (see @custos/audit-client). */
  readonly auditReporter?: AuditReporter;
}): Promise<ReturnType<typeof Fastify>> {
  const app = Fastify({ loggerInstance: createLogger({ level: "silent" }) });
  const { db, cipher } = options;
  const connectorsByTool = new Map(
    (options.connectors ?? []).map((connector) => [connector.tool, connector]),
  );
  const keyProvider = options.keyProvider ?? createLocalKeyProvider();
  const clock = options.clock ?? { now: () => new Date() };
  const tokensAudience = new URL("/tokens", options.publicUrl ?? "http://localhost:4002").href;
  const tokenProofMaxSkewSeconds = options.tokenProofMaxSkewSeconds ?? 60;
  const delegationLimits: DelegationLimits = {
    ...(options.delegationLimits ?? DEFAULT_DELEGATION_LIMITS),
    maxClockSkewSeconds: tokenProofMaxSkewSeconds,
  };
  const replayCache = createInMemoryReplayCache();
  const trustedIssuer = createTrustedIssuer({
    did: options.trustedIssuerDid ?? "did:web:localhost%3A4001",
  });
  const { keyId: signingKeyId, publicKey: vaultPublicKey } = await keyProvider.createKeyPair();
  const auditReporter = options.auditReporter ?? defaultAuditReporter(options, app);
  // One per server, in memory: a restart starts again at zero (ADR 0022 §6).
  const forgedPasses = createForgedPassCounter(clock.now());

  const revocation =
    options.revocation ??
    createRevocationCache({
      issuerDid: options.revocationIssuerDid ?? "did:web:localhost%3A4003",
      revocationUrl: options.revocationUrl ?? "http://localhost:4003",
      maxStalenessMs: options.revocationMaxStalenessMs ?? 30_000,
      onWarning: (message) => app.log.warn(message),
      ...(options.revocationMaxClockSkewMs === undefined
        ? {}
        : { maxClockSkewMs: options.revocationMaxClockSkewMs }),
      // A revoked agent is cut off at the tool itself, not merely refused a
      // fresh token — "adapters honour revocation" (build plan, Phase 3).
      onRevoked: async (agentDid) => {
        await Promise.all(
          [...connectorsByTool.values()].map(async (connector) => {
            try {
              await connector.revoke(agentDid);
            } catch (error) {
              app.log.error({ tool: connector.tool, err: error }, "connector revoke failed");
            }
          }),
        );
      },
    });

  /**
   * Pushed tombstones are the fast path; this periodic resync is the safety
   * net that closes the window if a push is missed, and it is what keeps the
   * cache inside its staleness bound. An initial sync runs at boot, because
   * a vault that has never heard from the revocation service starts stale
   * and must deny until it has.
   */
  if (options.revocationResyncIntervalMs !== undefined) {
    const runResync = async (): Promise<void> => {
      const result = await revocation.resync(clock.now());
      if (!result.ok) {
        app.log.warn({ reason: result.error.reason }, "revocation resync failed; state is ageing");
      }
    };
    await runResync();
    const timer = setInterval(() => void runResync(), options.revocationResyncIntervalMs);
    timer.unref();
    app.addHook("onClose", async () => clearInterval(timer));
  }

  app.get("/health", async () => ({ status: "ok", service: "vault" }));

  app.get("/revocations", async () => revocation.status(clock.now()));

  // Reads for the dashboard (ADR 0022 §3, §6), guarded from their first
  // commit and not audited, like `GET /policies`. Each has its own scope, so
  // a group with only one of them still gets the other.
  //
  // The vault's view of revocations: when the list was last confirmed (the
  // signed time of the newest list applied, the same time staleness is
  // judged by; null before the first), the bound, and whether it is stale.
  const revocationsReadGuard = requireScope({
    ...options.controlPlaneAuth,
    scope: "revocations:read",
  });
  app.get("/revocations/freshness", { preHandler: revocationsReadGuard }, async () => {
    const { freshAsOf, stale } = revocation.status(clock.now());
    return { checkedAt: freshAsOf, stale, maxStalenessMs: revocation.staleAfterMs };
  });

  // Forged or broken passes refused in the last hour. Whoever may see
  // refusals in the audit log may see this count of the ones never written
  // there (ADR 0022 §6, scope decided in step 8a).
  const auditReadGuard = requireScope({ ...options.controlPlaneAuth, scope: "audit:read" });
  app.get("/refusals/forged-passes", { preHandler: auditReadGuard }, async () =>
    forgedPasses.read(clock.now()),
  );

  // Push endpoint the revocation service broadcasts to. Deliberately
  // unauthenticated at the transport level: the tombstone's own signature is
  // what is trusted, verified against the revocation service's published DID
  // document, so an unsigned or forged push is rejected here.
  app.post("/revocations", async (request, reply) => {
    const body = tombstoneSchema.safeParse(request.body);
    if (!body.success) {
      reply.code(400);
      return { error: "INVALID_INPUT" };
    }
    const accepted = await revocation.acceptTombstone(body.data.tombstone, clock.now());
    if (!accepted.ok) {
      reply.code(accepted.error.code === "INVALID_TOMBSTONE" ? 401 : 502);
      return { error: accepted.error };
    }
    reply.code(202);
    return { revoked: accepted.value };
  });

  // Control-plane writes are audited with who made them, allowed or refused
  // for a missing scope (ADR 0008 §7). A denial names no tool: the body
  // hasn't been validated, and unvalidated input doesn't go into evidence.
  const credentialsGuard = requireScope({
    ...options.controlPlaneAuth,
    scope: "credentials:write",
    onScopeDenied: (principal) =>
      auditReporter.report(
        controlPlaneEvent({
          principal,
          scope: "credentials:write",
          action: "credentials.store",
          decision: "deny",
        }),
      ),
  });
  app.post("/credentials", { preHandler: credentialsGuard }, async (request, reply) => {
    const body = storeCredentialSchema.safeParse(request.body);
    if (!body.success) {
      reply.code(400);
      return { error: "INVALID_INPUT" };
    }
    await storeToolCredential({ db, cipher, tool: body.data.tool, secret: body.data.secret });
    auditReporter.report(
      controlPlaneEvent({
        principal: principalOf(request),
        scope: "credentials:write",
        action: "credentials.store",
        decision: "allow",
        tool: body.data.tool,
      }),
    );
    reply.code(201);
    return { tool: body.data.tool };
  });

  // Admin-facing grant endpoint (build plan Phase 4: "simple allowlists per
  // agent × tool"). Deliberately no revoke-grant route yet — not required by
  // this phase's DONE criteria, and adding it speculatively would be exactly
  // the scope creep CLAUDE.md section 2 warns against.
  const policiesGuard = requireScope({
    ...options.controlPlaneAuth,
    scope: "policies:write",
    onScopeDenied: (principal) =>
      auditReporter.report(
        controlPlaneEvent({
          principal,
          scope: "policies:write",
          action: "policies.grant",
          decision: "deny",
        }),
      ),
  });
  app.post("/policies", { preHandler: policiesGuard }, async (request, reply) => {
    const body = grantPolicySchema.safeParse(request.body);
    if (!body.success) {
      reply.code(400);
      return { error: "INVALID_INPUT" };
    }
    const principal = principalOf(request);
    await grantToolAccess(db, body.data.agentId, body.data.tool, principal);
    auditReporter.report(
      controlPlaneEvent({
        principal,
        scope: "policies:write",
        action: "policies.grant",
        decision: "allow",
        agentDid: body.data.agentId,
        tool: body.data.tool,
      }),
    );
    reply.code(201);
    return { agentId: body.data.agentId, tool: body.data.tool };
  });

  // Reads grants back (ADR 0022 §1): the vault is the only reliable source, as
  // a grant can exist with no audit entry. Guarded from its first commit and
  // never open (§3); not audited, since a read changes nothing. It reads
  // `agent_policies` only and never returns a tool credential. The error is
  // `{ error: { code } }`, the shape the guard's own 401 has.
  const policiesReadGuard = requireScope({ ...options.controlPlaneAuth, scope: "policies:read" });
  app.get("/policies", { preHandler: policiesReadGuard }, async (request, reply) => {
    const query = listGrantsQuerySchema.safeParse(request.query);
    const after =
      query.success && query.data.cursor !== undefined
        ? decodeGrantCursor(query.data.cursor)
        : undefined;
    if (!query.success || after === null) {
      reply.code(400);
      return { error: { code: "INVALID_INPUT" } };
    }
    return listGrants(db, {
      ...(query.data.agent === undefined ? {} : { agentDid: query.data.agent }),
      ...(after === undefined ? {} : { after }),
      limit: query.data.limit ?? PAGE_LIMIT_DEFAULT,
    });
  });

  app.post("/tokens", async (request, reply) => {
    const body = issueTokenSchema.safeParse(request.body);
    if (!body.success) {
      reply.code(400);
      return { error: "INVALID_INPUT" };
    }
    const result = await issueToolToken({
      db,
      keyProvider,
      signingKeyId,
      agentCredential: body.data.credential as unknown as SignedCredential,
      tool: body.data.tool,
      action: body.data.action,
      now: clock.now(),
      revocation,
      trustedIssuer,
      proofOfPossession: {
        proof: body.data.proof,
        audience: tokensAudience,
        maxSkewSeconds: tokenProofMaxSkewSeconds,
        replayCache,
      },
      ...(body.data.delegation === undefined
        ? {}
        : { delegation: { chain: body.data.delegation, limits: delegationLimits } }),
    });
    if (!result.ok) {
      if (isForgedPassAtIssue(result.error)) forgedPasses.record(clock.now());
      // Only these codes are genuine authorization decisions about a
      // confirmed identity; the rest (unknown tool, bad credential, signing
      // failure) are not attributable "did this agent's action" outcomes.
      // A refused chain names only the proven requester, never what the
      // chain claims (ADR 0020).
      const denial = deniedAtIssue(result.error, body.data.tool);
      if (denial !== undefined) {
        auditReporter.report({
          agentDid: denial.agentId,
          tool: body.data.tool,
          action: body.data.action,
          dataCategories: connectorsByTool.get(body.data.tool)?.dataCategories ?? [],
          policy: { rule: denial.rule, decision: "deny" },
          reason: denial.reason,
        });
      }
      reply.code(statusFor(result.error.code));
      return { error: result.error };
    }
    const { delegation, ...issued } = result.value;
    // A delegated token's issuance is recorded once, with the chain's whole
    // evidence; each call made with it then names the chain and this entry's
    // reference only (ADR 0020 §6, founder's decision 2026-11-09).
    if (delegation !== undefined) {
      auditReporter.report({
        agentDid: delegation.agentId,
        tool: body.data.tool,
        action: body.data.action,
        // Issuing a token touches no data; the calls made with it do.
        dataCategories: [],
        policy: { rule: `delegation:${body.data.tool}`, decision: "allow" },
        reason: "token issued under delegation",
        authorityChain: delegation.chain,
        delegationRef: delegation.ref,
        delegation: {
          root: {
            kind: delegation.root.kind,
            id: delegation.root.id,
            name: delegation.root.name,
            ...(delegation.root.via === undefined ? {} : { via: delegation.root.via }),
          },
          handOffs: delegation.handOffs,
          credentials: delegation.credentials,
          checkedAt: delegation.checkedAt,
        },
      });
    }
    // The agent gets its token only, not the evidence about other agents.
    return issued;
  });

  app.post("/call", async (request, reply) => {
    const body = callSchema.safeParse(request.body);
    if (!body.success) {
      reply.code(400);
      return { error: "INVALID_INPUT" };
    }
    const result = await invokeTool({
      db,
      cipher,
      connectors: connectorsByTool,
      token: body.data.token,
      vaultPublicKey,
      action: body.data.action,
      input: body.data.input,
      now: clock.now(),
      revocation,
      auditReporter,
    });
    if (!result.ok) {
      if (isForgedPassAtCall(result.error)) forgedPasses.record(clock.now());
      reply.code(statusFor(result.error.code));
      return { error: result.error };
    }
    return { result: result.value };
  });

  return app;
}

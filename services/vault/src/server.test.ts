import { randomUUID } from "node:crypto";
import type { SignedCredential } from "@custos/core";
import {
  buildHandOff,
  handOffHash,
  buildRegistrationRequest,
  buildTokenRequestProof,
  createLocalKeyProvider,
  generateKeyPair,
  createLocalSecretCipher,
  ok,
} from "@custos/core";
import {
  createMockDatabaseConnector,
  createMockSlackConnector,
  type Connector,
} from "@custos/connectors";
import { buildServer as buildIdentityServer, createDb as createIdentityDb } from "@custos/identity";
import {
  buildServer as buildRevocationServer,
  createDb as createRevocationDb,
} from "@custos/revocation";
import { mutableClock } from "@custos/testing";
import type { AuditEvent } from "@custos/audit-client";
import { auditEventSchema } from "@custos/contracts";
import { bearer, createTestControlPlane } from "@custos/testing/control-plane";
import type { FastifyInstance } from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { and, eq } from "drizzle-orm";
import { createDb } from "./db/client.js";
import { agentPolicies, toolCredentials } from "./db/schema.js";
import { buildServer } from "./server.js";
import { createRevocationCache, type RevocationCache } from "./revocation/cache.js";

const databaseUrl = process.env.DATABASE_URL ?? "postgres://custos:custos@localhost:5433/custos";
const vaultDb = createDb(databaseUrl);
const identityDb = createIdentityDb(databaseUrl);
const revocationDb = createRevocationDb(databaseUrl);
const cipher = createLocalSecretCipher(new Uint8Array(32).fill(11));

const controlPlane = createTestControlPlane(vaultDb);
let operatorKey: string;
let vaultServiceKey: string;
let identityServiceKey: string;
let revocationServiceKey: string;

beforeAll(async () => {
  operatorKey = await controlPlane.key("operator", [
    "credentials:write",
    "policies:write",
    "agents:revoke",
    "agents:register",
  ]);
  vaultServiceKey = await controlPlane.key("service", ["audit:write"]);
  identityServiceKey = await controlPlane.key("service", ["status:allocate", "audit:write"]);
  revocationServiceKey = await controlPlane.key("service", ["audit:write"]);
});

afterAll(async () => {
  await vaultDb.$client.end();
  await identityDb.$client.end();
  await revocationDb.$client.end();
});

/**
 * Stands in for the revocation service during registration, so vault tests
 * need only identity in-process. Indexes are unique per call.
 */
let nextStatusListIndex = 100_000;
const fakeStatusAllocator = {
  allocate: async () =>
    ok({
      statusListIndex: nextStatusListIndex++,
      statusListCredential: "http://127.0.0.1:4503/status/revocation",
    }),
};

/**
 * A revocation view that is fresh and empty — the Phase 2 baseline. The real
 * cache starts stale and denies everything until its first resync, which is
 * correct but is not what these tests are exercising.
 */
/** The agent's identity is its credential's subject; the issuer is the identity service (ADR 0007). */
function agentDidOf(credential: SignedCredential): string {
  return (credential.credentialSubject as { id: string }).id;
}

function testIssuerKey() {
  return {
    keyProvider: createLocalKeyProvider({ importedKeys: { issuer: new Uint8Array(32).fill(21) } }),
    keyId: "issuer",
  };
}

/** Each registered credential's private key, held by "the agent" for the tests below. */
const agentKeys = new WeakMap<SignedCredential, Uint8Array>();

/** The vault's default public /tokens URL — every proof below is addressed to it. */
const DEFAULT_TOKENS_URL = "http://localhost:4002/tokens";

/** A token request body proving possession of the credential's key, as the SDK sends it. */
async function tokenRequest(
  credential: SignedCredential,
  tool: string,
  action: string,
  options: {
    secretKey?: Uint8Array;
    audience?: string;
    now?: Date;
    /** Sign the proof for another request, to stand in for a captured one (ADR 0015). */
    signedFor?: { tool: string; action: string };
  } = {},
) {
  const secretKey = options.secretKey ?? agentKeys.get(credential);
  if (!secretKey) throw new Error("no key for this credential");
  const proof = await buildTokenRequestProof({
    audience: options.audience ?? DEFAULT_TOKENS_URL,
    secretKey,
    now: options.now ?? new Date(),
    request: options.signedFor ?? { tool, action },
  });
  return { tool, action, credential, proof };
}

/** Registers an agent against the identity service on `port`, proving possession of a fresh key. */
async function registerAgentAt(port: number): Promise<SignedCredential> {
  const request = await buildRegistrationRequest({
    audience: `did:web:127.0.0.1%3A${port}`,
    now: new Date(),
  });
  const response = await fetch(`http://127.0.0.1:${port}/agents`, {
    method: "POST",
    headers: { "content-type": "application/json", ...bearer(operatorKey) },
    body: JSON.stringify(request.body),
  });
  const { credential } = (await response.json()) as { credential: SignedCredential };
  agentKeys.set(credential, request.secretKey);
  return credential;
}

/** Agent-action audit events, without the control-plane events a test's setup produces. */
function agentEvents(events: readonly unknown[]): unknown[] {
  return events.filter((event) => (event as { principal?: unknown }).principal === undefined);
}

function freshEmptyRevocationCache(): RevocationCache {
  return {
    verdict: () => "ok",
    trackAgent: () => ok(undefined),
    isStale: () => false,
    staleAfterMs: 35_000,
    status: () => ({ revokedCount: 0, freshAsOf: new Date().toISOString(), stale: false }),
    acceptTombstone: async () => ok("noop"),
    resync: async () => ok(0),
  };
}

async function withRegisteredAgent<T>(
  port: number,
  run: (credential: SignedCredential) => Promise<T>,
): Promise<T> {
  const app: FastifyInstance = await buildIdentityServer({
    controlPlaneAuth: controlPlane.guard,
    serviceKey: identityServiceKey,
    db: identityDb,
    didDomain: `127.0.0.1:${port}`,
    issuerKey: testIssuerKey(),
    statusAllocator: fakeStatusAllocator,
  });
  await app.listen({ port, host: "127.0.0.1" });
  try {
    return await run(await registerAgentAt(port));
  } finally {
    await app.close();
  }
}

/**
 * Boots real identity, revocation, and vault instances in-process, wired
 * together exactly as production is (revocation URLs, no injected fakes),
 * so the vault's default `createRevocationCache` path and its `/revocations`
 * routes run for real rather than through `freshEmptyRevocationCache()`.
 */
async function withPhase3Stack<T>(
  ports: { readonly identity: number; readonly revocation: number; readonly vault: number },
  connectors: readonly Connector[],
  run: (stack: {
    readonly identityApp: FastifyInstance;
    readonly revocationApp: FastifyInstance;
    readonly vaultApp: FastifyInstance;
    readonly register: () => Promise<SignedCredential>;
    readonly revoke: (agentId: string, reason?: string) => Promise<Response>;
  }) => Promise<T>,
): Promise<T> {
  const revocationUrl = `http://127.0.0.1:${ports.revocation}`;
  const revocationIssuerDid = `did:web:127.0.0.1%3A${ports.revocation}`;
  const vaultUrl = `http://127.0.0.1:${ports.vault}`;

  const revocationApp: FastifyInstance = await buildRevocationServer({
    signingKey: testRevocationSigningKey(),
    controlPlaneAuth: controlPlane.guard,
    db: revocationDb,
    serviceKey: revocationServiceKey,
    didDomain: `127.0.0.1:${ports.revocation}`,
    subscriberUrls: [vaultUrl],
  });
  await revocationApp.listen({ port: ports.revocation, host: "127.0.0.1" });

  const identityApp: FastifyInstance = await buildIdentityServer({
    controlPlaneAuth: controlPlane.guard,
    serviceKey: identityServiceKey,
    db: identityDb,
    didDomain: `127.0.0.1:${ports.identity}`,
    issuerKey: testIssuerKey(),
    revocationUrl,
  });
  await identityApp.listen({ port: ports.identity, host: "127.0.0.1" });

  const vaultApp = await buildServer({
    controlPlaneAuth: controlPlane.guard,
    serviceKey: vaultServiceKey,
    db: vaultDb,
    cipher,
    connectors,
    revocationUrl,
    revocationIssuerDid,
    trustedIssuerDid: `did:web:127.0.0.1%3A${ports.identity}`,
    revocationResyncIntervalMs: 5_000,
  });
  await vaultApp.listen({ port: ports.vault, host: "127.0.0.1" });

  try {
    return await run({
      identityApp,
      revocationApp,
      vaultApp,
      register: () => registerAgentAt(ports.identity),
      revoke: async (agentId, reason) =>
        fetch(`${revocationUrl}/revocations`, {
          method: "POST",
          headers: { "content-type": "application/json", ...bearer(operatorKey) },
          body: JSON.stringify(reason ? { agentId, reason } : { agentId }),
        }),
    });
  } finally {
    await vaultApp.close();
    await identityApp.close();
    await revocationApp.close();
  }
}

describe("vault service", () => {
  it("responds to /health", async () => {
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      serviceKey: vaultServiceKey,
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
    });
    const response = await app.inject({ method: "GET", url: "/health" });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: "ok", service: "vault" });
  });

  // ADR 0022 §6: an identity service that cannot be reached is a Custos
  // fault, so it gets its own code and a 503, not "bad credential" and a 401.
  it("refuses with 503 UNVERIFIABLE_ISSUER, not a credential error, while the identity service is down", async () => {
    let registered: SignedCredential | undefined;
    await withRegisteredAgent(4529, async (credential) => {
      registered = credential;
    });
    if (registered === undefined) throw new Error("setup: no credential");
    // The identity service has stopped; this vault never fetched its key.
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      serviceKey: vaultServiceKey,
      db: vaultDb,
      cipher,
      trustedIssuerDid: registered.issuer,
      revocation: freshEmptyRevocationCache(),
      connectors: [createMockSlackConnector() as Connector],
    });
    const seed = await app.inject({
      method: "POST",
      url: "/credentials",
      headers: bearer(operatorKey),
      payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
    });
    expect(seed.statusCode).toBe(201);

    const response = await app.inject({
      method: "POST",
      url: "/tokens",
      payload: await tokenRequest(registered, "mock-slack", "post-message"),
    });

    expect(response.statusCode).toBe(503);
    expect(response.json().error.code).toBe("UNVERIFIABLE_ISSUER");
    expect(response.json().token).toBeUndefined();
  });

  it("runs the full Phase 2 lifecycle: request a token, call the tool, watch the token expire, request a fresh one", async () => {
    await withRegisteredAgent(4501, async (credential) => {
      const slack = createMockSlackConnector();
      const clock = mutableClock("2026-01-01T00:00:00Z");
      const app = await buildServer({
        controlPlaneAuth: controlPlane.guard,
        serviceKey: vaultServiceKey,
        db: vaultDb,
        cipher,
        trustedIssuerDid: credential.issuer,
        revocation: freshEmptyRevocationCache(),
        connectors: [slack as Connector],
        clock,
      });

      const seed = await app.inject({
        method: "POST",
        url: "/credentials",
        headers: bearer(operatorKey),
        payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
      });
      expect(seed.statusCode).toBe(201);

      const grant = await app.inject({
        method: "POST",
        url: "/policies",
        headers: bearer(operatorKey),
        payload: { agentId: agentDidOf(credential), tool: "mock-slack" },
      });
      expect(grant.statusCode).toBe(201);

      const tokenResponse = await app.inject({
        method: "POST",
        url: "/tokens",
        payload: await tokenRequest(credential, "mock-slack", "post-message", { now: clock.now() }),
      });
      expect(tokenResponse.statusCode).toBe(200);
      const { token, expiresAt } = tokenResponse.json();
      expect(expiresAt).toBe("2026-01-01T00:01:00.000Z");

      const callResponse = await app.inject({
        method: "POST",
        url: "/call",
        payload: { token, action: "post-message", input: { channel: "#general", text: "hi" } },
      });
      expect(callResponse.statusCode).toBe(200);
      expect(callResponse.json().result).toEqual({ id: "msg_1", channel: "#general", text: "hi" });
      expect(slack.messages).toHaveLength(1);
      // Dispossession: nothing the agent receives carries the tool's credential.
      expect(tokenResponse.body).not.toContain("xoxb-fake-bot-token");
      expect(callResponse.body).not.toContain("xoxb-fake-bot-token");

      // Advance past the token's 60s TTL: the same token must now be rejected.
      clock.set("2026-01-01T00:01:01Z");
      const expiredCall = await app.inject({
        method: "POST",
        url: "/call",
        payload: {
          token,
          action: "post-message",
          input: { channel: "#general", text: "too late" },
        },
      });
      expect(expiredCall.statusCode).toBe(401);
      expect(expiredCall.json().error).toEqual({ code: "INVALID_TOKEN", reason: "EXPIRED" });
      expect(slack.messages).toHaveLength(1);

      // A fresh token request succeeds — the agent must ask again, not reuse the old token.
      const freshTokenResponse = await app.inject({
        method: "POST",
        url: "/tokens",
        payload: await tokenRequest(credential, "mock-slack", "post-message", { now: clock.now() }),
      });
      expect(freshTokenResponse.statusCode).toBe(200);
      const freshCall = await app.inject({
        method: "POST",
        url: "/call",
        payload: {
          token: freshTokenResponse.json().token,
          action: "post-message",
          input: { channel: "#general", text: "back again" },
        },
      });
      expect(freshCall.statusCode).toBe(200);
      expect(slack.messages).toHaveLength(2);
    });
  });

  it("404s a token request for a tool with no stored credential", async () => {
    await withRegisteredAgent(4502, async (credential) => {
      const app = await buildServer({
        controlPlaneAuth: controlPlane.guard,
        serviceKey: vaultServiceKey,
        db: vaultDb,
        cipher,
        trustedIssuerDid: credential.issuer,
        revocation: freshEmptyRevocationCache(),
      });
      const response = await app.inject({
        method: "POST",
        url: "/tokens",
        payload: await tokenRequest(credential, "no-such-tool", "whatever"),
      });
      expect(response.statusCode).toBe(404);
    });
  });

  it("400s a malformed /call request", async () => {
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      serviceKey: vaultServiceKey,
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
    });
    const response = await app.inject({ method: "POST", url: "/call", payload: { action: "x" } });
    expect(response.statusCode).toBe(400);
  });

  it("400s a malformed /credentials request", async () => {
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      serviceKey: vaultServiceKey,
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
    });
    const response = await app.inject({
      method: "POST",
      url: "/credentials",
      headers: bearer(operatorKey),
      payload: { tool: "" },
    });
    expect(response.statusCode).toBe(400);
  });

  it("400s a malformed /tokens request", async () => {
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      serviceKey: vaultServiceKey,
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
    });
    const response = await app.inject({ method: "POST", url: "/tokens", payload: { tool: "x" } });
    expect(response.statusCode).toBe(400);
  });

  it("400s a malformed /policies request", async () => {
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      serviceKey: vaultServiceKey,
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
    });
    const response = await app.inject({
      method: "POST",
      url: "/policies",
      headers: bearer(operatorKey),
      payload: { tool: "x" },
    });
    expect(response.statusCode).toBe(400);
  });

  describe("authorization", () => {
    it("denies a token request for a verified agent with no policy grant", async () => {
      await withRegisteredAgent(4504, async (credential) => {
        const app = await buildServer({
          controlPlaneAuth: controlPlane.guard,
          serviceKey: vaultServiceKey,
          db: vaultDb,
          cipher,
          trustedIssuerDid: credential.issuer,
          revocation: freshEmptyRevocationCache(),
          connectors: [createMockSlackConnector()],
          auditReporter: { report: () => {} },
        });
        await app.inject({
          method: "POST",
          url: "/credentials",
          headers: bearer(operatorKey),
          payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
        });

        const response = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message"),
        });
        expect(response.statusCode).toBe(403);
        expect(response.json().error).toEqual({
          code: "POLICY_DENIED",
          agentId: agentDidOf(credential),
          tool: "mock-slack",
        });
      });
    });

    it("grants access via /policies, then allows the same agent/tool pair", async () => {
      await withRegisteredAgent(4505, async (credential) => {
        const app = await buildServer({
          controlPlaneAuth: controlPlane.guard,
          serviceKey: vaultServiceKey,
          db: vaultDb,
          cipher,
          trustedIssuerDid: credential.issuer,
          revocation: freshEmptyRevocationCache(),
          connectors: [createMockSlackConnector()],
        });
        await app.inject({
          method: "POST",
          url: "/credentials",
          headers: bearer(operatorKey),
          payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
        });
        const grant = await app.inject({
          method: "POST",
          url: "/policies",
          headers: bearer(operatorKey),
          payload: { agentId: agentDidOf(credential), tool: "mock-slack" },
        });
        expect(grant.statusCode).toBe(201);

        const response = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message"),
        });
        expect(response.statusCode).toBe(200);
      });
    });
  });

  describe("delegation (ADR 0020)", () => {
    it("issues a token under a chain, refuses one that does not cover the request, and audits only the requester", async () => {
      await withRegisteredAgent(4252, async (delegator) => {
        const delegate = await registerAgentAt(4252);
        const events: AuditEvent[] = [];
        const app = await buildServer({
          controlPlaneAuth: controlPlane.guard,
          db: vaultDb,
          cipher,
          trustedIssuerDid: delegator.issuer,
          revocation: freshEmptyRevocationCache(),
          connectors: [createMockSlackConnector()],
          auditReporter: { report: (event) => events.push(event) },
        });
        await app.inject({
          method: "POST",
          url: "/credentials",
          headers: bearer(operatorKey),
          payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
        });
        await app.inject({
          method: "POST",
          url: "/policies",
          headers: bearer(operatorKey),
          payload: { agentId: agentDidOf(delegator), tool: "mock-slack" },
        });
        const handOff = buildHandOff({
          from: agentDidOf(delegator),
          to: agentDidOf(delegate),
          grants: [{ tool: "mock-slack", actions: ["post-message"] }],
          depth: 0,
          now: new Date(),
          ttlSeconds: 600,
          secretKey: agentKeys.get(delegator)!,
        });
        const delegation = { handOffs: [handOff], credentials: [delegator] };

        const issued = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: { ...(await tokenRequest(delegate, "mock-slack", "post-message")), delegation },
        });
        expect(issued.statusCode).toBe(200);
        // The agent gets its token, not the evidence about other agents.
        expect(Object.keys(issued.json()).sort()).toEqual(["expiresAt", "token"]);
        const call = await app.inject({
          method: "POST",
          url: "/call",
          payload: {
            token: issued.json().token,
            action: "post-message",
            input: { channel: "#ops", text: "hi" },
          },
        });
        expect(call.statusCode).toBe(200);

        const refused = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: { ...(await tokenRequest(delegate, "mock-slack", "list-channels")), delegation },
        });
        expect(refused.statusCode).toBe(403);
        expect(refused.json().error).toEqual({
          code: "DELEGATION_DENIED",
          agentId: agentDidOf(delegate),
          reason: "NOT_COVERED",
        });

        const chain = [agentDidOf(delegator), agentDidOf(delegate)];
        const ref = handOffHash(handOff);
        const agentOnly = agentEvents(events);
        expect(agentOnly).toEqual([
          // Issuance: recorded once, with the chain's whole evidence (ADR 0020 §6).
          // It touches no data, so names no data category.
          {
            agentDid: agentDidOf(delegate),
            tool: "mock-slack",
            action: "post-message",
            dataCategories: [],
            policy: { rule: "delegation:mock-slack", decision: "allow" },
            reason: "token issued under delegation",
            authorityChain: chain,
            delegationRef: ref,
            delegation: {
              root: expect.objectContaining({ kind: "operator", name: expect.any(String) }),
              handOffs: [handOff],
              credentials: [delegator],
              checkedAt: expect.any(String),
            },
          },
          // The call: the chain and the link to the issuance entry only.
          {
            agentDid: agentDidOf(delegate),
            tool: "mock-slack",
            action: "post-message",
            dataCategories: ["messaging-content"],
            policy: { rule: "delegation:mock-slack", decision: "allow" },
            authorityChain: chain,
            delegationRef: ref,
          },
          {
            agentDid: agentDidOf(delegate),
            tool: "mock-slack",
            action: "list-channels",
            dataCategories: ["messaging-content"],
            policy: { rule: "delegation:mock-slack", decision: "deny" },
            reason: "delegation chain refused: NOT_COVERED",
          },
        ]);

        // A root grant recorded with no `via` (a key with no recorded origin)
        // is reported without one, not as null.
        await vaultDb
          .update(agentPolicies)
          .set({ grantedByVia: null })
          .where(
            and(
              eq(agentPolicies.agentDid, agentDidOf(delegator)),
              eq(agentPolicies.tool, "mock-slack"),
            ),
          );
        const again = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: { ...(await tokenRequest(delegate, "mock-slack", "post-message")), delegation },
        });
        expect(again.statusCode).toBe(200);
        const rootless = agentEvents(events).at(-1) as AuditEvent;
        expect(rootless.delegation?.root).not.toHaveProperty("via");

        // Every event the vault produced passes the audit service's own
        // contract, so none is refused there and lost.
        for (const event of events) {
          expect(auditEventSchema.safeParse(event).success).toBe(true);
        }
      });
    });

    it("400s a delegation that is not hand-offs and credentials", async () => {
      const app = await buildServer({
        controlPlaneAuth: controlPlane.guard,
        db: vaultDb,
        cipher,
        revocation: freshEmptyRevocationCache(),
        auditReporter: { report: () => {} },
      });
      const response = await app.inject({
        method: "POST",
        url: "/tokens",
        payload: {
          tool: "mock-slack",
          action: "post-message",
          credential: { issuer: "did:web:x" },
          proof: "p",
          delegation: { handOffs: "not-a-list", credentials: [] },
        },
      });
      expect(response.statusCode).toBe(400);
    });
  });

  describe("audit reporting", () => {
    it("reports a denied token request", async () => {
      await withRegisteredAgent(4506, async (credential) => {
        const events: unknown[] = [];
        const app = await buildServer({
          controlPlaneAuth: controlPlane.guard,
          serviceKey: vaultServiceKey,
          db: vaultDb,
          cipher,
          trustedIssuerDid: credential.issuer,
          revocation: freshEmptyRevocationCache(),
          connectors: [createMockSlackConnector()],
          auditReporter: { report: (event) => events.push(event) },
        });
        await app.inject({
          method: "POST",
          url: "/credentials",
          headers: bearer(operatorKey),
          payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
        });

        await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message"),
        });

        // Agent actions only; the setup's control-plane writes are covered below.
        expect(agentEvents(events)).toEqual([
          {
            agentDid: agentDidOf(credential),
            tool: "mock-slack",
            action: "post-message",
            dataCategories: ["messaging-content"],
            policy: { rule: "agent-tool-allowlist", decision: "deny" },
            reason: "no policy grant for this agent/tool pair",
          },
        ]);
      });
    });

    it("reports both an allowed and a denied tool call", async () => {
      await withRegisteredAgent(4507, async (credential) => {
        const events: unknown[] = [];
        const app = await buildServer({
          controlPlaneAuth: controlPlane.guard,
          serviceKey: vaultServiceKey,
          db: vaultDb,
          cipher,
          trustedIssuerDid: credential.issuer,
          revocation: freshEmptyRevocationCache(),
          connectors: [createMockSlackConnector()],
          auditReporter: { report: (event) => events.push(event) },
        });
        await app.inject({
          method: "POST",
          url: "/credentials",
          headers: bearer(operatorKey),
          payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
        });
        await app.inject({
          method: "POST",
          url: "/policies",
          headers: bearer(operatorKey),
          payload: { agentId: agentDidOf(credential), tool: "mock-slack" },
        });
        const tokenResponse = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message"),
        });
        const { token } = tokenResponse.json();

        await app.inject({
          method: "POST",
          url: "/call",
          payload: { token, action: "post-message", input: { channel: "#general", text: "hi" } },
        });
        // Reusing the same token for a mismatched action is a second, denied action.
        await app.inject({
          method: "POST",
          url: "/call",
          payload: { token, action: "delete-everything", input: {} },
        });

        // Agent actions only; the setup's control-plane writes are covered below.
        expect(agentEvents(events)).toEqual([
          {
            agentDid: agentDidOf(credential),
            tool: "mock-slack",
            action: "post-message",
            dataCategories: ["messaging-content"],
            policy: { rule: "scoped-token", decision: "allow" },
          },
          {
            agentDid: agentDidOf(credential),
            tool: "mock-slack",
            action: "delete-everything",
            dataCategories: [],
            policy: { rule: "token-scope", decision: "deny" },
            reason: 'token is scoped to action "post-message"',
          },
        ]);
      });
    });
  });

  it("502s when the underlying connector rejects the call", async () => {
    await withRegisteredAgent(4503, async (credential) => {
      const app = await buildServer({
        controlPlaneAuth: controlPlane.guard,
        serviceKey: vaultServiceKey,
        db: vaultDb,
        cipher,
        trustedIssuerDid: credential.issuer,
        revocation: freshEmptyRevocationCache(),
        connectors: [createMockDatabaseConnector()],
      });

      await app.inject({
        method: "POST",
        url: "/credentials",
        headers: bearer(operatorKey),
        payload: { tool: "mock-database", secret: "unused-by-the-mock" },
      });
      await app.inject({
        method: "POST",
        url: "/policies",
        headers: bearer(operatorKey),
        payload: { agentId: agentDidOf(credential), tool: "mock-database" },
      });
      const tokenResponse = await app.inject({
        method: "POST",
        url: "/tokens",
        payload: await tokenRequest(credential, "mock-database", "query"),
      });
      const { token } = tokenResponse.json();

      const callResponse = await app.inject({
        method: "POST",
        url: "/call",
        payload: { token, action: "query", input: { table: "no-such-table" } },
      });

      expect(callResponse.statusCode).toBe(502);
      expect(callResponse.json().error.code).toBe("UPSTREAM_ERROR");
    });
  });

  describe("proof of possession on /tokens (ADR 0007)", () => {
    async function vaultWithSlack(options: { publicUrl?: string } = {}) {
      return (credential: SignedCredential) =>
        buildServer({
          controlPlaneAuth: controlPlane.guard,
          serviceKey: vaultServiceKey,
          db: vaultDb,
          cipher,
          trustedIssuerDid: credential.issuer,
          revocation: freshEmptyRevocationCache(),
          connectors: [createMockSlackConnector()],
          auditReporter: { report: () => {} },
          ...options,
        });
    }

    async function grantedSlack(
      app: Awaited<ReturnType<typeof buildServer>>,
      credential: SignedCredential,
    ) {
      await app.inject({
        method: "POST",
        url: "/credentials",
        headers: bearer(operatorKey),
        payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
      });
      await app.inject({
        method: "POST",
        url: "/policies",
        headers: bearer(operatorKey),
        payload: { agentId: agentDidOf(credential), tool: "mock-slack" },
      });
    }

    it("400s a token request with no proof at all", async () => {
      await withRegisteredAgent(4508, async (credential) => {
        const app = await (await vaultWithSlack())(credential);
        const response = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: { tool: "mock-slack", action: "post-message", credential },
        });
        expect(response.statusCode).toBe(400);
      });
    });

    it("401s a copied credential presented without the agent's private key", async () => {
      await withRegisteredAgent(4509, async (credential) => {
        const app = await (await vaultWithSlack())(credential);
        await grantedSlack(app, credential);

        const response = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message", {
            secretKey: generateKeyPair().secretKey,
          }),
        });

        expect(response.statusCode).toBe(401);
        expect(response.json().error).toEqual({
          code: "INVALID_PROOF_OF_POSSESSION",
          reason: "SIGNATURE_INVALID",
        });
      });
    });

    it("401s a request whose proof was made for another tool or action (ADR 0015)", async () => {
      await withRegisteredAgent(4512, async (credential) => {
        const app = await (await vaultWithSlack())(credential);
        await grantedSlack(app, credential);

        const response = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message", {
            signedFor: { tool: "mock-slack", action: "delete-channel" },
          }),
        });

        expect(response.statusCode).toBe(401);
        expect(response.json().error).toEqual({
          code: "INVALID_PROOF_OF_POSSESSION",
          reason: "WRONG_REQUEST",
        });
        // No token was issued for it.
        expect(response.json()).not.toHaveProperty("token");
      });
    });

    it("400s a tool or action longer than a proof can bind (128 characters)", async () => {
      await withRegisteredAgent(4513, async (credential) => {
        const app = await (await vaultWithSlack())(credential);
        const response = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: {
            tool: "mock-slack",
            action: "a".repeat(129),
            credential,
            proof: "x.y",
          },
        });
        expect(response.statusCode).toBe(400);
      });
    });

    it("401s the same proof sent twice", async () => {
      await withRegisteredAgent(4510, async (credential) => {
        const app = await (await vaultWithSlack())(credential);
        await grantedSlack(app, credential);
        const payload = await tokenRequest(credential, "mock-slack", "post-message");

        const first = await app.inject({ method: "POST", url: "/tokens", payload });
        const replayed = await app.inject({ method: "POST", url: "/tokens", payload });

        expect(first.statusCode).toBe(200);
        expect(replayed.statusCode).toBe(401);
        expect(replayed.json().error.reason).toBe("REPLAYED");
      });
    });

    it("requires proofs addressed to the configured public URL, not the default", async () => {
      await withRegisteredAgent(4511, async (credential) => {
        const app = await (
          await vaultWithSlack({ publicUrl: "https://vault.custos.example" })
        )(credential);
        await grantedSlack(app, credential);

        const toDefault = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message"),
        });
        const toConfigured = await app.inject({
          method: "POST",
          url: "/tokens",
          payload: await tokenRequest(credential, "mock-slack", "post-message", {
            audience: "https://vault.custos.example/tokens",
          }),
        });

        expect(toDefault.statusCode).toBe(401);
        expect(toDefault.json().error.reason).toBe("WRONG_AUDIENCE");
        expect(toConfigured.statusCode).toBe(200);
      });
    });
  });

  describe("revocation", () => {
    it("reports a fresh-boot vault as stale before its first resync", async () => {
      // No revocationResyncIntervalMs: the real cache is built but never
      // synced, so it must not silently claim to know who is revoked.
      const app = await buildServer({
        controlPlaneAuth: controlPlane.guard,
        serviceKey: vaultServiceKey,
        db: vaultDb,
        cipher,
        revocationUrl: "http://127.0.0.1:1",
        revocationIssuerDid: "did:web:127.0.0.1%3A1",
      });
      const response = await app.inject({ method: "GET", url: "/revocations" });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ revokedCount: 0, freshAsOf: null, stale: true });
      // ADR 0022 §3: a revocations:read key sent before the route closes does no harm.
      const keyed = await app.inject({
        method: "GET",
        url: "/revocations",
        headers: bearer(await controlPlane.key("operator", ["revocations:read"])),
      });
      expect(keyed.statusCode).toBe(200);
      expect(keyed.json()).toEqual({ revokedCount: 0, freshAsOf: null, stale: true });
    });

    it(
      "cuts a revoked agent off within one call: token issuance denies it, " +
        "the tool adapter itself refuses it, and the vault reports it as revoked",
      async () => {
        const slack = createMockSlackConnector();
        await withPhase3Stack(
          { identity: 4601, revocation: 4602, vault: 4603 },
          [slack as Connector],
          async ({ vaultApp: app, register, revoke }) => {
            const credential = await register();
            // did:web:127.0.0.1%3A4601:agents:<uuid> — the id is the final
            // colon-separated segment.
            const agentId = agentDidOf(credential).split(":").pop()!;

            await app.inject({
              method: "POST",
              url: "/credentials",
              headers: bearer(operatorKey),
              payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
            });
            await app.inject({
              method: "POST",
              url: "/policies",
              headers: bearer(operatorKey),
              payload: { agentId: agentDidOf(credential), tool: "mock-slack" },
            });

            // Works before revocation.
            const tokenBefore = await app.inject({
              method: "POST",
              url: "/tokens",
              payload: await tokenRequest(credential, "mock-slack", "post-message"),
            });
            expect(tokenBefore.statusCode).toBe(200);

            const revokeResponse = await revoke(agentId, "compromised");
            expect(revokeResponse.status).toBe(200);
            const revoked = (await revokeResponse.json()) as {
              agentDid: string;
              broadcast: { delivered: number; failed: readonly string[] };
            };
            // The tombstone push is synchronous with this response: by the
            // time /revocations returns, the vault has already applied it.
            expect(revoked.broadcast).toEqual({ delivered: 1, failed: [] });

            // Postgres persists across test runs, so other revoked agents
            // from earlier runs may already be in this shared DB — only the
            // freshness and "at least this one" are guaranteed here.
            const statusAfter = await app.inject({ method: "GET", url: "/revocations" });
            const status = statusAfter.json() as { revokedCount: number; stale: boolean };
            expect(status.stale).toBe(false);
            expect(status.revokedCount).toBeGreaterThanOrEqual(1);

            // Token issuance now refuses the revoked agent.
            const tokenAfter = await app.inject({
              method: "POST",
              url: "/tokens",
              payload: await tokenRequest(credential, "mock-slack", "post-message"),
            });
            expect(tokenAfter.statusCode).toBe(403);
            expect(tokenAfter.json().error.code).toBe("AGENT_REVOKED");

            // The tool call with the pre-revocation token is also refused —
            // the hot path re-checks revocation on every call, not just at
            // issuance, so a 60s-old token cannot be used to dodge it.
            const callAfter = await app.inject({
              method: "POST",
              url: "/call",
              payload: {
                token: tokenBefore.json().token,
                action: "post-message",
                input: { channel: "#general", text: "should not arrive" },
              },
            });
            expect(callAfter.statusCode).toBe(403);
            expect(callAfter.json().error.code).toBe("AGENT_REVOKED");
            expect(slack.messages).toHaveLength(0);

            // "Adapters honour revocation": the fanout genuinely reached the
            // connector, which now refuses this agent even if called directly.
            const direct = await slack.call({
              action: "post-message",
              input: { channel: "#general", text: "direct" },
              credential: "xoxb-fake-bot-token",
              agentId: revoked.agentDid,
            });
            expect(direct.ok).toBe(false);
            if (!direct.ok) expect(direct.error.code).toBe("AGENT_REVOKED");
          },
        );
      },
    );

    it("400s a malformed tombstone push", async () => {
      const app = await buildServer({
        controlPlaneAuth: controlPlane.guard,
        serviceKey: vaultServiceKey,
        db: vaultDb,
        cipher,
        revocation: freshEmptyRevocationCache(),
      });
      const response = await app.inject({ method: "POST", url: "/revocations", payload: {} });
      expect(response.statusCode).toBe(400);
    });

    it("401s a tombstone that fails to verify", async () => {
      // The issuer's key is resolved before the signature is checked, so a
      // live revocation service is needed to reach the verify step at all.
      await withPhase3Stack(
        { identity: 4611, revocation: 4612, vault: 4613 },
        [],
        async ({ vaultApp }) => {
          const response = await vaultApp.inject({
            method: "POST",
            url: "/revocations",
            payload: { tombstone: "not-a-real-tombstone" },
          });
          expect(response.statusCode).toBe(401);
          expect(response.json().error.code).toBe("INVALID_TOMBSTONE");
        },
      );
    });

    it("502s a tombstone push when the issuer cannot be resolved to verify it", async () => {
      const app = await buildServer({
        controlPlaneAuth: controlPlane.guard,
        serviceKey: vaultServiceKey,
        db: vaultDb,
        cipher,
        revocationUrl: "http://127.0.0.1:1",
        revocationIssuerDid: "did:web:127.0.0.1%3A1",
      });
      const response = await app.inject({
        method: "POST",
        url: "/revocations",
        // Shape doesn't matter: the issuer key is resolved before the
        // signature is even checked, and that resolution fails first.
        payload: { tombstone: "claims.signature" },
      });
      expect(response.statusCode).toBe(502);
      expect(response.json().error.code).toBe("UNVERIFIABLE_ISSUER");
    });
  });
});

describe("vault control-plane authentication (ADR 0008)", () => {
  const UNAUTHORIZED = { error: { code: "UNAUTHORIZED" } };

  it("refuses /credentials and /policies without the right operator key, storing nothing", async () => {
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      serviceKey: vaultServiceKey,
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
    });
    const wrongScope = await controlPlane.key("operator", ["agents:revoke"]);
    const expired = await controlPlane.key("operator", ["credentials:write", "policies:write"], {
      expiresAt: new Date("2020-01-01T00:00:00Z"),
    });
    const service = await controlPlane.key("service", ["audit:write"]);
    const tool = `unauth-tool-${Date.now()}`;
    const agentId = `did:web:127.0.0.1%3A4999:agents:${Date.now()}`;

    for (const key of [undefined, wrongScope, expired, service]) {
      const headers = key ? bearer(key) : {};
      const stored = await app.inject({
        method: "POST",
        url: "/credentials",
        headers,
        payload: { tool, secret: "attacker-secret" },
      });
      const granted = await app.inject({
        method: "POST",
        url: "/policies",
        headers,
        payload: { agentId, tool },
      });
      for (const response of [stored, granted]) {
        expect(response.statusCode).toBe(401);
        expect(response.json()).toEqual(UNAUTHORIZED);
      }
    }
    const credentials = await vaultDb
      .select()
      .from(toolCredentials)
      .where(eq(toolCredentials.tool, tool));
    const policies = await vaultDb.select().from(agentPolicies).where(eq(agentPolicies.tool, tool));
    expect(credentials).toEqual([]);
    expect(policies).toEqual([]);
  });

  it("refuses to build without a service key when no audit reporter is injected", async () => {
    await expect(
      buildServer({ controlPlaneAuth: controlPlane.guard, db: vaultDb, cipher }),
    ).rejects.toThrow("serviceKey or mtlsFetch is required");
  });
});

describe("vault control-plane auditing (ADR 0008 §7)", () => {
  it("audits a stored credential and a grant with the operator who made them, and a scope denial", async () => {
    const events: AuditEvent[] = [];
    const app = await buildServer({
      controlPlaneAuth: controlPlane.guard,
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
      auditReporter: { report: (event) => events.push(event) },
    });
    const tool = `audited-tool-${Date.now()}`;
    const agentDid = `did:web:127.0.0.1%3A4998:agents:${Date.now()}`;
    await app.inject({
      method: "POST",
      url: "/credentials",
      headers: bearer(operatorKey),
      payload: { tool, secret: "never-audited-secret" },
    });
    await app.inject({
      method: "POST",
      url: "/policies",
      headers: bearer(operatorKey),
      payload: { agentId: agentDid, tool },
    });
    const revokeOnly = await controlPlane.key("operator", ["agents:revoke"]);
    await app.inject({
      method: "POST",
      url: "/credentials",
      headers: bearer(revokeOnly),
      payload: { tool, secret: "attacker" },
    });
    // Unauthenticated: logged, never audited.
    await app.inject({ method: "POST", url: "/policies", payload: { agentId: agentDid, tool } });

    const operator = {
      kind: "operator",
      id: expect.stringMatching(/^[0-9a-f]{16}$/),
      name: "test-operator",
    };
    expect(events).toEqual([
      {
        principal: operator,
        action: "credentials.store",
        dataCategories: [],
        policy: { rule: "control-plane-scope:credentials:write", decision: "allow" },
        tool,
      },
      {
        principal: operator,
        action: "policies.grant",
        dataCategories: [],
        policy: { rule: "control-plane-scope:policies:write", decision: "allow" },
        agentDid,
        tool,
      },
      {
        principal: operator,
        action: "credentials.store",
        dataCategories: [],
        policy: { rule: "control-plane-scope:credentials:write", decision: "deny" },
      },
    ]);
    expect(events[0]!.principal!.id).toBe(operatorKey.split("_")[2]);
    expect(events[2]!.principal!.id).toBe(revokeOnly.split("_")[2]);
    expect(JSON.stringify(events)).not.toContain("never-audited-secret");
    expect(JSON.stringify(events)).not.toContain(operatorKey);

    // The grant row names the same operator: the root of any delegation (ADR 0020 §1).
    const [grant] = await vaultDb
      .select()
      .from(agentPolicies)
      .where(and(eq(agentPolicies.agentDid, agentDid), eq(agentPolicies.tool, tool)));
    expect(grant).toMatchObject({
      grantedByKind: "operator",
      grantedById: operatorKey.split("_")[2],
      grantedByName: "test-operator",
      grantedByVia: "custos-admin",
    });
  });
});

function testRevocationSigningKey() {
  return {
    keyProvider: createLocalKeyProvider({ importedKeys: { signing: new Uint8Array(32).fill(61) } }),
    keyId: "signing",
  };
}

describe("GET /policies (ADR 0022 §1, §3: policies:read, never open)", () => {
  // A guard of its own, so this block's refused keys don't count towards
  // another block's lockout (ADR 0008 §8).
  const readPlane = createTestControlPlane(vaultDb);
  let readKey: string;
  let app: FastifyInstance;
  const events: AuditEvent[] = [];

  beforeAll(async () => {
    readKey = await readPlane.key("operator", ["policies:read"]);
    app = await buildServer({
      controlPlaneAuth: readPlane.guard,
      auditReporter: { report: (event) => events.push(event) },
      db: vaultDb,
      cipher,
      revocation: freshEmptyRevocationCache(),
    });
  });

  const agentDid = () => `did:web:policies-read.custos.example:agents:${randomUUID()}`;

  async function grant(agent: string, tool: string): Promise<void> {
    const response = await app.inject({
      method: "POST",
      url: "/policies",
      headers: bearer(operatorKey),
      payload: { agentId: agent, tool },
    });
    expect(response.statusCode).toBe(201);
  }

  /** `key: null` sends no key at all (an explicit `undefined` would take the default). */
  async function list(query = "", key: string | null = readKey) {
    return app.inject({
      method: "GET",
      url: `/policies${query}`,
      ...(key === null ? {} : { headers: bearer(key) }),
    });
  }

  type Page = {
    grants: { agentDid: string; tool: string; grantedBy: unknown; createdAt: string }[];
    nextCursor: string | null;
  };

  it.each([
    ["no key", async () => null],
    ["a malformed key", async () => "not-a-custos-key"],
    [
      "a wrong key (right id, wrong secret)",
      async () => `${readKey.split("_").slice(0, 3).join("_")}_${"x".repeat(43)}`,
    ],
    [
      "an expired key",
      async () =>
        readPlane.key("operator", ["policies:read"], {
          expiresAt: new Date("2020-01-01T00:00:00Z"),
        }),
    ],
    [
      "a key with every other operator scope but not policies:read",
      async () =>
        readPlane.key("operator", [
          "agents:register",
          "agents:revoke",
          "credentials:write",
          "policies:write",
          "audit:read",
          "revocations:read",
          "agents:read",
        ]),
    ],
  ])("refuses %s with the guard's one 401, showing nothing", async (_label, makeKey) => {
    const agent = agentDid();
    await grant(agent, "mock-database");
    const response = await list(`?agent=${encodeURIComponent(agent)}`, await makeKey());
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: { code: "UNAUTHORIZED" } });
    expect(response.body).not.toContain(agent);
    expect(response.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("shows an agent's grants: DID, tool, who granted it and when", async () => {
    const agent = agentDid();
    const before = Date.now();
    await grant(agent, "mock-slack");
    await grant(agent, "mock-database");

    const response = await list(`?agent=${encodeURIComponent(agent)}`);

    expect(response.statusCode).toBe(200);
    expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    const page = response.json() as Page;
    expect(page.nextCursor).toBeNull();
    expect(page.grants.map((g) => g.tool)).toEqual(["mock-database", "mock-slack"]);
    for (const shown of page.grants) {
      expect(Object.keys(shown).sort()).toEqual(["agentDid", "createdAt", "grantedBy", "tool"]);
      expect(shown).toMatchObject({
        agentDid: agent,
        grantedBy: { kind: "operator", id: operatorKey.split("_")[2], name: "test-operator" },
      });
      const createdAt = Date.parse(shown.createdAt);
      expect(createdAt).toBeGreaterThanOrEqual(before - 5_000);
      expect(createdAt).toBeLessThanOrEqual(Date.now() + 5_000);
    }
  });

  it("never returns a tool credential, its ciphertext or its nonce", async () => {
    const tool = `policies-read-hidden-tool-${randomUUID()}`;
    const secret = `SECRET-MARKER-${randomUUID()}`;
    const stored = await app.inject({
      method: "POST",
      url: "/credentials",
      headers: bearer(operatorKey),
      payload: { tool, secret },
    });
    expect(stored.statusCode).toBe(201);
    const agent = agentDid();
    await grant(agent, tool);
    const [row] = await vaultDb
      .select()
      .from(toolCredentials)
      .where(eq(toolCredentials.tool, tool));
    if (!row) throw new Error("test setup: credential not stored");

    const bodies = [
      (await list(`?agent=${encodeURIComponent(agent)}`)).body,
      (await list("?limit=200")).body,
    ];

    expect(JSON.parse(bodies[0]!).grants).toHaveLength(1);
    for (const body of bodies) {
      expect(body).not.toContain(secret);
      expect(body).not.toContain(row.ciphertext);
      expect(body).not.toContain(row.nonce);
    }
    // The agent's own page names nothing about how a credential is stored.
    expect(bodies[0]).not.toMatch(/secret|ciphertext|nonce/i);
  });

  it("shows a grant made before migration 0013 with grantedBy null", async () => {
    const agent = agentDid();
    await vaultDb.insert(agentPolicies).values({ agentDid: agent, tool: "mock-database" });
    const page = (await list(`?agent=${encodeURIComponent(agent)}`)).json() as Page;
    expect(page.grants).toHaveLength(1);
    expect(page.grants[0]!.grantedBy).toBeNull();
  });

  it("answers an agent with no grants with an empty list, not an error", async () => {
    const response = await list(`?agent=${encodeURIComponent(agentDid())}`);
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ grants: [], nextCursor: null });
  });

  it("pages one agent's grants with a limit and a cursor", async () => {
    const agent = agentDid();
    for (const tool of ["tool-a", "tool-b", "tool-c"]) await grant(agent, tool);
    const filter = `?agent=${encodeURIComponent(agent)}`;

    const first = (await list(`${filter}&limit=2`)).json() as Page;
    expect(first.grants.map((g) => g.tool)).toEqual(["tool-a", "tool-b"]);
    expect(first.nextCursor).toEqual(expect.any(String));

    const second = (await list(`${filter}&limit=2&cursor=${first.nextCursor}`)).json() as Page;
    expect(second.grants.map((g) => g.tool)).toEqual(["tool-c"]);
    expect(second.nextCursor).toBeNull();
  });

  it("pages the whole list without an agent: bounded pages, each grant once", async () => {
    const agent = agentDid();
    await grant(agent, "mock-database");
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const response = await list(`?limit=200${cursor === null ? "" : `&cursor=${cursor}`}`);
      expect(response.statusCode).toBe(200);
      const page = response.json() as Page;
      expect(page.grants.length).toBeLessThanOrEqual(200);
      seen.push(...page.grants.map((g) => JSON.stringify([g.agentDid, g.tool])));
      cursor = page.nextCursor;
    } while (cursor !== null);
    expect(new Set(seen).size).toBe(seen.length);
    expect(seen).toContain(JSON.stringify([agent, "mock-database"]));
  });

  it.each([
    ["a malformed DID", "?agent=not-a-did"],
    ["a DID with a newline", `?agent=${encodeURIComponent("did:web:x\n")}`],
    ["a page limit over the maximum", "?limit=201"],
    ["a page limit of 0", "?limit=0"],
    ["a page limit that is not a number", "?limit=ten"],
    ["a cursor that is not base64url", "?cursor=%21%21%21"],
    [
      "a cursor of the wrong shape",
      `?cursor=${Buffer.from(JSON.stringify({ agentDid: "did:web:x" })).toString("base64url")}`,
    ],
    ["a cursor that is not JSON", `?cursor=${Buffer.from("[nope").toString("base64url")}`],
    ["an oversized cursor", `?cursor=${"A".repeat(4097)}`],
    ["an unknown parameter", "?tool=mock-database"],
    ["a repeated parameter", "?limit=1&limit=2"],
  ])("refuses %s with 400 INVALID_INPUT", async (_label, query) => {
    const response = await list(query);
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: { code: "INVALID_INPUT" } });
  });

  it("is not audited: a read changes nothing (ADR 0022 §3)", async () => {
    events.length = 0;
    expect((await list("?limit=1")).statusCode).toBe(200);
    expect(events).toEqual([]);
  });
});

describe("dashboard reads of the vault's own state (ADR 0022 §3, §6)", () => {
  // A guard of its own, so this block's refused keys don't count towards
  // another block's lockout (ADR 0008 §8).
  const readPlane = createTestControlPlane(vaultDb);
  type Scopes = Parameters<typeof readPlane.key>[1];
  let auditReadKey: string;
  let revocationsReadKey: string;

  beforeAll(async () => {
    auditReadKey = await readPlane.key("operator", ["audit:read"]);
    revocationsReadKey = await readPlane.key("operator", ["revocations:read"]);
  });

  const allOperatorScopesBut = (scope: string): Scopes =>
    (
      [
        "agents:register",
        "agents:revoke",
        "credentials:write",
        "policies:write",
        "audit:read",
        "revocations:read",
        "policies:read",
        "agents:read",
      ] as const
    ).filter((s) => s !== scope);

  async function vault(options: { revocation?: RevocationCache; clock?: { now(): Date } } = {}) {
    return buildServer({
      controlPlaneAuth: readPlane.guard,
      auditReporter: { report: () => {} },
      db: vaultDb,
      cipher,
      revocation: options.revocation ?? freshEmptyRevocationCache(),
      connectors: [createMockSlackConnector()],
      ...(options.clock === undefined ? {} : { clock: options.clock }),
    });
  }

  async function forgedCount(app: FastifyInstance) {
    const response = await app.inject({
      method: "GET",
      url: "/refusals/forged-passes",
      headers: bearer(auditReadKey),
    });
    expect(response.statusCode).toBe(200);
    return response.json() as { lastHour: number; countingSince: string };
  }

  describe.each([
    ["/refusals/forged-passes", "audit:read"],
    ["/revocations/freshness", "revocations:read"],
  ] as const)("GET %s (%s)", (url, scope) => {
    it.each([
      ["no key", async () => null],
      ["a malformed key", async () => "not-a-custos-key"],
      [
        "an expired key",
        async () =>
          readPlane.key("operator", [scope], { expiresAt: new Date("2020-01-01T00:00:00Z") }),
      ],
      [
        "a key with every other operator scope but this one",
        async () => readPlane.key("operator", allOperatorScopesBut(scope)),
      ],
    ])("refuses %s with the guard's one 401, showing nothing", async (_label, makeKey) => {
      const app = await vault();
      const key = await makeKey();
      const response = await app.inject({
        method: "GET",
        url,
        ...(key === null ? {} : { headers: bearer(key) }),
      });
      expect(response.statusCode).toBe(401);
      expect(response.json()).toEqual({ error: { code: "UNAUTHORIZED" } });
      expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    });
  });

  it("answers the forged-pass count with audit:read alone, starting at zero", async () => {
    const clock = mutableClock("2026-11-29T14:01:00.000Z");
    const app = await vault({ clock });
    const response = await app.inject({
      method: "GET",
      url: "/refusals/forged-passes",
      headers: bearer(auditReadKey),
    });
    expect(response.statusCode).toBe(200);
    expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    expect(response.json()).toEqual({ lastHour: 0, countingSince: "2026-11-29T14:01:00.000Z" });
    // The other read's scope does not open this one.
    const other = await app.inject({
      method: "GET",
      url: "/refusals/forged-passes",
      headers: bearer(revocationsReadKey),
    });
    expect(other.statusCode).toBe(401);
  });

  it("counts a forged token at /call, and not a malformed body", async () => {
    const app = await vault();
    const forged = await app.inject({
      method: "POST",
      url: "/call",
      payload: { token: "forged.token", action: "post-message" },
    });
    expect(forged.statusCode).toBe(401);
    expect(forged.json().error.code).toBe("INVALID_TOKEN");
    expect((await forgedCount(app)).lastHour).toBe(1);

    const malformed = await app.inject({ method: "POST", url: "/call", payload: { action: "x" } });
    expect(malformed.statusCode).toBe(400);
    expect((await forgedCount(app)).lastHour).toBe(1);
  });

  it("counts a replayed proof and a stolen credential at /tokens, not POLICY_DENIED or ACTION_MISMATCH", async () => {
    await withRegisteredAgent(4701, async (credential) => {
      const app = await buildServer({
        controlPlaneAuth: readPlane.guard,
        auditReporter: { report: () => {} },
        db: vaultDb,
        cipher,
        trustedIssuerDid: credential.issuer,
        revocation: freshEmptyRevocationCache(),
        connectors: [createMockSlackConnector()],
      });
      const stored = await app.inject({
        method: "POST",
        url: "/credentials",
        headers: bearer(await readPlane.key("operator", ["credentials:write"])),
        payload: { tool: "mock-slack", secret: "xoxb-fake-bot-token" },
      });
      expect(stored.statusCode).toBe(201);

      // Not granted yet: POLICY_DENIED is audited, so it is not counted here.
      const denied = await app.inject({
        method: "POST",
        url: "/tokens",
        payload: await tokenRequest(credential, "mock-slack", "post-message"),
      });
      expect(denied.json().error.code).toBe("POLICY_DENIED");
      expect((await forgedCount(app)).lastHour).toBe(0);

      const granted = await app.inject({
        method: "POST",
        url: "/policies",
        headers: bearer(await readPlane.key("operator", ["policies:write"])),
        payload: { agentId: agentDidOf(credential), tool: "mock-slack" },
      });
      expect(granted.statusCode).toBe(201);
      const payload = await tokenRequest(credential, "mock-slack", "post-message");
      const first = await app.inject({ method: "POST", url: "/tokens", payload });
      expect(first.statusCode).toBe(200);
      expect((await forgedCount(app)).lastHour).toBe(0);

      const replayed = await app.inject({ method: "POST", url: "/tokens", payload });
      expect(replayed.json().error.reason).toBe("REPLAYED");
      expect((await forgedCount(app)).lastHour).toBe(1);

      const stolen = await app.inject({
        method: "POST",
        url: "/tokens",
        payload: await tokenRequest(credential, "mock-slack", "post-message", {
          secretKey: generateKeyPair().secretKey,
        }),
      });
      expect(stolen.json().error.reason).toBe("SIGNATURE_INVALID");
      expect((await forgedCount(app)).lastHour).toBe(2);

      // A genuine token presented for another action: audited, so not counted.
      const { token } = first.json() as { token: string };
      const mismatch = await app.inject({
        method: "POST",
        url: "/call",
        payload: { token, action: "delete-channel" },
      });
      expect(mismatch.json().error.code).toBe("ACTION_MISMATCH");
      expect((await forgedCount(app)).lastHour).toBe(2);
    });
  });

  it("a new vault (a restart) counts from zero, with its own start time", async () => {
    const before = await vault();
    await before.inject({ method: "POST", url: "/call", payload: { token: "x.y", action: "a" } });
    expect((await forgedCount(before)).lastHour).toBe(1);

    const after = await vault({ clock: mutableClock("2026-11-29T15:30:00.000Z") });
    expect(await forgedCount(after)).toEqual({
      lastHour: 0,
      countingSince: "2026-11-29T15:30:00.000Z",
    });
  });

  it("revocation freshness: not checked yet, then checked, then stale", async () => {
    const revocationApp: FastifyInstance = await buildRevocationServer({
      signingKey: testRevocationSigningKey(),
      controlPlaneAuth: controlPlane.guard,
      db: revocationDb,
      serviceKey: revocationServiceKey,
      didDomain: "127.0.0.1:4702",
      subscriberUrls: [],
    });
    await revocationApp.listen({ port: 4702, host: "127.0.0.1" });
    try {
      const cache = createRevocationCache({
        issuerDid: "did:web:127.0.0.1%3A4702",
        revocationUrl: "http://127.0.0.1:4702",
        maxStalenessMs: 30_000,
        maxClockSkewMs: 5_000,
      });
      const clock = mutableClock(new Date());
      const app = await vault({ revocation: cache, clock });
      const freshness = async () => {
        const response = await app.inject({
          method: "GET",
          url: "/revocations/freshness",
          headers: bearer(revocationsReadKey),
        });
        expect(response.statusCode).toBe(200);
        expect(response.headers["access-control-allow-origin"]).toBeUndefined();
        return response.json() as {
          checkedAt: string | null;
          stale: boolean;
          maxStalenessMs: number;
        };
      };

      // Before the first sync: no time is invented.
      expect(await freshness()).toEqual({ checkedAt: null, stale: true, maxStalenessMs: 35_000 });

      const syncedAt = clock.now();
      expect((await cache.resync(syncedAt)).ok).toBe(true);
      const checked = await freshness();
      expect(checked.stale).toBe(false);
      expect(checked.checkedAt).not.toBeNull();
      const checkedAt = new Date(checked.checkedAt as string).getTime();
      expect(checkedAt).toBeLessThanOrEqual(syncedAt.getTime());
      expect(syncedAt.getTime() - checkedAt).toBeLessThan(2_000);

      // Past the bound (staleness plus clock skew) with no newer list: stale.
      clock.set(new Date(checkedAt + 35_001));
      expect(await freshness()).toEqual({
        checkedAt: checked.checkedAt,
        stale: true,
        maxStalenessMs: 35_000,
      });
    } finally {
      await revocationApp.close();
    }
  });
});

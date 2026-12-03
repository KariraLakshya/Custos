import { randomUUID } from "node:crypto";
import { Writable } from "node:stream";
import { buildServer as buildAuditServer, createDb as createAuditDb } from "@custos/audit";
import {
  createLocalKeyProvider,
  createLocalSecretCipher,
  publicKeyToMultibase,
} from "@custos/core";
import {
  buildServer as buildIdentityServer,
  createDb as createIdentityDb,
  createLoginTransactions,
  createOperatorSso,
  discoverProvider,
  parseGroupScopes,
  parseReturnUrls,
} from "@custos/identity";
import {
  buildServer as buildRevocationServer,
  createDb as createRevocationDb,
} from "@custos/revocation";
import { createApiKeyStore } from "@custos/control-plane-auth";
import { createTestControlPlane } from "@custos/testing/control-plane";
import { startTestOidcProvider, type TestOidcProvider } from "@custos/testing/oidc-provider";
import { buildServer as buildVaultServer, createDb as createVaultDb } from "@custos/vault";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dashboardConfig, loadDashboardEnv } from "./env.js";
import { buildServer, PENDING_COOKIE, SESSION_COOKIE } from "./server.js";

/**
 * The dashboard back end against the real services and a real Postgres
 * (CLAUDE.md §7): identity's real company sign-in (an in-test OIDC provider
 * stands in for the company login), and real vault, revocation and audit
 * services answering the dashboard's keyed reads.
 */

const PORTS = { identity: 4981, vault: 4982, revocation: 4983, audit: 4984, dashboard: 4985 };
const url = (port: number) => `http://127.0.0.1:${port}`;
const DASHBOARD = url(PORTS.dashboard);
const RETURN_TO = `${DASHBOARD}/login/done`;
const AUDIT_SEED = new Uint8Array(32).fill(81);

const databaseUrl = process.env.DATABASE_URL ?? "postgres://custos:custos@localhost:5433/custos";
const identityDb = createIdentityDb(databaseUrl);
const vaultDb = createVaultDb(databaseUrl);
const revocationDb = createRevocationDb(databaseUrl);
const auditDb = createAuditDb(databaseUrl);
const controlPlane = createTestControlPlane(identityDb);

let oidc: TestOidcProvider;
const apps: { close(): Promise<unknown> }[] = [];
const logLines: string[] = [];

beforeAll(async () => {
  oidc = await startTestOidcProvider();
  const identityServiceKey = await controlPlane.key("service", ["status:allocate", "audit:write"]);
  const revocationServiceKey = await controlPlane.key("service", ["audit:write"]);
  const vaultServiceKey = await controlPlane.key("service", ["audit:write"]);

  const audit = await buildAuditServer({
    db: auditDb,
    controlPlaneAuth: controlPlane.guard,
    didDomain: `127.0.0.1:${PORTS.audit}`,
    signingKey: {
      keyProvider: createLocalKeyProvider({ importedKeys: { audit: AUDIT_SEED } }),
      keyId: "audit",
    },
  });
  await audit.listen({ port: PORTS.audit, host: "127.0.0.1" });
  apps.push(audit);

  const revocation = await buildRevocationServer({
    db: revocationDb,
    controlPlaneAuth: controlPlane.guard,
    serviceKey: revocationServiceKey,
    auditUrl: url(PORTS.audit),
    didDomain: `127.0.0.1:${PORTS.revocation}`,
    subscriberUrls: [url(PORTS.vault)],
    signingKey: {
      keyProvider: createLocalKeyProvider({
        importedKeys: { signing: new Uint8Array(32).fill(82) },
      }),
      keyId: "signing",
    },
  });
  await revocation.listen({ port: PORTS.revocation, host: "127.0.0.1" });
  apps.push(revocation);

  const config = await discoverProvider({
    issuer: oidc.issuer,
    clientId: "custos-identity",
    clientSecret: "test-secret",
    allowHttp: true,
  });
  const groupScopes = parseGroupScopes(
    JSON.stringify({
      "custos-admins": [
        "agents:register",
        "agents:revoke",
        "policies:write",
        "audit:read",
        "revocations:read",
        "policies:read",
        "agents:read",
      ],
      auditors: ["audit:read"],
    }),
  );
  const returnUrls = parseReturnUrls(JSON.stringify([RETURN_TO]));
  if (!groupScopes.ok || !returnUrls.ok) throw new Error("test configuration");
  const clock = { now: () => new Date() };
  const identity = await buildIdentityServer({
    db: identityDb,
    controlPlaneAuth: controlPlane.guard,
    serviceKey: identityServiceKey,
    auditUrl: url(PORTS.audit),
    revocationUrl: url(PORTS.revocation),
    didDomain: `127.0.0.1:${PORTS.identity}`,
    issuerKey: {
      keyProvider: createLocalKeyProvider({
        importedKeys: { issuer: new Uint8Array(32).fill(83) },
      }),
      keyId: "issuer",
    },
    operatorSso: ({ report, log }) =>
      createOperatorSso({
        config,
        redirectUrl: `${url(PORTS.identity)}/operator/callback`,
        groupScopes: groupScopes.value,
        returnUrls: returnUrls.value,
        sessionMs: 3_600_000,
        keys: createApiKeyStore(identityDb),
        transactions: createLoginTransactions({ clock }),
        clock,
        report,
        log,
      }),
  });
  await identity.listen({ port: PORTS.identity, host: "127.0.0.1" });
  apps.push(identity);

  const vault = await buildVaultServer({
    db: vaultDb,
    controlPlaneAuth: controlPlane.guard,
    serviceKey: vaultServiceKey,
    cipher: createLocalSecretCipher(new Uint8Array(32).fill(84)),
    connectors: [],
    revocationUrl: url(PORTS.revocation),
    revocationIssuerDid: `did:web:127.0.0.1%3A${PORTS.revocation}`,
    trustedIssuerDid: `did:web:127.0.0.1%3A${PORTS.identity}`,
    publicUrl: url(PORTS.vault),
    auditUrl: url(PORTS.audit),
  });
  await vault.listen({ port: PORTS.vault, host: "127.0.0.1" });
  apps.push(vault);

  const sealKey = publicKeyToMultibase(
    await createLocalKeyProvider({ importedKeys: { audit: AUDIT_SEED } }).getPublicKey("audit"),
  );
  const dashboard = await buildServer({
    config: dashboardConfig(
      loadDashboardEnv({
        PORT: String(PORTS.dashboard),
        LOG_LEVEL: "info",
        DASHBOARD_PUBLIC_URL: DASHBOARD,
        DASHBOARD_IDENTITY_URL: url(PORTS.identity),
        DASHBOARD_VAULT_URL: url(PORTS.vault),
        DASHBOARD_REVOCATION_URL: url(PORTS.revocation),
        DASHBOARD_AUDIT_URL: url(PORTS.audit),
        DASHBOARD_IDENTITY_ISSUER_DID: `did:web:127.0.0.1%3A${PORTS.identity}`,
        DASHBOARD_AUDIT_SEAL_KEYS: sealKey,
      }),
    ),
    logDestination: new Writable({
      write(chunk, _encoding, callback) {
        logLines.push(String(chunk));
        callback();
      },
    }),
  });
  await dashboard.listen({ port: PORTS.dashboard, host: "127.0.0.1" });
  apps.push(dashboard);
});

afterAll(async () => {
  for (const app of apps.reverse()) await app.close();
  await oidc?.close();
  await identityDb.$client.end();
  await vaultDb.$client.end();
  await revocationDb.$client.end();
  await auditDb.$client.end();
  // Five servers and four pools close here; under a full parallel run this
  // once took longer than the default 30 s hook timeout.
}, 90_000);

/** The page's Sign in button: a same-origin form POST. */
const pressSignIn = () =>
  fetch(`${DASHBOARD}/login`, {
    method: "POST",
    headers: { origin: DASHBOARD, "content-type": "application/x-www-form-urlencoded" },
    body: "",
    redirect: "manual",
  });

const cookiesOf = (response: Response) => response.headers.getSetCookie();
const pairOf = (cookies: string[], name: string) =>
  cookies.find((c) => c.startsWith(`${name}=`) && !c.startsWith(`${name}=;`))?.split(";")[0];

/** A person signs in through the browser: the dashboard, the company login, identity, back. */
async function signIn(groups: string[]): Promise<{ session?: string; done: Response }> {
  const login = await pressSignIn();
  expect(login.status).toBe(303);
  const pending = pairOf(cookiesOf(login), PENDING_COOKIE)!;
  expect(pending).toBeDefined();
  const authorization = new URL(login.headers.get("location")!);
  expect(authorization.origin).toBe(oidc.issuer);

  const now = Math.floor(Date.now() / 1000);
  oidc.respondWith({
    iss: oidc.issuer,
    aud: "custos-identity",
    sub: `person-${randomUUID()}`,
    email: "alice@company.com",
    groups,
    nonce: authorization.searchParams.get("nonce"),
    iat: now,
    exp: now + 300,
  });
  const callback = await fetch(
    `${url(PORTS.identity)}/operator/callback?code=c&state=${authorization.searchParams.get("state")}`,
    { redirect: "manual" },
  );
  expect(callback.status).toBe(303);
  const back = new URL(callback.headers.get("location")!);
  expect(`${back.origin}${back.pathname}`).toBe(RETURN_TO);
  const done = await fetch(back, { headers: { cookie: pending }, redirect: "manual" });
  const session = pairOf(cookiesOf(done), SESSION_COOKIE);
  return session === undefined ? { done } : { session, done };
}

const api = (path: string, session?: string) =>
  fetch(`${DASHBOARD}${path}`, session === undefined ? {} : { headers: { cookie: session } });

describe("the dashboard against the real services", () => {
  it("signs in with the pending cookie and the one-time code, then reads every view", async () => {
    const { session, done } = await signIn(["custos-admins"]);
    expect(done.status).toBe(200);
    expect(session).toBeDefined();

    const me = (await (await api("/api/session", session)).json()) as Record<string, unknown>;
    // Identity hands the dashboard the group's read scopes only (ADR 0022 §4).
    expect(me).toMatchObject({
      person: "alice@company.com",
      scopes: ["audit:read", "revocations:read", "policies:read", "agents:read"],
    });

    const now = (await (await api("/api/now", session)).json()) as {
      headline: { tone: string; text: string; detail: string };
      services: { name: string; tone: string }[];
      cutOff: { state: string };
    };
    expect(now.services.map((s) => `${s.name}:${s.tone}`)).toEqual([
      "identity:grey",
      "vault:grey",
      "revocation:grey",
      "audit:grey",
    ]);
    expect(now.cutOff.state).toBe("ok");
    // The audit log holds the sign-in itself; the dashboard checks it with its configured key.
    const proof = (await (await api("/api/proof", session)).json()) as {
      result: { headline: string };
      entries: { state: string; data: { items: { sentence: string }[] } };
    };
    expect(proof.result.headline).toBe("✓ Verified");
    expect((await api("/api/who", session)).status).toBe(200);
    expect((await api("/api/first-visit", session)).status).toBe(200);

    const logged = logLines.join("");
    expect(logged).not.toContain(session!.split("=")[1]!);
    expect(logged).not.toMatch(/custos_operator_/);
    expect(logged).not.toMatch(/\?code=/);
  });

  it("a group with audit:read only sees grey words for the rest, never All clear (branch C)", async () => {
    const { session } = await signIn(["auditors"]);
    const now = (await (await api("/api/now", session)).json()) as {
      headline: { tone: string; text: string };
      forged: { text: string } | null;
    };
    expect(now.headline.tone).not.toBe("green");
    expect(now.headline.text).not.toContain("All clear");
    const who = (await (await api("/api/who", session)).json()) as { table: { state: string } };
    expect(who.table.state).toBe("forbidden");
  });

  it("a person in no mapped group gets words and no session (branch B)", async () => {
    const { session, done } = await signIn(["nobody-here"]);
    expect(session).toBeUndefined();
    expect(done.status).toBe(401);
    expect(await done.text()).toContain("none of your company groups is allowed");
  });

  it("signed out, every /api route answers 401; sign-out needs the dashboard's own Origin", async () => {
    for (const path of ["/api/session", "/api/now", "/api/who", "/api/proof", "/api/first-visit"]) {
      expect((await api(path)).status).toBe(401);
    }
    const { session } = await signIn(["custos-admins"]);
    const refused = await fetch(`${DASHBOARD}/logout`, {
      method: "POST",
      headers: { cookie: session!, origin: "http://evil.test" },
      redirect: "manual",
    });
    expect(refused.status).toBe(403);
    expect((await api("/api/session", session)).status).toBe(200);
    const out = await fetch(`${DASHBOARD}/logout`, {
      method: "POST",
      headers: { cookie: session!, origin: DASHBOARD },
      redirect: "manual",
    });
    expect(out.status).toBe(303);
    expect((await api("/api/now", session)).status).toBe(401);
  });

  it("a code brought back to a browser without the pending cookie releases nothing", async () => {
    const login = await pressSignIn();
    const authorization = new URL(login.headers.get("location")!);
    const now = Math.floor(Date.now() / 1000);
    oidc.respondWith({
      iss: oidc.issuer,
      aud: "custos-identity",
      sub: `victim-${randomUUID()}`,
      email: "victim@company.com",
      groups: ["custos-admins"],
      nonce: authorization.searchParams.get("nonce"),
      iat: now,
      exp: now + 300,
    });
    const callback = await fetch(
      `${url(PORTS.identity)}/operator/callback?code=c&state=${authorization.searchParams.get("state")}`,
      { redirect: "manual" },
    );
    // The victim's browser follows the link, without the attacker's cookie.
    const done = await fetch(callback.headers.get("location")!, { redirect: "manual" });
    expect(done.status).toBe(401);
    expect(pairOf(cookiesOf(done), SESSION_COOKIE)).toBeUndefined();
  });
});

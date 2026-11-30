import { createServer, type Server, type Socket } from "node:net";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { dashboardConfig, loadDashboardEnv, type DashboardConfig } from "./env.js";
import { apiRoutesOf, buildServer, PENDING_COOKIE, SESSION_COOKIE } from "./server.js";
import { PENDING_TTL_MS, READ_SCOPES } from "./sessions.js";
import { loadFixture, type Fixture } from "./views/test-fixtures.js";

/**
 * The dashboard's back end against stand-in services (a fake `fetch`), so
 * every branch can be forced: sign-in with the pending cookie and the
 * one-time code, sessions, the signed-out rule, scopes, timeouts, caching
 * and the seal key. `sign-in.integration.test.ts` runs the same path
 * against the real services.
 */

const clean = loadFixture("clean");
const SEAL_KEY = clean.didDocuments.audit.verificationMethod[0]!.publicKeyMultibase;
const OTHER_KEY = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const KEY = "custos_operator_0123456789abcdef_THISISTHESESSIONKEYNOTFORBROWSERS";
const ORIGIN = "http://localhost:4005";
const HOST = { host: "localhost:4005" };
const URLS = {
  DASHBOARD_IDENTITY_URL: "http://identity.test",
  DASHBOARD_VAULT_URL: "http://vault.test",
  DASHBOARD_REVOCATION_URL: "http://revocation.test",
  DASHBOARD_AUDIT_URL: "http://audit.test",
};

function configWith(env: Record<string, string> = {}): DashboardConfig {
  return dashboardConfig(
    loadDashboardEnv({
      LOG_LEVEL: "info",
      DASHBOARD_AUDIT_SEAL_KEYS: SEAL_KEY,
      DASHBOARD_READ_TIMEOUT_MS: "300",
      ...URLS,
      ...env,
    }),
  );
}

interface Call {
  readonly method: string;
  readonly url: URL;
  readonly authorization: string | null;
  readonly body: string | undefined;
}
type Handler = (url: URL, body: unknown) => Response | Promise<Response>;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** The four services, answering from a recorded fixture; any route can be replaced. */
function fakeServices(fixture: Fixture = clean) {
  const calls: Call[] = [];
  const logins = new Map<string, { code: string; used: boolean }>();
  let counter = 0;
  const release = {
    name: "alice@company.com",
    scopes: [...READ_SCOPES] as string[],
    expiresAt: "2026-11-20T22:10:00.000Z",
  };
  const routes = new Map<string, Handler>([
    [
      "POST http://identity.test/operator/login",
      () => {
        counter += 1;
        const loginId = counter.toString(16).padStart(32, "0");
        logins.set(loginId, { code: Buffer.alloc(32, counter).toString("base64url"), used: false });
        return json(201, { loginId, authorizationUrl: `http://login.test/auth?login=${loginId}` });
      },
    ],
    ["GET http://identity.test/agents", () => json(200, { ...fixture.agents, nextCursor: null })],
    ["GET http://vault.test/policies", () => json(200, { ...fixture.policies, nextCursor: null })],
    [
      "GET http://vault.test/revocations/freshness",
      () =>
        json(200, { checkedAt: "2026-11-20T14:09:57.000Z", stale: false, maxStalenessMs: 65_000 }),
    ],
    [
      "GET http://vault.test/refusals/forged-passes",
      () => json(200, { lastHour: 3, countingSince: "2026-11-20T09:00:00.000Z" }),
    ],
    ["GET http://revocation.test/revocations", () => json(200, fixture.revocations)],
    ["GET http://audit.test/.well-known/did.json", () => json(200, fixture.didDocuments.audit)],
    ["GET http://audit.test/records", () => json(200, fixture.audit)],
  ]);
  for (const origin of ["identity", "vault", "revocation", "audit"]) {
    routes.set(`GET http://${origin}.test/health`, () => json(200, { status: "ok" }));
  }

  const fakeFetch = async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const method = init.method ?? "GET";
    const body = typeof init.body === "string" ? init.body : undefined;
    calls.push({
      method,
      url,
      authorization: new Headers(init.headers).get("authorization"),
      body,
    });
    if (url.hostname === "127.0.0.1") return fetch(url, init);
    const release_ = /^\/operator\/login\/([0-9a-f]{32})\/release$/.exec(url.pathname);
    if (method === "POST" && url.hostname === "identity.test" && release_) {
      const login = logins.get(release_[1]!);
      const sent = (JSON.parse(body ?? "{}") as { loginCode?: string }).loginCode;
      if (login === undefined || login.used || sent !== login.code) {
        if (login) login.used = true;
        return json(401, { error: { code: "INVALID_LOGIN_CODE" } });
      }
      login.used = true;
      return json(200, { operatorKey: KEY, ...release });
    }
    const handler = routes.get(`${method} ${url.origin}${url.pathname}`);
    if (handler === undefined) return json(404, { error: "NOT_FOUND" });
    return handler(url, body === undefined ? undefined : JSON.parse(body));
  };

  return {
    fetch: fakeFetch as typeof fetch,
    calls,
    release,
    route(key: string, handler: Handler) {
      routes.set(key, handler);
    },
    codeOf(loginId: string) {
      return logins.get(loginId)?.code;
    },
    lastLoginId() {
      return [...logins.keys()].at(-1)!;
    },
    count(path: string) {
      return calls.filter((c) => `${c.url.origin}${c.url.pathname}` === path).length;
    },
  };
}

function setCookies(response: { headers: Record<string, unknown> }): string[] {
  const value = response.headers["set-cookie"];
  return value === undefined ? [] : Array.isArray(value) ? (value as string[]) : [String(value)];
}
function cookieNamed(response: { headers: Record<string, unknown> }, name: string) {
  return setCookies(response).find((c) => c.startsWith(`${name}=`) && !c.startsWith(`${name}=;`));
}
const pair = (setCookie: string) => setCookie.split(";")[0]!;

function capture() {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk));
      callback();
    },
  });
  return { stream, text: () => lines.join("") };
}

function clockAt(iso: string) {
  let now = Date.parse(iso);
  return {
    now: () => new Date(now),
    advance(ms: number) {
      now += ms;
    },
  };
}

let open: { close(): Promise<unknown> }[] = [];
afterEach(async () => {
  for (const app of open) await app.close();
  open = [];
});

async function dashboard(
  options: {
    readonly env?: Record<string, string>;
    readonly fake?: ReturnType<typeof fakeServices>;
    readonly maxPending?: number;
    readonly maxSessions?: number;
  } = {},
) {
  const fake = options.fake ?? fakeServices();
  const clock = clockAt(clean.now);
  const log = capture();
  const app = await buildServer({
    config: configWith(options.env),
    fetch: fake.fetch,
    clock,
    logDestination: log.stream,
    ...(options.maxPending === undefined ? {} : { maxPending: options.maxPending }),
    ...(options.maxSessions === undefined ? {} : { maxSessions: options.maxSessions }),
  });
  open.push(app);
  const get = (url: string, cookie?: string, headers: Record<string, string> = {}) =>
    app.inject({
      method: "GET",
      url,
      headers: { ...HOST, ...(cookie === undefined ? {} : { cookie }), ...headers },
    });
  /** The page's Sign in button: a same-origin form POST. */
  const press = (headers: Record<string, string> = {}) =>
    app.inject({
      method: "POST",
      url: "/login",
      headers: {
        ...HOST,
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        ...headers,
      },
      payload: "",
    });
  /** Starts a sign-in: the browser's pending cookie and the login identity started. */
  const start = async () => {
    const response = await press();
    expect(response.statusCode).toBe(303);
    const pending = cookieNamed(response, PENDING_COOKIE);
    expect(pending).toBeDefined();
    const loginId = fake.lastLoginId();
    return { response, pending: pair(pending!), loginId, code: fake.codeOf(loginId)! };
  };
  /** A whole sign-in; returns the session cookie pair. */
  const signIn = async () => {
    const { pending, code } = await start();
    const done = await get(`/login/done?code=${code}`, pending);
    expect(done.statusCode).toBe(200);
    const session = cookieNamed(done, SESSION_COOKIE);
    expect(session).toBeDefined();
    return pair(session!);
  };
  return { app, fake, clock, log, get, press, start, signIn };
}

describe("sign-in (ADR 0022 §4)", () => {
  it("starts at identity with the dashboard's exact return address and a pending cookie", async () => {
    const { fake, start } = await dashboard();
    const { response } = await start();
    const login = fake.calls.find((c) => c.url.pathname === "/operator/login")!;
    expect(JSON.parse(login.body!)).toEqual({ returnTo: "http://localhost:4005/login/done" });
    expect(response.headers.location).toMatch(/^http:\/\/login\.test\/auth\?login=/);
    const pending = cookieNamed(response, PENDING_COOKIE)!;
    expect(pending).toMatch(/^custos_pending=[A-Za-z0-9_-]{43}; /);
    expect(pending).toContain("HttpOnly");
    expect(pending).toContain("SameSite=Lax");
    expect(pending).toContain("Path=/login");
    expect(pending).toContain("Max-Age=300");
    expect(pending).not.toContain("Secure");
    // The login id identity uses never reaches the browser.
    expect(pending).not.toContain(fake.lastLoginId());
  });

  it("finishes with both the pending cookie and the code: a page, not a redirect, setting a Strict session cookie", async () => {
    const { get, start, fake } = await dashboard();
    const { pending, code } = await start();
    const done = await get(`/login/done?code=${code}`, pending);
    expect(done.statusCode).toBe(200);
    expect(done.headers.location).toBeUndefined();
    expect(done.body).toContain('http-equiv="refresh" content="0;url=/"');
    const session = cookieNamed(done, SESSION_COOKIE)!;
    expect(session).toMatch(
      /^custos_session=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/$/,
    );
    expect(setCookies(done).some((c) => c.startsWith("custos_pending=;"))).toBe(true);
    expect(done.body).not.toContain(KEY);
    const released = fake.calls.find((c) => c.url.pathname.endsWith("/release"))!;
    expect(JSON.parse(released.body!)).toEqual({ loginCode: code });

    const me = await get("/api/session", pair(session));
    expect(me.statusCode).toBe(200);
    expect(me.json()).toEqual({
      person: "alice@company.com",
      scopes: [...READ_SCOPES],
      expiresAt: "2026-11-20T22:10:00.000Z",
    });
  });

  it("sets Secure on both cookies when the dashboard is served over https", async () => {
    const { app, fake } = await dashboard({
      env: { DASHBOARD_PUBLIC_URL: "https://dashboard.example.com" },
    });
    const headers = { host: "dashboard.example.com" };
    const started = await app.inject({
      method: "POST",
      url: "/login",
      headers: { ...headers, origin: "https://dashboard.example.com" },
    });
    expect(cookieNamed(started, PENDING_COOKIE)).toContain("; Secure");
    const login = fake.calls.find((c) => c.url.pathname === "/operator/login")!;
    expect(JSON.parse(login.body!).returnTo).toBe("https://dashboard.example.com/login/done");
    const done = await app.inject({
      method: "GET",
      url: `/login/done?code=${fake.codeOf(fake.lastLoginId())}`,
      headers: { ...headers, cookie: pair(cookieNamed(started, PENDING_COOKIE)!) },
    });
    expect(cookieNamed(done, SESSION_COOKIE)).toMatch(/; Secure$/);
  });

  it("the attack the code stops: a victim's return without the attacker's pending cookie releases nothing", async () => {
    const { get, start, fake } = await dashboard();
    // The attacker starts a sign-in on their own browser and keeps its cookie...
    const attacker = await start();
    // ...the victim's browser comes back with a code, but has no pending cookie.
    const victim = await get(`/login/done?code=${attacker.code}`);
    expect(victim.statusCode).toBe(401);
    expect(cookieNamed(victim, SESSION_COOKIE)).toBeUndefined();
    expect(victim.body).toContain("This sign-in was not started in this browser");
    expect(fake.count("http://identity.test/operator/login/" + attacker.loginId + "/release")).toBe(
      0,
    );
    // The attacker's own browser holds the cookie but never saw the code.
    const guessed = await get(`/login/done?code=${"A".repeat(43)}`, attacker.pending);
    expect(guessed.statusCode).toBe(401);
    expect(cookieNamed(guessed, SESSION_COOKIE)).toBeUndefined();
  });

  it("refuses a missing, malformed or wrong code, and the pending cookie is used up by any attempt", async () => {
    const { get, start, fake } = await dashboard();
    const first = await start();
    const missing = await get("/login/done", first.pending);
    expect(missing.statusCode).toBe(401);
    expect(missing.body).toContain("one-time code was wrong, already used or too old");
    // Used up: even the right code now fails, without asking identity.
    const late = await get(`/login/done?code=${first.code}`, first.pending);
    expect(late.statusCode).toBe(401);
    expect(fake.calls.filter((c) => c.url.pathname.endsWith("/release"))).toHaveLength(0);

    const second = await start();
    const wrong = await get(`/login/done?code=${"B".repeat(43)}`, second.pending);
    expect(wrong.statusCode).toBe(401);
    expect(wrong.body).toContain("Sign in to the dashboard again.");
    expect(cookieNamed(wrong, SESSION_COOKIE)).toBeUndefined();

    const third = await start();
    const otherCookie = await get(
      `/login/done?code=${third.code}`,
      `${PENDING_COOKIE}=${"x".repeat(43)}`,
    );
    expect(otherCookie.statusCode).toBe(401);
  });

  it("refuses an expired pending sign-in", async () => {
    const { get, start, clock } = await dashboard();
    const { pending, code } = await start();
    clock.advance(PENDING_TTL_MS + 1);
    const done = await get(`/login/done?code=${code}`, pending);
    expect(done.statusCode).toBe(401);
    expect(cookieNamed(done, SESSION_COOKIE)).toBeUndefined();
  });

  it("caps sign-ins in progress: past the cap, busy in words, and identity is not asked", async () => {
    const { press, start, fake } = await dashboard({ maxPending: 2 });
    await start();
    await start();
    const busy = await press();
    expect(busy.statusCode).toBe(503);
    expect(busy.body).toContain("Too many sign-ins are in progress.");
    expect(fake.calls.filter((c) => c.url.pathname === "/operator/login")).toHaveLength(2);
  });

  it("caps sessions, and checks the cap before a key is released", async () => {
    const { press, get, start, fake, signIn } = await dashboard({ maxSessions: 1 });
    const waiting = await start();
    await signIn();
    const full = await get(`/login/done?code=${waiting.code}`, waiting.pending);
    expect(full.statusCode).toBe(503);
    expect(full.body).toContain("as many people signed in as it can hold");
    // The waiting sign-in's key was never minted.
    expect(fake.count(`http://identity.test/operator/login/${waiting.loginId}/release`)).toBe(0);
    expect((await press()).statusCode).toBe(503);
  });

  it("ends a session when its key expires", async () => {
    const { get, signIn, clock } = await dashboard();
    const session = await signIn();
    clock.advance(8 * 60 * 60 * 1000);
    expect((await get("/api/session", session)).statusCode).toBe(401);
  });

  it("branch A: a failed sign-in is said in words, from the refusal catalogue, never echoed", async () => {
    const { press, get, start, fake } = await dashboard();
    fake.route("POST http://identity.test/operator/login", () =>
      json(400, { error: { code: "RETURN_URL_NOT_ALLOWED" } }),
    );
    const refused = await press();
    expect(refused.statusCode).toBe(400);
    expect(refused.body).toContain("SSO_RETURN_URLS");
    expect(refused.body).toContain("Try again");

    const weird = await get(`/login/done?error=${encodeURIComponent("<script>")}`);
    expect(weird.statusCode).toBe(401);
    expect(weird.body).not.toContain("<script>");
    void start;
  });

  it("says so when identity has no company sign-in set up, or does not answer", async () => {
    const fake = fakeServices();
    fake.route("POST http://identity.test/operator/login", () => json(404, { error: "x" }));
    const { press } = await dashboard({ fake });
    const none = await press();
    expect(none.statusCode).toBe(502);
    expect(none.body).toContain("no company sign-in set up");
    fake.route("POST http://identity.test/operator/login", () => {
      throw new Error("connection refused");
    });
    const down = await press();
    expect(down.statusCode).toBe(502);
  });

  it("branch B: a group with no read scope never gets a session", async () => {
    const { get, start, fake } = await dashboard();
    const { pending } = await start();
    const refused = await get("/login/done?error=NO_READ_SCOPE", pending);
    expect(refused.statusCode).toBe(401);
    expect(refused.body).toContain("may not view anything in the dashboard");
    expect(cookieNamed(refused, SESSION_COOKIE)).toBeUndefined();
    expect(fake.calls.filter((c) => c.url.pathname.endsWith("/release"))).toHaveLength(0);
    const bob = await get("/login/done?error=NO_MAPPED_GROUP");
    expect(bob.body).toContain("none of your company groups is allowed");
  });

  it("keeps no key that could do more than read", async () => {
    const fake = fakeServices();
    fake.release.scopes = [...READ_SCOPES, "agents:revoke"];
    const { get, start } = await dashboard({ fake });
    const { pending, code } = await start();
    const done = await get(`/login/done?code=${code}`, pending);
    expect(done.statusCode).toBe(502);
    expect(cookieNamed(done, SESSION_COOKIE)).toBeUndefined();
  });
});

describe("sign-out", () => {
  it("refuses a sign-out from another origin, or with none, and keeps the session", async () => {
    const { app, get, signIn } = await dashboard();
    const session = await signIn();
    for (const origin of [undefined, "http://evil.test", "http://localhost:4005.evil.test"]) {
      const response = await app.inject({
        method: "POST",
        url: "/logout",
        headers: { ...HOST, cookie: session, ...(origin === undefined ? {} : { origin }) },
      });
      expect(response.statusCode).toBe(403);
    }
    expect((await get("/api/session", session)).statusCode).toBe(200);
  });

  it("signs out from the dashboard's own origin: the session ends at once", async () => {
    const { app, get, signIn } = await dashboard();
    const session = await signIn();
    const out = await app.inject({
      method: "POST",
      url: "/logout",
      headers: {
        ...HOST,
        cookie: session,
        origin: ORIGIN,
        "content-type": "application/x-www-form-urlencoded",
      },
      payload: "x=1",
    });
    expect(out.statusCode).toBe(303);
    expect(out.headers.location).toBe("/");
    expect(setCookies(out).some((c) => c.startsWith("custos_session=;"))).toBe(true);
    expect((await get("/api/now", session)).statusCode).toBe(401);
  });
});

describe("signed out means nothing (ADR 0022 §4)", () => {
  it("every /api/* route answers 401 with no data, with no cookie or an unknown one", async () => {
    const { app, get } = await dashboard();
    const routes = apiRoutesOf(app);
    expect(routes).toEqual(
      expect.arrayContaining([
        "/api/session",
        "/api/now",
        "/api/who",
        "/api/proof",
        "/api/first-visit",
      ]),
    );
    for (const route of [...routes, "/api/not-a-route", "/api"]) {
      for (const cookie of [
        undefined,
        `${SESSION_COOKIE}=${"z".repeat(43)}`,
        `${SESSION_COOKIE}=`,
      ]) {
        const response = await get(route, cookie);
        expect(response.statusCode, `${route} ${cookie}`).toBe(401);
        expect(response.json()).toEqual({ error: { code: "UNAUTHORIZED" } });
      }
    }
  });

  it("the page carries no data", async () => {
    const { get, signIn } = await dashboard();
    await signIn();
    const page = await get("/");
    expect(page.body).not.toContain("billing-bot");
    expect(page.body).not.toContain("alice@company.com");
  });

  it("an unknown /api route signed in is 404, never the page", async () => {
    const { get, signIn } = await dashboard();
    const session = await signIn();
    const response = await get("/api/nothing", session);
    expect(response.statusCode).toBe(404);
    expect(response.body).not.toContain("<html");
  });
});

describe("browser and same-machine protections (ADR 0022 §4)", () => {
  it("refuses any Host but its own, on every route", async () => {
    const { app } = await dashboard();
    for (const url of ["/", "/foreign.js", "/login", "/login/done", "/api/now", "/api/session"]) {
      for (const host of ["evil.test", "localhost:4006", "127.0.0.1:4006", ""]) {
        const response = await app.inject({ method: "GET", url, headers: { host } });
        expect(response.statusCode, `${url} ${host}`).toBe(421);
      }
    }
  });

  it("sends no access-control-allow-origin, and answers 405 to every method but GET (and POST /logout)", async () => {
    const { app, get, signIn } = await dashboard();
    const session = await signIn();
    for (const url of ["/", "/api/now", "/login", "/login/done"]) {
      const response = await get(url, session, { origin: "http://evil.test" });
      expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    }
    for (const method of ["POST", "PUT", "DELETE", "PATCH"] as const) {
      for (const url of ["/", "/api/now", "/anything"]) {
        const response = await app.inject({ method, url, headers: { ...HOST, cookie: session } });
        expect(response.statusCode, `${method} ${url}`).toBe(405);
      }
    }
  });

  it("refuses an oversized body, and the error log names the path, never the query", async () => {
    const { app, log } = await dashboard();
    const response = await app.inject({
      method: "POST",
      url: "/logout?code=SECRETINTHEQUERY",
      headers: { ...HOST, origin: ORIGIN, "content-type": "application/json" },
      payload: JSON.stringify({ pad: "x".repeat(4096) }),
    });
    expect(response.statusCode).toBe(413);
    expect(log.text()).toContain('"path":"/logout"');
    expect(log.text()).not.toContain("SECRETINTHEQUERY");
  });

  it("refuses a malformed query on an /api route", async () => {
    const { get, signIn } = await dashboard();
    const session = await signIn();
    expect((await get("/api/now?x=1", session)).statusCode).toBe(400);
    expect((await get("/api/proof?agent=not-a-did", session)).statusCode).toBe(400);
    expect((await get(`/api/who?search=${"a".repeat(65)}`, session)).statusCode).toBe(400);
  });
});

describe("the key stays on the server", () => {
  it("is sent on every read, even the reads still open, and never in a response or the log", async () => {
    const { get, signIn, fake, log } = await dashboard();
    const session = await signIn();
    const bodies: string[] = [];
    for (const route of [
      "/api/session",
      "/api/now",
      "/api/who",
      "/api/proof",
      "/api/first-visit",
    ]) {
      const response = await get(route, session);
      expect(response.statusCode, route).toBe(200);
      bodies.push(response.body, JSON.stringify(response.headers));
    }
    expect(bodies.join("")).not.toContain(KEY);
    const reads = fake.calls.filter(
      (c) =>
        c.method === "GET" &&
        !c.url.pathname.endsWith("/health") &&
        c.url.pathname !== "/.well-known/did.json",
    );
    expect(new Set(reads.map((c) => c.url.pathname))).toEqual(
      new Set([
        "/agents",
        "/policies",
        "/revocations",
        "/revocations/freshness",
        "/refusals/forged-passes",
        "/records",
      ]),
    );
    for (const read of reads) expect(read.authorization, read.url.href).toBe(`Bearer ${KEY}`);
    // The public DID document gets no key.
    const did = fake.calls.find((c) => c.url.pathname === "/.well-known/did.json")!;
    expect(did.authorization).toBeNull();

    const logged = log.text();
    expect(logged).toContain('"path":"/login/done"');
    expect(logged).toContain("dashboard sign-in finished");
    expect(logged).not.toContain(KEY);
    expect(logged).not.toContain(session.split("=")[1]!);
    expect(logged).not.toContain(fake.codeOf(fake.lastLoginId())!);
    expect(logged).not.toMatch(/custos_(session|pending)=/);
  });

  it("a key a service refuses is said as a key problem, grey, and the session is kept (the lockout is per address)", async () => {
    const { get, signIn, fake } = await dashboard();
    const session = await signIn();
    fake.route("GET http://identity.test/agents", () =>
      json(401, { error: { code: "UNAUTHORIZED" } }),
    );
    const now = await get("/api/now", session);
    expect(now.statusCode).toBe(200);
    expect(now.json().headline.tone).toBe("grey");
    expect(now.json().headline.text).toBe("Custos refused your sign-in key. Sign in again.");
    expect(now.json().headline.problems).toEqual([]);
    expect(JSON.stringify(now.json())).not.toContain("not answering");
    expect((await get("/api/session", session)).statusCode).toBe(200);
  });
});

describe("/api/* answers view models", () => {
  it("Now, Who, Proof and the first visit from the recorded clean log", async () => {
    const { get, signIn } = await dashboard();
    const session = await signIn();
    const now = (await get("/api/now", session)).json();
    expect(now.headline).toMatchObject({
      tone: "green",
      text: "✓ All clear",
      cutOff: "billing-bot was cut off 5 min ago by alice@company.com",
    });
    expect(now.forged).toEqual({ tone: "grey", text: "3 forged or broken passes" });
    expect(now.refusals.data.items[0].ref).toEqual({
      did: "did:web:localhost%3A4001:agents:6f1d2c3b-0000-4000-8000-00000000a1b2",
      seq: 7,
    });
    const who = (await get("/api/who?search=billing", session)).json();
    expect(who.table.state).toBe("ok");
    const proof = (await get("/api/proof", session)).json();
    expect(proof.result.headline).toBe("✓ Verified");
    const one = (
      await get(
        "/api/proof?agent=did:web:localhost%253A4001:agents:6f1d2c3b-0000-4000-8000-00000000a1b2",
        session,
      )
    ).json();
    expect(one.entries.state).toBe("ok");
    const start = (await get("/api/first-visit", session)).json();
    expect(start.screen).toBeDefined();
  });

  it("escapes a name off the wire", async () => {
    const fake = fakeServices();
    fake.release.name = "<img src=x onerror=alert(1)>@company.com";
    const { get, signIn } = await dashboard({ fake });
    const session = await signIn();
    const me = await get("/api/session", session);
    expect(me.body).not.toContain("<img");
    expect(me.json().person).toBe("&lt;img src=x onerror=alert(1)&gt;@company.com");
  });

  it("follows the agent list's pages, and a list that never ends is unreadable, never short", async () => {
    const fake = fakeServices();
    const agent = clean.agents.agents[0]!;
    fake.route("GET http://identity.test/agents", (url) =>
      url.searchParams.get("cursor") === null
        ? json(200, { agents: [], nextCursor: "00000000-0000-4000-8000-000000000001" })
        : json(200, { agents: [agent], nextCursor: null }),
    );
    const { get, signIn } = await dashboard({ fake });
    const session = await signIn();
    const who = (await get("/api/who", session)).json();
    expect(JSON.stringify(who)).toContain("billing-bot");
    expect(
      fake.calls.filter((c) => c.url.pathname === "/agents")[0]!.url.searchParams.get("limit"),
    ).toBe("200");

    const endless = fakeServices();
    endless.route("GET http://identity.test/agents", () =>
      json(200, { agents: [], nextCursor: "00000000-0000-4000-8000-000000000001" }),
    );
    const second = await dashboard({ fake: endless });
    const s2 = await second.signIn();
    const now = (await second.get("/api/now", s2)).json();
    expect(now.headline.tone).toBe("red");
    expect(now.headline.problems[0].text).toContain("identity service is not answering");
  });
});

describe("scopes (ADR 0022 §3; journey branches B and C)", () => {
  async function withScopes(scopes: string[]) {
    const fake = fakeServices();
    fake.release.scopes = scopes;
    const d = await dashboard({ fake });
    return { ...d, session: await d.signIn() };
  }

  it("branch C, audit:read only: no read is sent without its scope, and Now is grey, never All clear", async () => {
    const { get, session, fake } = await withScopes(["audit:read"]);
    const now = (await get("/api/now", session)).json();
    expect(now.headline.tone).toBe("grey");
    expect(now.headline.text).not.toContain("All clear");
    expect(now.headline.detail).toContain("how fresh the revocation list is");
    expect(now.cutOff.state).toBe("forbidden");
    expect(now.forged).toEqual({ tone: "grey", text: "3 forged or broken passes" });
    for (const path of ["/revocations/freshness", "/revocations", "/agents", "/policies"]) {
      expect(
        fake.calls.some((c) => c.url.pathname === path),
        path,
      ).toBe(false);
    }
    const who = (await get("/api/who", session)).json();
    expect(who.table.state).toBe("forbidden");
  });

  it("branch C, revocations:read only: forged passes and refusals unseen, freshness read", async () => {
    const { get, session, fake } = await withScopes(["revocations:read"]);
    const now = (await get("/api/now", session)).json();
    expect(now.headline.tone).toBe("grey");
    expect(now.headline.text).not.toContain("All clear");
    expect(now.forged).toEqual({
      tone: "grey",
      text: "Your group cannot see forged or broken passes.",
    });
    expect(now.refusals.state).toBe("forbidden");
    expect(fake.calls.some((c) => c.url.pathname === "/refusals/forged-passes")).toBe(false);
    expect(fake.calls.some((c) => c.url.pathname === "/records")).toBe(false);
    expect(fake.calls.some((c) => c.url.pathname === "/revocations/freshness")).toBe(true);
    const proof = (await get("/api/proof", session)).json();
    expect(proof.result.headline).toBe("Your group cannot see the audit record.");
  });

  it("an upstream 403 is grey words, not red", async () => {
    const fake = fakeServices();
    fake.route("GET http://vault.test/policies", () => json(403, { error: { code: "FORBIDDEN" } }));
    const { get, signIn } = await dashboard({ fake });
    const session = await signIn();
    const who = (await get("/api/who", session)).json();
    expect(JSON.stringify(who)).toContain("Your group cannot see");
  });
});

describe("a service that does not answer (screen D)", () => {
  let hanging: Server | undefined;
  const sockets: Socket[] = [];
  afterEach(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => (hanging ? hanging.close(resolve) : resolve(undefined)));
    hanging = undefined;
  });

  async function hangingServer(): Promise<string> {
    hanging = createServer((socket) => {
      // Accepts the connection and never says a word.
      sockets.push(socket);
    });
    await new Promise<void>((resolve) => hanging!.listen(0, "127.0.0.1", resolve));
    const address = hanging.address();
    if (address === null || typeof address === "string") throw new Error("no port");
    return `http://127.0.0.1:${address.port}`;
  }

  it("a vault that accepts the connection and never answers is red within the timeout, and Now still answers", async () => {
    const vault = await hangingServer();
    const { get, signIn } = await dashboard({ env: { DASHBOARD_VAULT_URL: vault } });
    const session = await signIn();
    const started = Date.now();
    const response = await get("/api/now", session);
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(response.statusCode).toBe(200);
    const now = response.json();
    expect(now.headline.tone).toBe("red");
    expect(now.headline.problems.map((p: { text: string }) => p.text)).toContain(
      "The vault service is not answering for 0 s.",
    );
    expect(now.services.find((s: { name: string }) => s.name === "vault")).toEqual({
      name: "vault",
      tone: "red",
      text: "not answering",
    });
  });

  it("keeps the last good answer, greyed as of its time, and says for how long", async () => {
    const fake = fakeServices();
    const { get, signIn, clock } = await dashboard({ fake });
    const session = await signIn();
    expect((await get("/api/now", session)).json().cutOff.state).toBe("ok");
    fake.route("GET http://revocation.test/revocations", () => {
      throw new Error("connection reset");
    });
    fake.route("GET http://revocation.test/health", () => {
      throw new Error("connection reset");
    });
    clock.advance(2_000);
    const first = (await get("/api/now", session)).json();
    expect(first.cutOff.state).toBe("unreadable");
    expect(first.cutOff.asOf.time).toBe("as of 14:10");
    clock.advance(40_000);
    const later = (await get("/api/now", session)).json();
    expect(later.headline.problems[0].text).toBe(
      "The revocation service is not answering for 40 s.",
    );
    expect(later.cutOff.asOf.data.items[0].agent).toBe("billing-bot");
  });

  it("a response bigger than the cap is a failed read, not a partial one", async () => {
    const fake = fakeServices();
    fake.route(
      "GET http://revocation.test/revocations",
      () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              controller.enqueue(new Uint8Array(1024 * 1024));
            },
          }),
        ),
    );
    const { get, signIn } = await dashboard({ fake });
    const session = await signIn();
    const now = (await get("/api/now", session)).json();
    expect(now.cutOff.state).toBe("unreadable");
  });
});

describe("caching each part for its view's interval", () => {
  it("several tabs share one read: Now's parts every 2 s, the audit log every 15 s", async () => {
    const { get, signIn, fake, clock } = await dashboard();
    const session = await signIn();
    await Promise.all([
      get("/api/now", session),
      get("/api/now", session),
      get("/api/proof", session),
    ]);
    expect(fake.count("http://audit.test/records")).toBe(1);
    expect(fake.count("http://revocation.test/revocations")).toBe(1);
    expect(fake.count("http://vault.test/revocations/freshness")).toBe(1);

    clock.advance(1_999);
    await get("/api/now", session);
    expect(fake.count("http://revocation.test/revocations")).toBe(1);

    clock.advance(1);
    await get("/api/now", session);
    expect(fake.count("http://revocation.test/revocations")).toBe(2);
    expect(fake.count("http://vault.test/refusals/forged-passes")).toBe(2);
    expect(fake.count("http://identity.test/agents")).toBe(1);
    expect(fake.count("http://audit.test/records")).toBe(1);

    clock.advance(8_000); // 10 s: agents and grants
    await get("/api/who", session);
    expect(fake.count("http://identity.test/agents")).toBe(2);
    expect(fake.count("http://audit.test/records")).toBe(1);

    clock.advance(5_000); // 15 s: the audit log
    await get("/api/proof", session);
    expect(fake.count("http://audit.test/records")).toBe(2);
  });

  it("the audit log is pulled once per interval for every session; the other parts per session, with each key", async () => {
    const { get, signIn, fake, clock } = await dashboard();
    const sessions = [await signIn(), await signIn(), await signIn()];
    await Promise.all(sessions.map((s) => get("/api/now", s)));
    expect(fake.count("http://audit.test/records")).toBe(1);
    expect(fake.count("http://revocation.test/revocations")).toBe(3);
    clock.advance(15_000);
    for (const s of sessions) await get("/api/proof", s);
    expect(fake.count("http://audit.test/records")).toBe(2);
  });

  it("the shared log is still gated by each session's own scope", async () => {
    const fake = fakeServices();
    const { get, signIn } = await dashboard({ fake });
    const reader = await signIn();
    fake.release.scopes = ["agents:read"];
    const other = await signIn();
    expect((await get("/api/proof", reader)).json().result.headline).toBe("✓ Verified");
    expect((await get("/api/proof", other)).json().result.headline).toBe(
      "Your group cannot see the audit record.",
    );
  });

  it("a key the audit service refuses gets that answer alone; the shared log is not spoiled", async () => {
    const fake = fakeServices();
    const { get, signIn } = await dashboard({ fake });
    const good = await signIn();
    const bad = await signIn();
    let refuse = true;
    fake.route("GET http://audit.test/records", () =>
      refuse ? json(401, { error: { code: "UNAUTHORIZED" } }) : json(200, clean.audit),
    );
    const refused = (await get("/api/proof", bad)).json();
    expect(refused.result.headline).toBe("Custos refused your sign-in key. Sign in again.");
    refuse = false;
    expect((await get("/api/proof", good)).json().result.headline).toBe("✓ Verified");
  });
});

describe("the seal key (screen G)", () => {
  it("configured and matching: Verified", async () => {
    const { get, signIn } = await dashboard();
    const proof = (await get("/api/proof", await signIn())).json();
    expect(proof.result.headline).toBe("✓ Verified");
  });

  it("not set: Needs a person, with the key it saw and the dashboard's setting", async () => {
    const { get, signIn } = await dashboard({ env: { DASHBOARD_AUDIT_SEAL_KEYS: "" } });
    const session = await signIn();
    const proof = (await get("/api/proof", session)).json();
    expect(proof.result.headline).toBe("! Needs a person");
    expect(proof.result.lines[0]).toContain(SEAL_KEY);
    expect(proof.result.lines[0]).toContain("has not been given a seal key");
    expect(proof.result.lines[1]).toContain("DASHBOARD_AUDIT_SEAL_KEYS");
    expect(proof.entries.state).toBe("unreadable");
    const now = (await get("/api/now", session)).json();
    expect(now.headline.tone).toBe("red");
  });

  it("not set: never Verified, even for a log with no seal yet", async () => {
    const fake = fakeServices();
    fake.route("GET http://audit.test/records", () => json(200, { entries: [], seal: null }));
    const { get, signIn } = await dashboard({ fake, env: { DASHBOARD_AUDIT_SEAL_KEYS: "" } });
    const proof = (await get("/api/proof", await signIn())).json();
    expect(proof.result.headline).toBe("! Needs a person");
    expect(proof.result.lines[0]).toContain(SEAL_KEY);
  });

  it("sealed by a different key: Needs a person naming the new key; the published key is not trusted", async () => {
    const { get, signIn } = await dashboard({ env: { DASHBOARD_AUDIT_SEAL_KEYS: OTHER_KEY } });
    const proof = (await get("/api/proof", await signIn())).json();
    expect(proof.result.headline).toBe("! Needs a person");
    expect(proof.result.lines[0]).toContain(`was not told to accept: ${SEAL_KEY}`);
    expect(proof.result.lines[1]).not.toContain("Restarting the dashboard");
  });

  it("remembers the newest verified seal while it runs: a log cut short afterwards is Tampered", async () => {
    const fake = fakeServices();
    const { get, signIn, clock } = await dashboard({ fake });
    const session = await signIn();
    expect((await get("/api/proof", session)).json().result.headline).toBe("✓ Verified");
    // The service now serves the first three entries and no seal: on its
    // own that verifies (nothing sealed), so only the seal held from the
    // first check (entry #6) can catch it.
    const shortened = { entries: clean.audit.entries.slice(0, 3), seal: null };
    fake.route("GET http://audit.test/records", () => json(200, shortened));
    clock.advance(15_000);
    const proof = (await get("/api/proof", session)).json();
    expect(proof.result.headline).toBe("✗ Tampered");
    expect(proof.result.lines.at(-1)).toBe("Code: TRUNCATED");

    // Control: a dashboard that never saw the seal accepts the shortened log.
    const fresh = fakeServices();
    fresh.route("GET http://audit.test/records", () => json(200, shortened));
    const other = await dashboard({ fake: fresh });
    const control = (await other.get("/api/proof", await other.signIn())).json();
    expect(control.result.headline).toBe("✓ Verified");
  });

  it("an audit service down is Cannot check, red, never Verified", async () => {
    const fake = fakeServices();
    fake.route("GET http://audit.test/records", () => json(500, { error: "x" }));
    const { get, signIn } = await dashboard({ fake });
    const proof = (await get("/api/proof", await signIn())).json();
    expect(proof.result.headline).toBe("Cannot check right now");
  });
});

describe("review fixes (step 8b)", () => {
  it("GET /login shows the Sign in button and starts nothing", async () => {
    const { get, fake } = await dashboard();
    const page = await get("/login");
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain('<form method="post" action="/login">');
    expect(cookieNamed(page, PENDING_COOKIE)).toBeUndefined();
    expect(fake.calls.some((c) => c.url.pathname === "/operator/login")).toBe(false);
  });

  it("a sign-in started from another site, or with no Origin, is refused and takes no place", async () => {
    const { app, press, fake } = await dashboard({ maxPending: 1 });
    const attempts = [
      // An <img> or link from another page: a GET never starts anything.
      () =>
        app.inject({
          method: "GET",
          url: "/login",
          headers: { ...HOST, "sec-fetch-site": "cross-site" },
        }),
      () => press({ origin: "http://evil.test", "sec-fetch-site": "cross-site" }),
      () => press({ origin: "null" }),
      () => app.inject({ method: "POST", url: "/login", headers: HOST }),
      // The right Origin, but the browser says the request came from another site.
      () => press({ "sec-fetch-site": "cross-site" }),
      () => press({ "sec-fetch-site": "same-site" }),
    ];
    for (let round = 0; round < 40; round += 1) {
      for (const attempt of attempts.slice(1)) {
        const response = await attempt();
        expect(response.statusCode).toBe(403);
        expect(response.body).toContain("started from another site");
        expect(cookieNamed(response, PENDING_COOKIE)).toBeUndefined();
      }
      expect((await attempts[0]!()).statusCode).toBe(200);
    }
    expect(fake.calls.some((c) => c.url.pathname === "/operator/login")).toBe(false);
    // The one place is still free for the dashboard's own Sign in button.
    expect((await press()).statusCode).toBe(303);
    // Past the cap (32 by default; 1 here), a real start is busy, in words.
    const busy = await press();
    expect(busy.statusCode).toBe(503);
    expect(busy.body).toContain("Too many sign-ins are in progress.");
  });

  it("a failed sign-in's Try again is the same form, never a link that starts one", async () => {
    const { get } = await dashboard();
    const failed = await get("/login/done?error=INVALID_LOGIN_CODE");
    expect(failed.body).toContain('<form method="post" action="/login">');
    expect(failed.body).not.toContain('href="/login"');
  });

  it("two sign-ins finishing at once with one place left: one key released, never one thrown away", async () => {
    const fake = fakeServices();
    const { get, start } = await dashboard({ fake, maxSessions: 1 });
    const a = await start();
    const b = await start();
    // Both completions are in flight together: the place is held before the
    // first awaits identity, so the second never asks for a key.
    const [first, second] = await Promise.all([
      get(`/login/done?code=${a.code}`, a.pending),
      get(`/login/done?code=${b.code}`, b.pending),
    ]);
    const statuses = [first.statusCode, second.statusCode].sort();
    expect(statuses).toEqual([200, 503]);
    const releases = fake.calls.filter((c) => c.url.pathname.endsWith("/release"));
    expect(releases).toHaveLength(1);
  });

  it("a release that fails gives its place back", async () => {
    const fake = fakeServices();
    const { get, start, signIn } = await dashboard({ fake, maxSessions: 1 });
    const a = await start();
    const wrong = await get(`/login/done?code=${"B".repeat(43)}`, a.pending);
    expect(wrong.statusCode).toBe(401);
    await signIn();
  });

  it("old bookmarks on the default address's loopback forms are sent to the one address", async () => {
    const { app } = await dashboard();
    for (const host of ["127.0.0.1:4005", "[::1]:4005"]) {
      const response = await app.inject({ method: "GET", url: "/api/now?x=1", headers: { host } });
      expect(response.statusCode).toBe(308);
      expect(response.headers.location).toBe("http://localhost:4005/api/now?x=1");
      const post = await app.inject({ method: "POST", url: "/logout", headers: { host } });
      expect(post.statusCode).toBe(421);
    }
  });

  it("with DASHBOARD_PUBLIC_URL set, only its host is accepted", async () => {
    const { app } = await dashboard({ env: { DASHBOARD_PUBLIC_URL: "http://localhost:4005" } });
    for (const host of ["127.0.0.1:4005", "[::1]:4005"]) {
      const response = await app.inject({ method: "GET", url: "/", headers: { host } });
      expect(response.statusCode).toBe(421);
    }
  });
});

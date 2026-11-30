import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import Fastify, {
  type FastifyBaseLogger,
  type FastifyInstance,
  type FastifyReply,
  type FastifyRequest,
} from "fastify";
import { refusalFor } from "@custos/contracts";
import { createLogger } from "@custos/observability";
import { z } from "zod";
import { dashboardConfig, loadDashboardEnv, type DashboardConfig } from "./env.js";
import { createReader, newSessionReads, type Reader, type SessionReads } from "./reads.js";
import {
  cookieValue,
  createSessions,
  READ_SCOPES,
  type ReadScope,
  type Reservation,
  type Session,
  type Sessions,
} from "./sessions.js";
import { boundedFetch, isObject } from "./upstream.js";
import { escapeHtml } from "./views/escape.js";
import { startView } from "./views/first-visit.js";
import { nowView } from "./views/now.js";
import { proofView } from "./views/proof.js";
import { whoView } from "./views/who.js";

const here = dirname(fileURLToPath(import.meta.url));
const indexHtmlPath = join(here, "index.html");

export const SESSION_COOKIE = "custos_session";
export const PENDING_COOKIE = "custos_pending";

/**
 * The dashboard's server (ADR 0022 §4, §5). It still serves Phase 5's page
 * (`index.html` and `foreign.js`) exactly as before, which reads the
 * services directly from the browser until the new page replaces it.
 *
 * Beside it, the back end the new page is built on:
 * - sign-in through the company login (`/login`, `/login/done`, `POST
 *   /logout`), with the person's read-only key kept in this process's
 *   memory, behind a random session cookie, and never sent to the browser;
 * - `GET /api/*`, which answer only a signed-in session, each with a view
 *   model's output (already escaped), never raw service data.
 *
 * It refuses any `Host` but its own (DNS rebinding), sends no
 * `access-control-allow-origin`, and answers every method but GET with
 * `405`, except `POST /logout`.
 */
export interface DashboardServerOptions {
  readonly assetDir?: string;
  readonly config?: DashboardConfig;
  readonly fetch?: typeof fetch;
  readonly clock?: { now(): Date };
  /** Where the request log goes (tests); default stdout. */
  readonly logDestination?: Parameters<typeof createLogger>[1];
  readonly maxPending?: number;
  readonly maxSessions?: number;
}

const LOGIN_ID = /^[0-9a-f]{32}$/;
const LOGIN_CODE = /^[A-Za-z0-9_-]{43}$/;
const CODE = /^[A-Z0-9_]{1,64}$/;
const DID = /^did:[a-z0-9]+:[\x21-\x7E]{1,500}$/;

const releasedSchema = z.object({
  operatorKey: z.string().min(1).max(512),
  name: z.string().min(1).max(320),
  expiresAt: z.iso.datetime(),
  scopes: z.array(z.string()),
});

const proofQuerySchema = z.strictObject({ agent: z.string().regex(DID).optional() });
const whoQuerySchema = z.strictObject({
  search: z
    .string()
    .max(64)
    .regex(/^[\x20-\x7E]*$/)
    .optional(),
});
const noQuerySchema = z.strictObject({});

/**
 * Starting a sign-in is a form POST from the dashboard's own pages, never a
 * link: a GET could be fired by any other site (an `<img>`), filling the
 * sign-ins in progress for everyone.
 */
const signInForm = (label: string): string =>
  `<form method="post" action="/login"><button type="submit">${label}</button></form>`;

/** A small page of words: sign-in results. Every string is escaped. */
function page(title: string, lines: readonly string[], extra = "", button = "Try again"): string {
  const body = lines.map((line) => `<p>${escapeHtml(line)}</p>`).join("\n");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">${extra}
<title>${escapeHtml(title)}</title></head>
<body><h1>CUSTOS</h1>
${body}
${signInForm(button)}
</body></html>`;
}

function refusalPage(code: string): string {
  const entry = refusalFor(code);
  return page("Sign-in failed", [entry.meaning, `Next: ${entry.nextStep}`]);
}

/** `GET /login`: the sign-in button; starts nothing by itself. */
const SIGN_IN_PAGE = page("Sign in", ["Sign in with your company account to see your agents."]);

const CROSS_SITE = page("Sign-in refused", [
  "This sign-in was started from another site, so it was not started.",
  "Next: Open the dashboard and press Sign in there.",
]);

/** Identity may take a moment to mint a key; a release cut short would lose it. */
const RELEASE_TIMEOUT_MS = 30_000;

const TOO_MANY = page("Too many people signed in", [
  "The dashboard has as many people signed in as it can hold.",
  "Next: Wait for someone to sign out, or ask whoever runs Custos to restart the dashboard.",
]);

export async function buildServer(options: DashboardServerOptions = {}): Promise<FastifyInstance> {
  const config = options.config ?? dashboardConfig(loadDashboardEnv({}));
  const clock = options.clock ?? { now: () => new Date() };
  // `foreign.js` is compiled from foreign.ts, so it exists next to the
  // compiled server in dist/, not next to the source in src/; tests inject it.
  const assetDir = options.assetDir ?? here;
  const doFetch = boundedFetch(options.fetch ?? fetch, { timeoutMs: config.readTimeoutMs });
  const releaseFetch = boundedFetch(options.fetch ?? fetch, {
    timeoutMs: Math.max(RELEASE_TIMEOUT_MS, config.readTimeoutMs),
  });
  const sealKeyConfigured = config.sealKeys.length > 0;
  const sessions: Sessions<SessionReads> = createSessions({
    clock,
    ...(options.maxPending === undefined ? {} : { maxPending: options.maxPending }),
    ...(options.maxSessions === undefined ? {} : { maxSessions: options.maxSessions }),
  });
  const reader: Reader = createReader({ config, fetch: doFetch, clock });

  const app = Fastify({
    // Typed as Fastify's own logger interface, so this module's declarations need no Pino types.
    loggerInstance: createLogger(
      { level: config.logLevel },
      options.logDestination,
    ) as FastifyBaseLogger,
    // No route takes a body bigger than a sign-out form.
    bodyLimit: 1024,
    // Fastify's own request log prints the whole URL, and the one-time code
    // arrives in /login/done's query: each request is logged below by its
    // path only, never its query or headers.
    disableRequestLogging: true,
  });
  app.addHook("onResponse", async (request, reply) => {
    request.log.info(
      { method: request.method, path: request.url.split("?")[0], status: reply.statusCode },
      "request",
    );
  });
  // Fastify's default error log carries the request with its URL: log the path only.
  app.setErrorHandler(async (error, request, reply) => {
    const status = (error as { statusCode?: number }).statusCode ?? 500;
    request.log.error(
      {
        method: request.method,
        path: request.url.split("?")[0],
        status,
        err: error instanceof Error ? error.message : String(error),
      },
      "request failed",
    );
    return reply
      .code(status >= 400 && status < 600 ? status : 500)
      .send({ error: { code: status < 500 ? "INVALID_INPUT" : "INTERNAL" } });
  });
  // A sign-out form's body is ignored, never parsed.
  app.addContentTypeParser("application/x-www-form-urlencoded", (_request, _payload, done) =>
    done(null, undefined),
  );

  const apiRoutes: string[] = [];
  app.addHook("onRoute", (route) => {
    if (route.url.startsWith("/api/")) apiRoutes.push(route.url);
  });

  // DNS rebinding: a page on another name that resolves here is refused.
  app.addHook("onRequest", async (request, reply) => {
    const host = request.headers.host ?? "";
    // The default address's loopback spellings (old bookmarks): sent to the
    // one address, so there is one cookie jar and one Origin. IP literals
    // cannot be rebound by DNS.
    if (
      config.loopbackAliases.includes(host) &&
      (request.method === "GET" || request.method === "HEAD")
    ) {
      return reply.redirect(`${config.publicOrigin}${request.url}`, 308);
    }
    if (host !== config.publicHost) {
      return reply
        .code(421)
        .type("text/plain; charset=utf-8")
        .send("This is not the dashboard's address.");
    }
    reply.header("x-content-type-options", "nosniff");
    reply.header("referrer-policy", "no-referrer");
    reply.header("x-frame-options", "DENY");
    if (request.url.startsWith("/api/") || request.url.startsWith("/login")) {
      reply.header("cache-control", "no-store");
    }
    return undefined;
  });

  const cookie = (name: string, value: string, attributes: string): string =>
    `${name}=${value}; ${attributes}${config.secureCookies ? "; Secure" : ""}`;
  const clearPending = cookie(PENDING_COOKIE, "", "HttpOnly; SameSite=Lax; Path=/login; Max-Age=0");
  const clearSession = cookie(SESSION_COOKIE, "", "HttpOnly; SameSite=Strict; Path=/; Max-Age=0");

  function sessionOf(
    request: FastifyRequest,
  ): { id: string; session: Session<SessionReads> } | undefined {
    const id = cookieValue(request.headers.cookie, SESSION_COOKIE);
    if (id === undefined) return undefined;
    const session = sessions.get(id);
    return session === undefined ? undefined : { id, session };
  }

  // --- Phase 5's page, unchanged until the new page replaces it ---

  const indexPage = async (_request: FastifyRequest, reply: FastifyReply) => {
    try {
      const html = await readFile(indexHtmlPath);
      return reply.type("text/html; charset=utf-8").send(html);
    } catch {
      return reply.code(500).type("text/plain").send("dashboard: could not read index.html");
    }
  };
  app.get("/", indexPage);
  app.get("/foreign.js", async (_request, reply) => {
    try {
      const script = await readFile(join(assetDir, "foreign.js"));
      // A module script is refused by the browser under any other type.
      return reply.type("text/javascript; charset=utf-8").send(script);
    } catch {
      return reply.code(404).type("text/plain").send("dashboard: foreign.js not built");
    }
  });

  // --- signing in (ADR 0022 §4) ---

  const words = (reply: FastifyReply, status: number, html: string) =>
    reply.code(status).type("text/html; charset=utf-8").send(html);

  app.get("/login", async (_request, reply) => words(reply, 200, SIGN_IN_PAGE));

  app.post("/login", async (request, reply) => {
    // Only the dashboard's own pages may start a sign-in: another site's
    // request is refused before it takes one of the places in progress.
    const site = request.headers["sec-fetch-site"];
    if (
      request.headers.origin !== config.publicOrigin ||
      (site !== undefined && site !== "same-origin")
    ) {
      request.log.info({ code: "CROSS_SITE_SIGN_IN" }, "dashboard sign-in refused");
      return words(reply, 403, CROSS_SITE);
    }
    if (sessions.sessionsFull()) return words(reply, 503, TOO_MANY);
    if (sessions.pendingFull()) return words(reply, 503, refusalPage("SSO_BUSY"));
    let started: { loginId: string; authorizationUrl: string } | undefined;
    let code = "UNKNOWN";
    try {
      const response = await doFetch(new URL("/operator/login", config.services.identity), {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ returnTo: config.returnTo }),
      });
      const body: unknown = await response.json().catch(() => undefined);
      if (
        response.status === 201 &&
        isObject(body) &&
        typeof body.loginId === "string" &&
        LOGIN_ID.test(body.loginId) &&
        typeof body.authorizationUrl === "string" &&
        /^https?:\/\//.test(body.authorizationUrl)
      ) {
        started = { loginId: body.loginId, authorizationUrl: body.authorizationUrl };
      } else if (response.status === 404) {
        code = "NO_SIGN_IN";
      } else if (isObject(body) && isObject(body.error) && typeof body.error.code === "string") {
        code = CODE.test(body.error.code) ? body.error.code : "UNKNOWN";
      }
    } catch {
      code = "SERVICE_UNREACHABLE";
    }
    if (started === undefined) {
      request.log.warn({ code }, "dashboard sign-in could not start");
      if (code === "NO_SIGN_IN") {
        return words(
          reply,
          502,
          page("Sign-in is not set up", [
            "The identity service has no company sign-in set up, so nobody can sign in to the dashboard.",
            "Next: Ask whoever runs Custos to set up the company sign-in (the SSO_ settings on the identity service).",
          ]),
        );
      }
      return words(reply, code === "RETURN_URL_NOT_ALLOWED" ? 400 : 502, refusalPage(code));
    }
    const pendingId = sessions.startPending(started.loginId);
    if (pendingId === null) return words(reply, 503, refusalPage("SSO_BUSY"));
    reply.header(
      "set-cookie",
      // Lax, not Strict: the way back from a hosted company login is a
      // redirect chain that starts on another site (ADR 0022 §4).
      cookie(PENDING_COOKIE, pendingId, "HttpOnly; SameSite=Lax; Path=/login; Max-Age=300"),
    );
    return reply.redirect(started.authorizationUrl, 303);
  });

  app.get("/login/done", async (request, reply) => {
    reply.header("set-cookie", clearPending);
    const query = request.query as Record<string, unknown>;
    const pendingId = cookieValue(request.headers.cookie, PENDING_COOKIE);
    // Used up by this attempt, right or wrong.
    const loginId = pendingId === undefined ? null : sessions.takePending(pendingId);
    if (typeof query.error === "string") {
      const code = CODE.test(query.error) ? query.error : "UNKNOWN";
      request.log.info({ code }, "dashboard sign-in refused by identity");
      return words(reply, 401, refusalPage(code));
    }
    if (loginId === null) {
      request.log.info({ code: "NO_PENDING_SIGN_IN" }, "dashboard sign-in refused");
      return words(
        reply,
        401,
        page("Sign-in failed", [
          "This sign-in was not started in this browser, or it took too long.",
          "Next: Sign in to the dashboard again.",
        ]),
      );
    }
    const loginCode = query.code;
    if (typeof loginCode !== "string" || !LOGIN_CODE.test(loginCode)) {
      request.log.info({ code: "INVALID_LOGIN_CODE" }, "dashboard sign-in refused");
      return words(reply, 401, refusalPage("INVALID_LOGIN_CODE"));
    }
    // A place is held before the key is released, synchronously, so two
    // sign-ins finishing at once cannot both be released into one place: a
    // key minted and then dropped could not be revoked.
    const reservation = sessions.reserve();
    if (reservation === null) return words(reply, 503, TOO_MANY);
    try {
      return await finish(request, reply, loginId, loginCode, reservation);
    } finally {
      reservation.release();
    }
  });

  async function finish(
    request: FastifyRequest,
    reply: FastifyReply,
    loginId: string,
    loginCode: string,
    reservation: Reservation,
  ) {
    let released: z.infer<typeof releasedSchema> | undefined;
    let code = "UNKNOWN";
    try {
      // A longer timeout than reads: cut short, a key identity minted is lost.
      const response = await releaseFetch(
        new URL(`/operator/login/${loginId}/release`, config.services.identity),
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ loginCode }),
        },
      );
      const body: unknown = await response.json().catch(() => undefined);
      const parsed = releasedSchema.safeParse(body);
      if (response.ok && parsed.success) released = parsed.data;
      else if (isObject(body) && isObject(body.error) && typeof body.error.code === "string") {
        code = CODE.test(body.error.code) ? body.error.code : "UNKNOWN";
      }
    } catch {
      code = "SERVICE_UNREACHABLE";
    }
    if (released !== undefined) {
      const readOnly = released.scopes.every((scope) =>
        (READ_SCOPES as readonly string[]).includes(scope),
      );
      // The dashboard can only ever read: a key with anything more is not kept.
      if (!readOnly || Date.parse(released.expiresAt) <= clock.now().getTime()) {
        released = undefined;
        code = "UNKNOWN";
      }
    }
    if (released === undefined) {
      request.log.warn({ code }, "dashboard sign-in refused");
      return words(reply, code === "INVALID_LOGIN_CODE" ? 401 : 502, refusalPage(code));
    }
    const sessionId = sessions.create(
      {
        key: released.operatorKey,
        person: released.name,
        scopes: new Set(released.scopes as ReadScope[]),
        expiresAt: new Date(released.expiresAt),
        state: newSessionReads(),
      },
      reservation,
    );
    request.log.info({ sessions: sessions.size }, "dashboard sign-in finished");
    reply.header("set-cookie", [
      clearPending,
      cookie(SESSION_COOKIE, sessionId, "HttpOnly; SameSite=Strict; Path=/"),
    ]);
    // A page, not a redirect: a Strict cookie set inside a redirect chain
    // that began on another site is not sent on the next hop (ADR 0022 §4).
    return words(
      reply,
      200,
      page(
        "Signed in",
        ["Signed in. Opening the dashboard…"],
        '\n<meta http-equiv="refresh" content="0;url=/">',
      ).replace(signInForm("Try again"), '<p><a href="/">Open the dashboard</a></p>'),
    );
  }

  app.post("/logout", async (request, reply) => {
    // Only the dashboard's own pages may sign someone out.
    if (request.headers.origin !== config.publicOrigin) {
      return reply
        .code(403)
        .type("text/plain; charset=utf-8")
        .send("Sign-out refused: wrong origin.");
    }
    const signedIn = sessionOf(request);
    if (signedIn !== undefined) {
      sessions.end(signedIn.id);
      // The key itself lasts until it expires: no route revokes a
      // control-plane key yet (ADR 0022, Open questions).
      request.log.info({ sessions: sessions.size }, "dashboard sign-out");
    }
    reply.header("set-cookie", clearSession);
    return reply.redirect("/", 303);
  });

  // --- /api/*: view models, only for a signed-in session ---

  const signedOut = (reply: FastifyReply) =>
    reply
      .code(401)
      .header("set-cookie", clearSession)
      .send({ error: { code: "UNAUTHORIZED" } });

  function api(
    path: string,
    schema: z.ZodType<Record<string, string | undefined>>,
    handler: (
      session: Session<SessionReads>,
      query: Record<string, string | undefined>,
    ) => Promise<unknown>,
  ): void {
    app.get(path, async (request, reply) => {
      const signedIn = sessionOf(request);
      if (signedIn === undefined) return signedOut(reply);
      const query = schema.safeParse(request.query);
      if (!query.success) return reply.code(400).send({ error: { code: "INVALID_INPUT" } });
      return handler(signedIn.session, query.data);
    });
  }

  api("/api/session", noQuerySchema, async (session) => ({
    person: escapeHtml(session.person),
    scopes: READ_SCOPES.filter((scope) => session.scopes.has(scope)),
    expiresAt: session.expiresAt.toISOString(),
  }));

  api("/api/now", noQuerySchema, async (session) => {
    const [{ health, downSince }, freshness, agents, revocations, ledger, forged] =
      await Promise.all([
        reader.health(),
        reader.read(session, "freshness"),
        reader.read(session, "agents"),
        reader.read(session, "revocations"),
        reader.read(session, "ledger"),
        reader.read(session, "forged"),
      ]);
    return nowView({
      sealKeyConfigured,
      now: clock.now(),
      health,
      freshness,
      agents,
      revocations,
      ledger,
      forged,
      downSince: reader.downSince(session, downSince),
    });
  });

  api("/api/who", whoQuerySchema, async (session, query) => {
    const [agents, grants, revocations, ledger] = await Promise.all([
      reader.read(session, "agents"),
      reader.read(session, "grants"),
      reader.read(session, "revocations"),
      reader.read(session, "ledger"),
    ]);
    return whoView({
      sealKeyConfigured,
      agents,
      grants,
      revocations,
      ledger,
      ...(query.search === undefined ? {} : { search: query.search }),
    });
  });

  api("/api/proof", proofQuerySchema, async (session, query) => {
    const [ledger, agents] = await Promise.all([
      reader.read(session, "ledger"),
      reader.read(session, "agents"),
    ]);
    return proofView({
      sealKeyConfigured,
      ledger,
      agents,
      ...(query.agent === undefined ? {} : { agentDid: query.agent }),
    });
  });

  api("/api/first-visit", noQuerySchema, async (session) => {
    const [agents, grants, revocations, ledger] = await Promise.all([
      reader.read(session, "agents"),
      reader.read(session, "grants"),
      reader.read(session, "revocations"),
      reader.read(session, "ledger"),
    ]);
    return startView({
      person: session.person,
      agents,
      grants,
      revocations,
      ledger,
      sealKeyConfigured,
    });
  });

  // Anything else: GET serves the page as before; /api/* never does.
  app.setNotFoundHandler(async (request, reply) => {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return reply.code(405).header("allow", "GET").type("text/plain").send("Method not allowed.");
    }
    const path = request.url.split("?")[0] ?? "";
    if (path === "/api" || path.startsWith("/api/")) {
      if (sessionOf(request) === undefined) return signedOut(reply);
      return reply.code(404).send({ error: { code: "NOT_FOUND" } });
    }
    return indexPage(request, reply);
  });

  await app.ready();
  apiRoutesByApp.set(app, apiRoutes);
  return app;
}

const apiRoutesByApp = new WeakMap<object, readonly string[]>();

/** The `/api/*` routes a built server has, for the signed-out test. */
export function apiRoutesOf(app: object): readonly string[] {
  return apiRoutesByApp.get(app) ?? [];
}

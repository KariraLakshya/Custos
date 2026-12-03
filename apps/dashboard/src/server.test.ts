import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { dashboardConfig, loadDashboardEnv } from "./env.js";
import { buildServer } from "./server.js";

// Phase 5's page, served exactly as before the back end (it keeps working
// until the new page replaces it, so `pnpm demo` never breaks).
const config = dashboardConfig(loadDashboardEnv({ LOG_LEVEL: "fatal" }));
const host = { host: config.publicHost };

describe("dashboard server", () => {
  it("serves the dashboard page on GET /", async () => {
    const app = await buildServer({ config });

    const response = await app.inject({ method: "GET", url: "/", headers: host });

    expect(response.statusCode).toBe(200);
    expect(response.headers["content-type"]).toContain("text/html");
    expect(response.body).toContain("Custos");
    expect(response.body).toContain("Live action feed");
    await app.close();
  });

  it("serves the same page regardless of path", async () => {
    const app = await buildServer({ config });

    const response = await app.inject({ method: "GET", url: "/anything", headers: host });

    expect(response.statusCode).toBe(200);
    expect(response.body).toContain("Live action feed");
    await app.close();
  });

  it("serves the compiled foreign.js as a JavaScript module the browser will accept", async () => {
    const dir = await mkdtemp(join(tmpdir(), "custos-dashboard-"));
    try {
      await writeFile(join(dir, "foreign.js"), "export const marker = 1;");
      const app = await buildServer({ config, assetDir: dir });

      const response = await app.inject({ method: "GET", url: "/foreign.js?v=1", headers: host });

      expect(response.statusCode).toBe(200);
      expect(response.headers["content-type"]).toBe("text/javascript; charset=utf-8");
      expect(response.body).toBe("export const marker = 1;");
      await app.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("answers 404, not the page, when foreign.js has not been built", async () => {
    const dir = await mkdtemp(join(tmpdir(), "custos-dashboard-"));
    try {
      const app = await buildServer({ config, assetDir: dir });

      const response = await app.inject({ method: "GET", url: "/foreign.js", headers: host });

      expect(response.statusCode).toBe(404);
      await app.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("loads the cross-organisation panel's module separately from the rest of the page", async () => {
    const app = await buildServer({ config });

    const body = (await app.inject({ method: "GET", url: "/", headers: host })).body;

    // A classic script that loads the panel's module on its own, so a failed
    // import cannot take the rest of the page down with it.
    expect(body).not.toContain('<script type="module">');
    expect(body).toContain('import("/foreign.js")');
    expect(body).toContain('id="foreign-panel"');
    await app.close();
  });

  it("listens on this computer only by default (ADR 0022 §4)", async () => {
    expect(config.host).toBe("127.0.0.1");
    const app = await buildServer({ config });
    await app.listen({ port: 0, host: config.host });
    try {
      const address = app.server.address();
      if (address === null || typeof address === "string") throw new Error("no port");
      expect(address.address).toBe("127.0.0.1");
    } finally {
      await app.close();
    }
  });
});

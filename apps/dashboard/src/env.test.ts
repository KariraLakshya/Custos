import { describe, expect, it } from "vitest";
import { dashboardConfig, loadDashboardEnv } from "./env.js";

// A real Ed25519 multibase public key (the test audit key of the fixtures is
// read in api.test.ts; any valid one serves here).
const KEY = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

describe("dashboard env", () => {
  it("defaults PORT to 4005", () => {
    expect(loadDashboardEnv({}).PORT).toBe(4005);
  });

  it("coerces PORT from a string", () => {
    expect(loadDashboardEnv({ PORT: "5000" }).PORT).toBe(5000);
  });

  it("defaults to this computer, the local services and no accepted seal key", () => {
    const config = dashboardConfig(loadDashboardEnv({}));
    expect(config).toMatchObject({
      host: "127.0.0.1",
      publicOrigin: "http://localhost:4005",
      returnTo: "http://localhost:4005/login/done",
      publicHost: "localhost:4005",
      secureCookies: false,
      services: {
        identity: "http://localhost:4001",
        vault: "http://localhost:4002",
        revocation: "http://localhost:4003",
        audit: "http://localhost:4004",
      },
      identityIssuerDid: "did:web:localhost%3A4001",
      sealKeys: [],
      readTimeoutMs: 5_000,
    });
  });

  it("the public address follows PORT, and https makes cookies Secure", () => {
    expect(dashboardConfig(loadDashboardEnv({ PORT: "4105" })).returnTo).toBe(
      "http://localhost:4105/login/done",
    );
    const https = dashboardConfig(
      loadDashboardEnv({ DASHBOARD_PUBLIC_URL: "https://dashboard.example.com" }),
    );
    expect(https.secureCookies).toBe(true);
    expect(https.publicHost).toBe("dashboard.example.com");
  });

  it("reads the accepted seal keys, comma separated", () => {
    expect(
      dashboardConfig(loadDashboardEnv({ DASHBOARD_AUDIT_SEAL_KEYS: ` ${KEY}, ${KEY} ` })).sealKeys,
    ).toEqual([KEY, KEY]);
  });

  it.each([
    ["DASHBOARD_AUDIT_SEAL_KEYS", "not-a-key"],
    ["DASHBOARD_PUBLIC_URL", "http://dashboard.example.com"],
    ["DASHBOARD_PUBLIC_URL", "http://localhost:4005/"],
    ["DASHBOARD_PUBLIC_URL", "http://localhost:4005/dash"],
    ["DASHBOARD_PUBLIC_URL", "https://user:pw@dashboard.example.com"],
    ["DASHBOARD_IDENTITY_ISSUER_DID", "did:key:abc"],
    ["DASHBOARD_READ_TIMEOUT_MS", "0"],
    ["DASHBOARD_VAULT_URL", "not a url"],
  ])("refuses to boot on %s=%s", (name, value) => {
    expect(() => loadDashboardEnv({ [name]: value })).toThrow(/Invalid environment configuration/);
  });
});

describe("dashboard env, review fixes", () => {
  it.each(["not a url", "://", "localhost:4005"])(
    "refuses DASHBOARD_PUBLIC_URL=%s with a configuration error, not a crash",
    (value) => {
      expect(() => loadDashboardEnv({ DASHBOARD_PUBLIC_URL: value })).toThrow(
        /Invalid environment configuration/,
      );
    },
  );

  it("accepts the loopback forms only for the default address", () => {
    expect(dashboardConfig(loadDashboardEnv({})).loopbackAliases).toEqual([
      "127.0.0.1:4005",
      "[::1]:4005",
    ]);
    expect(
      dashboardConfig(loadDashboardEnv({ DASHBOARD_PUBLIC_URL: "http://localhost:4005" }))
        .loopbackAliases,
    ).toEqual([]);
  });
});

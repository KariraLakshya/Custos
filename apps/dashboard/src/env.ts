import { baseEnvSchema, loadEnv } from "@custos/config";
import { multibaseToPublicKey } from "@custos/core";
import { z } from "zod";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Origin only (`http://localhost:4005`), in the form `new URL()` prints; https unless on this computer. */
const originSchema = z
  .string()
  .url()
  .refine((value) => {
    // Zod runs this even after `.url()` failed: never let `new URL` throw here.
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      return false;
    }
    return (
      (url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.has(url.hostname))) &&
      url.username === "" &&
      url.password === "" &&
      url.origin === value
    );
  }, "must be an origin such as http://localhost:4005 (no path, no trailing slash), https unless on this computer");

const serviceUrl = (fallback: string) => z.string().url().default(fallback);

export const envSchema = baseEnvSchema.extend({
  PORT: z.coerce.number().int().positive().default(4005),
  // Where the dashboard listens (ADR 0022 §4): this computer only, unless a
  // container sets 0.0.0.0 inside its own network namespace.
  DASHBOARD_HOST: z.string().min(1).default("127.0.0.1"),
  // The dashboard's own address as a browser reaches it. It is the sign-in's
  // return address (`<this>/login/done`, which must be in identity's
  // SSO_RETURN_URLS character for character), the only Host accepted, the
  // only Origin a sign-out is accepted from, and https makes cookies Secure.
  // Default: http://localhost:<PORT>.
  DASHBOARD_PUBLIC_URL: originSchema.optional(),
  // The services it reads, with the signed-in person's key.
  DASHBOARD_IDENTITY_URL: serviceUrl("http://localhost:4001"),
  DASHBOARD_VAULT_URL: serviceUrl("http://localhost:4002"),
  DASHBOARD_REVOCATION_URL: serviceUrl("http://localhost:4003"),
  DASHBOARD_AUDIT_URL: serviceUrl("http://localhost:4004"),
  // The identity service's DID, pinned here: delegation chains in the audit
  // log are re-checked against it, never against a DID an entry names.
  DASHBOARD_IDENTITY_ISSUER_DID: z
    .string()
    .regex(/^did:web:[\x21-\x7E]{1,500}$/, "must be a did:web DID")
    .default("did:web:localhost%3A4001"),
  // The audit log's seal keys this dashboard accepts (multibase, comma
  // separated; screen G). Public keys, not secrets. Unset: the dashboard
  // never shows the log as verified and asks a person to set one. The key a
  // running audit service publishes is never trusted on its own.
  DASHBOARD_AUDIT_SEAL_KEYS: z
    .string()
    .optional()
    .transform((value, ctx) => {
      const keys = (value ?? "")
        .split(",")
        .map((key) => key.trim())
        .filter((key) => key !== "");
      for (const key of keys) {
        if (!multibaseToPublicKey(key).ok) {
          ctx.addIssue({ code: "custom", message: `not an Ed25519 multibase key: ${key}` });
          return z.NEVER;
        }
      }
      return keys;
    }),
  // Every read of a service gives up after this long (screen D).
  DASHBOARD_READ_TIMEOUT_MS: z.coerce.number().int().min(100).max(60_000).default(5_000),
});

export type Env = z.infer<typeof envSchema>;

export function loadDashboardEnv(source?: Record<string, string | undefined>): Env {
  return loadEnv(envSchema, source);
}

/** What the server is built from: the validated settings, in the shape it uses. */
export interface DashboardConfig {
  readonly logLevel: Env["LOG_LEVEL"];
  readonly port: number;
  readonly host: string;
  /** `http://localhost:4005`: no trailing slash. */
  readonly publicOrigin: string;
  /** The exact sign-in return address sent to identity. */
  readonly returnTo: string;
  /** The `Host` header the dashboard answers to. */
  readonly publicHost: string;
  /**
   * Loopback spellings of the default address (`127.0.0.1:<PORT>`,
   * `[::1]:<PORT>`), redirected to `publicOrigin` so old bookmarks work.
   * Empty when `DASHBOARD_PUBLIC_URL` is set: then only its host is accepted.
   */
  readonly loopbackAliases: readonly string[];
  readonly secureCookies: boolean;
  readonly services: {
    readonly identity: string;
    readonly vault: string;
    readonly revocation: string;
    readonly audit: string;
  };
  readonly identityIssuerDid: string;
  readonly sealKeys: readonly string[];
  readonly readTimeoutMs: number;
}

export function dashboardConfig(env: Env): DashboardConfig {
  const publicOrigin = env.DASHBOARD_PUBLIC_URL ?? `http://localhost:${env.PORT}`;
  const url = new URL(publicOrigin);
  return {
    logLevel: env.LOG_LEVEL,
    port: env.PORT,
    host: env.DASHBOARD_HOST,
    publicOrigin,
    returnTo: `${publicOrigin}/login/done`,
    publicHost: url.host,
    loopbackAliases:
      env.DASHBOARD_PUBLIC_URL === undefined ? [`127.0.0.1:${env.PORT}`, `[::1]:${env.PORT}`] : [],
    secureCookies: url.protocol === "https:",
    services: {
      identity: env.DASHBOARD_IDENTITY_URL,
      vault: env.DASHBOARD_VAULT_URL,
      revocation: env.DASHBOARD_REVOCATION_URL,
      audit: env.DASHBOARD_AUDIT_URL,
    },
    identityIssuerDid: env.DASHBOARD_IDENTITY_ISSUER_DID,
    sealKeys: env.DASHBOARD_AUDIT_SEAL_KEYS,
    readTimeoutMs: env.DASHBOARD_READ_TIMEOUT_MS,
  };
}

import pino, { type Logger, type LoggerOptions } from "pino";

const SECRET_FIELD_NAMES = [
  "token",
  "accessToken",
  "refreshToken",
  "privateKey",
  "secret",
  "secretKey",
  "apiKey",
  "password",
  "credential",
  "credentials",
  // Control-plane API keys travel as `Authorization: Bearer ...` (ADR 0008).
  "authorization",
  // An SSO login's operator key, and a dashboard sign-in's one-time code (ADR 0022 §4).
  "operatorKey",
  "loginCode",
  // The dashboard's session and pending sign-in cookies (ADR 0022 §4), as
  // request and response headers.
  "cookie",
  "set-cookie",
];

// A name that is not a plain identifier (`set-cookie`) needs the bracket form.
const segment = (field: string): string =>
  /^[A-Za-z_$][\w$]*$/.test(field) ? `.${field}` : `["${field}"]`;

export const redactionPaths = SECRET_FIELD_NAMES.flatMap((field) => [
  segment(field).replace(/^\./, ""),
  `*${segment(field)}`,
  `*.*${segment(field)}`,
]);

export function createLogger(
  options: LoggerOptions = {},
  destination?: pino.DestinationStream,
): Logger {
  const merged: LoggerOptions = {
    level: "info",
    ...options,
    // Re-applied after the spread so a caller-supplied `redact` can never disable it.
    redact: { paths: redactionPaths, censor: "[REDACTED]" },
  };
  return destination ? pino(merged, destination) : pino(merged);
}

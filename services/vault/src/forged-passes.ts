import { refusalFor } from "@custos/contracts";
import type { InvokeToolError } from "./calls/invoke.js";
import type { IssueToolTokenError } from "./tokens/issue.js";

/**
 * Counts forged or broken passes in the last hour, in memory (ADR 0022 §6,
 * founder 2026-11-27). They never reach the audit log, by design (ADR 0008:
 * a stranger must not be able to fill the evidence log), so this count is
 * how the dashboard shows them. It is not evidence and names no agent.
 *
 * Fixed memory, nothing keyed by caller input: one slot per minute, each
 * stamped with the minute it holds, so a slot left from an earlier hour is
 * reset on its next write and skipped on read. 61 slots, not 60: "the last
 * hour" includes its edge (ADR 0022 §5, step 7 note), so the window is the
 * current minute plus the 60 before it, and with 60 slots the oldest of those
 * would share a slot with the current one. Resolution is one minute.
 *
 * `record` is O(1), with no I/O and no await: it sits on the hot path.
 */
export interface ForgedPassCounter {
  record(now: Date): void;
  read(now: Date): { readonly lastHour: number; readonly countingSince: string };
}

const MINUTE_MS = 60_000;
const SLOTS = 61;

export function createForgedPassCounter(startedAt: Date): ForgedPassCounter {
  const countingSince = startedAt.toISOString();
  // -1 marks a slot never written; no real minute is negative after 1970.
  const minutes = new Float64Array(SLOTS).fill(-1);
  const counts = new Float64Array(SLOTS);

  return {
    record(now) {
      const minute = Math.floor(now.getTime() / MINUTE_MS);
      const slot = minute % SLOTS;
      if (minutes[slot] !== minute) {
        minutes[slot] = minute;
        counts[slot] = 0;
      }
      counts[slot] = (counts[slot] ?? 0) + 1;
    },

    read(now) {
      const current = Math.floor(now.getTime() / MINUTE_MS);
      let lastHour = 0;
      for (let slot = 0; slot < SLOTS; slot += 1) {
        const minute = minutes[slot] ?? -1;
        // A minute ahead of `now` (the clock moved back) is not "the last hour".
        if (minute >= current - (SLOTS - 1) && minute <= current) lastHour += counts[slot] ?? 0;
      }
      return { lastHour, countingSince };
    },
  };
}

/** Counted only when the catalogue calls it the product working, never an alarm. */
function normal(code: string, reason: string): boolean {
  return refusalFor(code, reason).severity === "normal";
}

/**
 * Whether a `/tokens` refusal is a forged or broken pass to count. Counted:
 * the presented credential or its proof of possession was refused, and the
 * vault does not audit it. Not counted: refusals the vault audits
 * (`POLICY_DENIED`, `AGENT_REVOKED`, `DELEGATION_DENIED`), so none is shown
 * twice; alarms (`UNVERIFIABLE_ISSUER`, `SIGNING_FAILED`, and the alarm
 * reason `REPLAY_CACHE_FULL`), which are red through health; and
 * `UNKNOWN_TOOL`, which is about the tool name, not the pass.
 *
 * The switch has no default, so a new code fails typecheck until it is decided.
 */
export function isForgedPassAtIssue(error: IssueToolTokenError): boolean {
  switch (error.code) {
    case "INVALID_AGENT_CREDENTIAL":
    case "INVALID_PROOF_OF_POSSESSION":
      return normal(error.code, error.reason);
    case "POLICY_DENIED":
    case "AGENT_REVOKED":
    case "DELEGATION_DENIED":
    case "UNVERIFIABLE_ISSUER":
    case "SIGNING_FAILED":
    case "UNKNOWN_TOOL":
      return false;
  }
}

/**
 * Whether a `/call` refusal is a forged or broken pass to count: only
 * `INVALID_TOKEN`, the one outcome `invokeTool` does not audit. Every other
 * refusal there comes after the token verified and is audited
 * (`ACTION_MISMATCH` included), or is an alarm (`REVOCATION_STATE_STALE`).
 */
export function isForgedPassAtCall(error: InvokeToolError): boolean {
  switch (error.code) {
    case "INVALID_TOKEN":
      return normal(error.code, error.reason);
    case "ACTION_MISMATCH":
    case "AGENT_REVOKED":
    case "REVOCATION_STATE_STALE":
    case "REVOCATION_STATE_UNKNOWN_AGENT":
    case "UNKNOWN_TOOL":
    case "UNKNOWN_ACTION":
    case "INVALID_INPUT":
    case "UPSTREAM_ERROR":
      return false;
  }
}

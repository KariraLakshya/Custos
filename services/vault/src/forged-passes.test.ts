import { describe, expect, it } from "vitest";
import type { InvokeToolError } from "./calls/invoke.js";
import {
  createForgedPassCounter,
  isForgedPassAtCall,
  isForgedPassAtIssue,
} from "./forged-passes.js";
import type { IssueToolTokenError } from "./tokens/issue.js";

const START = new Date("2026-11-29T14:01:30.000Z");
const at = (ms: number) => new Date(START.getTime() + ms);
const MIN = 60_000;

describe("createForgedPassCounter", () => {
  it("starts at zero and says when it started counting", () => {
    const counter = createForgedPassCounter(START);
    expect(counter.read(START)).toEqual({ lastHour: 0, countingSince: START.toISOString() });
  });

  it("counts each pass recorded, within a minute and across minutes", () => {
    const counter = createForgedPassCounter(START);
    counter.record(at(0));
    counter.record(at(1_000));
    counter.record(at(5 * MIN));
    expect(counter.read(at(5 * MIN)).lastHour).toBe(3);
  });

  it("includes a pass exactly one hour old (the edge is in)", () => {
    const counter = createForgedPassCounter(START);
    counter.record(at(0));
    expect(counter.read(at(60 * MIN)).lastHour).toBe(1);
  });

  it("keeps the edge in even when a new pass lands in the current minute", () => {
    const counter = createForgedPassCounter(START);
    counter.record(at(0));
    counter.record(at(60 * MIN));
    expect(counter.read(at(60 * MIN)).lastHour).toBe(2);
  });

  it("drops a pass once its minute is more than an hour old", () => {
    const counter = createForgedPassCounter(START);
    counter.record(at(0));
    // START is 30 s into its minute; that minute leaves the window 61 minutes on.
    expect(counter.read(at(61 * MIN)).lastHour).toBe(0);
  });

  it("resets a slot reused an hour later instead of adding to it", () => {
    const counter = createForgedPassCounter(START);
    counter.record(at(0));
    counter.record(at(0));
    // 61 minutes on, the same slot holds the new minute only.
    counter.record(at(61 * MIN));
    expect(counter.read(at(61 * MIN)).lastHour).toBe(1);
  });

  it("rolls over many hours without growing or keeping old counts", () => {
    const counter = createForgedPassCounter(START);
    for (let minute = 0; minute < 24 * 60; minute += 1) counter.record(at(minute * MIN));
    const end = at((24 * 60 - 1) * MIN);
    // The current minute plus the 60 before it, one pass each.
    expect(counter.read(end).lastHour).toBe(61);
  });

  it("does not count a minute ahead of now (the clock moved back)", () => {
    const counter = createForgedPassCounter(START);
    counter.record(at(10 * MIN));
    expect(counter.read(at(0)).lastHour).toBe(0);
  });

  it("a restart is a new counter: zero again, with a new start time", () => {
    const before = createForgedPassCounter(START);
    before.record(at(0));
    const restartedAt = at(10 * MIN);
    const after = createForgedPassCounter(restartedAt);
    expect(after.read(restartedAt)).toEqual({
      lastHour: 0,
      countingSince: restartedAt.toISOString(),
    });
    expect(before.read(restartedAt).lastHour).toBe(1);
  });
});

describe("isForgedPassAtIssue (POST /tokens)", () => {
  it.each<IssueToolTokenError>([
    { code: "INVALID_AGENT_CREDENTIAL", reason: "UNTRUSTED_ISSUER" },
    { code: "INVALID_AGENT_CREDENTIAL", reason: "SIGNATURE_INVALID" },
    { code: "INVALID_AGENT_CREDENTIAL", reason: "MALFORMED_CREDENTIAL" },
    { code: "INVALID_AGENT_CREDENTIAL", reason: "MISSING_SUBJECT" },
    { code: "INVALID_AGENT_CREDENTIAL", reason: "credentialStatus names another list" },
    { code: "INVALID_PROOF_OF_POSSESSION", reason: "SIGNATURE_INVALID" },
    { code: "INVALID_PROOF_OF_POSSESSION", reason: "REPLAYED" },
    { code: "INVALID_PROOF_OF_POSSESSION", reason: "STALE" },
    { code: "INVALID_PROOF_OF_POSSESSION", reason: "WRONG_AUDIENCE" },
    { code: "INVALID_PROOF_OF_POSSESSION", reason: "WRONG_REQUEST" },
    { code: "INVALID_PROOF_OF_POSSESSION", reason: "MALFORMED_PROOF" },
    { code: "INVALID_PROOF_OF_POSSESSION", reason: "WRONG_TYPE" },
  ])("counts $code ($reason)", (error) => {
    expect(isForgedPassAtIssue(error)).toBe(true);
  });

  it.each<[string, IssueToolTokenError]>([
    ["an alarm reason", { code: "INVALID_PROOF_OF_POSSESSION", reason: "REPLAY_CACHE_FULL" }],
    ["an alarm", { code: "UNVERIFIABLE_ISSUER", reason: "fetch failed" }],
    ["an alarm", { code: "SIGNING_FAILED", reason: "kms down" }],
    ["audited", { code: "POLICY_DENIED", agentId: "did:web:a", tool: "t" }],
    ["audited", { code: "AGENT_REVOKED", agentId: "did:web:a" }],
    ["audited", { code: "DELEGATION_DENIED", agentId: "did:web:a", reason: "SIGNATURE_INVALID" }],
    ["not about the pass", { code: "UNKNOWN_TOOL", tool: "t" }],
  ])("does not count %s: %o", (_why, error) => {
    expect(isForgedPassAtIssue(error)).toBe(false);
  });
});

describe("isForgedPassAtCall (POST /call)", () => {
  it.each<InvokeToolError>([
    { code: "INVALID_TOKEN", reason: "SIGNATURE_INVALID" },
    { code: "INVALID_TOKEN", reason: "EXPIRED" },
    { code: "INVALID_TOKEN", reason: "MALFORMED_TOKEN" },
  ])("counts $code ($reason)", (error) => {
    expect(isForgedPassAtCall(error)).toBe(true);
  });

  it.each<InvokeToolError>([
    { code: "ACTION_MISMATCH" },
    { code: "AGENT_REVOKED", agentId: "did:web:a" },
    { code: "REVOCATION_STATE_STALE", reason: "old" },
    { code: "REVOCATION_STATE_UNKNOWN_AGENT", agentId: "did:web:a" },
    { code: "UNKNOWN_TOOL", tool: "t" },
    { code: "UNKNOWN_ACTION", action: "a" },
    { code: "INVALID_INPUT", reason: "bad" },
    { code: "UPSTREAM_ERROR", reason: "500" },
  ])("does not count $code (audited after the token verified, or an alarm)", (error) => {
    expect(isForgedPassAtCall(error)).toBe(false);
  });
});

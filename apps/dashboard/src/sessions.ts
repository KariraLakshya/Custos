import { randomBytes } from "node:crypto";

/**
 * Sign-ins in progress and signed-in sessions (ADR 0022 §4), in this
 * process's memory only: nothing about them is ever written to disk, so a
 * restart ends every session. Correct for a single dashboard instance, like
 * the vault's replay cache.
 */

/** A pending sign-in waits this long for the browser to come back from the company login. */
export const PENDING_TTL_MS = 5 * 60_000;
export const MAX_PENDING = 32;
export const MAX_SESSIONS = 64;

/** The four read scopes (ADR 0022 §3): the only ones a dashboard key may hold. */
export const READ_SCOPES = [
  "audit:read",
  "revocations:read",
  "policies:read",
  "agents:read",
] as const;
export type ReadScope = (typeof READ_SCOPES)[number];

export interface Session<T> {
  /** The person's read-only key. Never sent to the browser, never logged. */
  readonly key: string;
  /** Who signed in, as identity named them (their company email). */
  readonly person: string;
  readonly scopes: ReadonlySet<ReadScope>;
  readonly expiresAt: Date;
  /** What the server keeps for this session (its reads). */
  readonly state: T;
}

export interface Sessions<T> {
  /** A random id for the browser's pending cookie; null when too many are in progress. */
  startPending(loginId: string): string | null;
  /** The login a pending cookie belongs to, used up by asking; null if unknown or too old. */
  takePending(pendingId: string): string | null;
  pendingFull(): boolean;
  sessionsFull(): boolean;
  /**
   * Holds one session place, synchronously, before a key is released, so a
   * key identity mints is never thrown away for want of room. Null when full.
   */
  reserve(): Reservation | null;
  /** Turns a reservation into a session: its random id for the session cookie. */
  create(session: Session<T>, reservation: Reservation): string;
  /** The session, or undefined once its key has expired (it is then ended). */
  get(sessionId: string): Session<T> | undefined;
  end(sessionId: string): void;
  readonly size: number;
}

export interface Reservation {
  /** Gives the place back; does nothing once used or released. */
  release(): void;
}

const ID = /^[A-Za-z0-9_-]{43}$/;

export function createSessions<T>(options: {
  readonly clock: { now(): Date };
  readonly randomId?: () => string;
  readonly maxPending?: number;
  readonly maxSessions?: number;
  readonly pendingTtlMs?: number;
}): Sessions<T> {
  const randomId = options.randomId ?? (() => randomBytes(32).toString("base64url"));
  const maxPending = options.maxPending ?? MAX_PENDING;
  const maxSessions = options.maxSessions ?? MAX_SESSIONS;
  const pendingTtlMs = options.pendingTtlMs ?? PENDING_TTL_MS;
  const pending = new Map<string, { readonly loginId: string; readonly expiresAt: number }>();
  const sessions = new Map<string, Session<T>>();
  const reservations = new Set<Reservation>();
  const now = () => options.clock.now().getTime();

  function sweep(): void {
    const at = now();
    for (const [id, entry] of pending) if (entry.expiresAt <= at) pending.delete(id);
    for (const [id, session] of sessions)
      if (session.expiresAt.getTime() <= at) sessions.delete(id);
  }

  return {
    startPending(loginId) {
      sweep();
      if (pending.size >= maxPending) return null;
      const id = randomId();
      pending.set(id, { loginId, expiresAt: now() + pendingTtlMs });
      return id;
    },
    takePending(pendingId) {
      if (!ID.test(pendingId)) return null;
      const entry = pending.get(pendingId);
      pending.delete(pendingId);
      return entry === undefined || entry.expiresAt <= now() ? null : entry.loginId;
    },
    pendingFull() {
      sweep();
      return pending.size >= maxPending;
    },
    sessionsFull() {
      sweep();
      return sessions.size + reservations.size >= maxSessions;
    },
    reserve() {
      sweep();
      if (sessions.size + reservations.size >= maxSessions) return null;
      const reservation: Reservation = { release: () => reservations.delete(reservation) };
      reservations.add(reservation);
      return reservation;
    },
    create(session, reservation) {
      if (!reservations.delete(reservation)) throw new Error("create needs a held reservation");
      const id = randomId();
      sessions.set(id, session);
      return id;
    },
    get(sessionId) {
      if (!ID.test(sessionId)) return undefined;
      const session = sessions.get(sessionId);
      if (session === undefined) return undefined;
      if (session.expiresAt.getTime() <= now()) {
        sessions.delete(sessionId);
        return undefined;
      }
      return session;
    },
    end(sessionId) {
      sessions.delete(sessionId);
    },
    get size() {
      sweep();
      return sessions.size;
    },
  };
}

/** The value of one cookie in a `Cookie` header; undefined if absent or sent twice. */
export function cookieValue(header: string | undefined, name: string): string | undefined {
  if (header === undefined) return undefined;
  const values = header
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`))
    .map((part) => part.slice(name.length + 1));
  return values.length === 1 ? values[0] : undefined;
}

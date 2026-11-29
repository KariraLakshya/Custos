/**
 * Every call the dashboard makes to a Custos service (ADR 0022 §5): a
 * timeout and a size cap on each, so a service that accepts the connection
 * and never answers, or answers without end, shows as "not answering"
 * rather than holding a request open.
 */

/** Big enough for a long audit log; anything bigger is refused, never cut short. */
export const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

export class ResponseTooLarge extends Error {
  constructor(url: string) {
    super(`${url}: response larger than the dashboard accepts`);
  }
}

/**
 * Wraps `fetch` so the whole exchange, body included, ends within
 * `timeoutMs` and the body never grows past `maxBytes`. The body is read
 * here, so a caller's later `.json()` cannot wait on the network.
 */
export function boundedFetch(
  base: typeof fetch,
  options: { readonly timeoutMs: number; readonly maxBytes?: number },
): typeof fetch {
  const maxBytes = options.maxBytes ?? MAX_RESPONSE_BYTES;
  const bounded = async (input: string | URL | Request, init: RequestInit = {}) => {
    const timeout = AbortSignal.timeout(options.timeoutMs);
    const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
    const response = await base(input, { ...init, signal, redirect: "manual" });
    const url = input instanceof Request ? input.url : String(input);
    const declared = Number(response.headers.get("content-length") ?? "0");
    if (declared > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new ResponseTooLarge(url);
    }
    const chunks: Uint8Array[] = [];
    let size = 0;
    if (response.body !== null) {
      const reader = response.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new ResponseTooLarge(url);
        }
        chunks.push(value);
      }
    }
    const nullBody = [101, 204, 205, 304].includes(response.status);
    return new Response(nullBody ? null : Buffer.concat(chunks), {
      status: response.status,
      headers: response.headers,
    });
  };
  return bounded as typeof fetch;
}

/** One read's outcome, before it becomes a view's `Source`. */
export type ReadOutcome<T> =
  | { readonly kind: "ok"; readonly data: T }
  /** Did not answer, timed out, answered an error or something unreadable. */
  | { readonly kind: "failed" }
  /** 403: the key may not read this. */
  | { readonly kind: "forbidden" }
  /** 401 on a read the session's scopes allow: the key itself is no longer valid. */
  | { readonly kind: "unauthorized" };

/** GET `url` as JSON with the person's key; `parse` returns undefined for an answer it cannot read. */
export async function readJson<T>(
  doFetch: typeof fetch,
  url: URL,
  apiKey: string | undefined,
  parse: (body: unknown) => T | undefined,
): Promise<ReadOutcome<T>> {
  let response: Response;
  try {
    response = await doFetch(
      url,
      apiKey === undefined ? {} : { headers: { authorization: `Bearer ${apiKey}` } },
    );
  } catch {
    return { kind: "failed" };
  }
  if (response.status === 401) return { kind: "unauthorized" };
  if (response.status === 403) return { kind: "forbidden" };
  if (!response.ok) return { kind: "failed" };
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return { kind: "failed" };
  }
  const data = parse(body);
  return data === undefined ? { kind: "failed" } : { kind: "ok", data };
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

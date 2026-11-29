# Vault

Holds tool credentials, issues scoped tokens and makes tool calls. Default port 4002 (`PORT`). Source: `services/vault/src/server.ts`.

## `GET /health`

`200 { "status": "ok", "service": "vault" }`

## `POST /credentials`

Store a tool's credential, encrypted. **Scope:** `credentials:write` (operator).

```json
{ "tool": "stripe", "secret": "sk_test_..." }
```

`201 { "tool": "stripe" }`. The secret is never returned. `400 INVALID_INPUT` if either field is missing or empty. Audited with the principal (never the secret).

## `POST /policies`

Grant an agent a tool. **Scope:** `policies:write` (operator).

```json
{ "agentId": "did:web:localhost%3A4001:agents:3f2b8c1e-...", "tool": "mock-database" }
```

`agentId` is the agent's **DID**. `201 { "agentId": "...", "tool": "..." }`. The grant records who made it. There is no route to remove a grant.

## `GET /policies`

List grants. **Scope:** `policies:read` (operator). Optional query: `agent` (a DID), `limit`, `cursor`.

```json
{
  "grants": [
    {
      "agentDid": "did:web:localhost%3A4001:agents:3f2b8c1e-...",
      "tool": "mock-database",
      "grantedBy": {
        "kind": "operator",
        "id": "a6b2cc20050d6a5d",
        "name": "alice",
        "via": "custos-admin"
      },
      "createdAt": "2026-11-18T10:01:00.000Z"
    }
  ],
  "nextCursor": null
}
```

It never returns tool credentials. `grantedBy` is `null` for grants made before it was recorded. The cursor is opaque. Paged: up to `limit` items (1 to 200, default 50); pass the returned `nextCursor` as `cursor` for the next page (`null` on the last page). Unknown or repeated query parameters, a malformed value or a `limit` over 200 get `400 { "error": { "code": "INVALID_INPUT" } }`. Reads are not audited.

## `POST /tokens`

Ask for a 60-second scoped token. No API key: the agent is authenticated by its credential and proof of possession.

```json
{
  "tool": "mock-database",
  "action": "query",
  "credential": { "issuer": "did:web:localhost%3A4001", "...": "..." },
  "proof": "<token-request proof>",
  "delegation": { "handOffs": ["..."], "credentials": [{ "...": "..." }] }
}
```

| Field            | Rules                                                                                                                    |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `tool`, `action` | 1 to 128 characters each                                                                                                 |
| `credential`     | The agent's credential exactly as issued                                                                                 |
| `proof`          | Signed by the agent's key, addressed to `<VAULT_PUBLIC_URL>/tokens`, bound to this tool and action. 1 to 4096 characters |
| `delegation`     | Optional: a chain the agent acts under                                                                                   |

`200 { "token": "..." }`.

| Status | Code                          | When                                                     |
| ------ | ----------------------------- | -------------------------------------------------------- |
| 400    | `INVALID_INPUT`               | The body doesn't match                                   |
| 401    | `INVALID_AGENT_CREDENTIAL`    | The credential doesn't verify, or is from another issuer |
| 401    | `INVALID_PROOF_OF_POSSESSION` | The proof fails; `reason` says why                       |
| 403    | `POLICY_DENIED`               | The agent has no grant for this tool                     |
| 403    | `AGENT_REVOKED`               | The agent, or an agent in its chain, is revoked          |
| 403    | `DELEGATION_DENIED`           | The chain is refused; `reason` says why                  |
| 404    | `UNKNOWN_TOOL`                | No credential is stored for this tool                    |
| 503    | `REVOCATION_STATE_STALE`      | The vault's revocation view is too old                   |
| 503    | `UNVERIFIABLE_ISSUER`         | The vault can't fetch the identity service's key         |
| 502    | e.g. `SIGNING_FAILED`         | Anything else                                            |

Refusals of an authenticated agent (not a bad credential or proof) are audited.

## `POST /call`

Use a token: the agent calls the tool through the vault.

```json
{ "token": "...", "action": "query", "input": { "table": "customers" } }
```

`200 { "result": ... }`, the tool's answer. Every outcome is audited.

| Status | Code                                                        | When                                                          |
| ------ | ----------------------------------------------------------- | ------------------------------------------------------------- |
| 400    | `INVALID_INPUT` / `UNKNOWN_ACTION`                          | Bad body, or the tool has no such action                      |
| 401    | `INVALID_TOKEN`                                             | Bad signature or expired                                      |
| 401    | `ACTION_MISMATCH`                                           | The token is for another action                               |
| 403    | `AGENT_REVOKED`                                             | The agent, or any agent in the token's chain, is revoked      |
| 503    | `REVOCATION_STATE_STALE` / `REVOCATION_STATE_UNKNOWN_AGENT` | The revocation view is too old, or hasn't recorded this agent |
| 502    | e.g. `UPSTREAM_ERROR`                                       | The tool answered with an error                               |

## `POST /revocations`

The push endpoint the revocation service sends signed tombstones to. No API key: the tombstone's signature, checked against the revocation service's DID document, is what is trusted.

```json
{ "tombstone": "<signed tombstone>" }
```

`202 { "revoked": "<agent DID>" }`. `401 INVALID_TOMBSTONE` if the signature doesn't verify; `502` if it can't be checked.

## `GET /revocations`

The vault's revocation view, for monitoring:

```json
{ "revokedCount": 1, "freshAsOf": "2026-11-18T10:00:05.000Z", "stale": false }
```

## `GET /revocations/freshness`

How fresh the vault's revocation view is, for the dashboard. **Scope:** `revocations:read` (operator).

```json
{ "checkedAt": "2026-11-18T10:00:05.000Z", "stale": false, "maxStalenessMs": 35000 }
```

`checkedAt` is the signed time of the newest revocation list the vault has applied, and `null` until it has applied one. `maxStalenessMs` is how old that may get before the view is stale: the configured staleness bound plus the allowed clock difference with the revocation service. While `stale` is `true` the vault refuses every call. Without a key that has the scope: `401 { "error": { "code": "UNAUTHORIZED" } }`. Reads are not audited.

## `GET /refusals/forged-passes`

How many forged or broken passes the vault refused in the last hour. **Scope:** `audit:read` (operator).

```json
{ "lastHour": 12, "countingSince": "2026-11-18T14:01:00.000Z" }
```

These refusals are never written to the audit log, so that nobody can fill it with junk; this count is how they are shown. Counted: at `POST /tokens`, `INVALID_AGENT_CREDENTIAL` and `INVALID_PROOF_OF_POSSESSION` (a replayed or wrongly signed request, for example), except `REPLAY_CACHE_FULL`; at `POST /call`, `INVALID_TOKEN`. Refusals that are in the audit log, alarms such as `UNVERIFIABLE_ISSUER`, and requests refused as `INVALID_INPUT` are not counted.

The count is kept in memory, by the minute, and names no agent. It starts at zero when the vault starts; `countingSince` is that time, so a count from a vault up for less than an hour covers only that time. "The last hour" includes its edge, to the minute. Without a key that has the scope: `401 { "error": { "code": "UNAUTHORIZED" } }`. Reads are not audited.

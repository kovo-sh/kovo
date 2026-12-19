/**
 * Volatile state-key classifier (k2 support leaf, Council c70 / C70-W1-D-VOLATILE-KEY-K2-MOVE).
 * Pure, synchronous, import-free: oracles in `kernel/oracles/*` and receipts in `kernel/receipts/*` share one
 * definition without a peer k3 -> k3 import. Fail-closed by construction: only wire/timestamp/etag/nonce/trace
 * metadata keys are volatile; every alternative is token-bounded, so a domain or security state key (role, tenant,
 * balance, status, owner, ...) never classifies as volatile and is never dropped from a state fingerprint.
 */

/** camelCase / kebab / spaced key -> lower snake_case (`updatedAt` -> `updated_at`). */
export const snakeKey = (k: string): string =>
  k
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s-]+/g, '_')
    .toLowerCase()

const VOLATILE_STATE_KEY_RE =
  /(?:^|_)(?:ts|timestamp|time|date|now|seen|login|accessed|synced|checked|refreshed|issued|expires|expiry|exp|iat|nbf|ttl|age|uptime|latency|duration)(?:$|_)|(?:_at|_ms|_sec|_ts)$|^(?:jti|nonce|etag|e_tag|version|ver|rev|revision|build|sid|csrf|csrf_token|xsrf_token)$|(?:^|_)(?:request|req|trace|span|correlation|session|csrf|xsrf|nonce)_id$/

/** Volatile (timestamp/nonce/version/trace) state key — excluded from readback state fingerprints and mint leaf pairs. */
export const isVolatileStateKey = (raw: string): boolean => {
  const n = snakeKey(raw)
  return Boolean(n) && VOLATILE_STATE_KEY_RE.test(n)
}

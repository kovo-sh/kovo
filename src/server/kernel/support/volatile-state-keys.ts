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

const TIME_KEY_RE =
  /^(?:ts|timestamp|created|updated|modified|last_modified|expires|expiry|exp|iat|nbf|ttl)$|_(?:at|ts|ms|sec|on)$/

/** Time / expiry descriptor key over a lower snake_case key (`created`, `expires`, `updated_at`, `posted_on`). */
export const isTimeDescriptorKey = (nk: string): boolean => TIME_KEY_RE.test(nk)

const VOLATILE_METADATA_FIELD_RE =
  /^(?:(?:updated|modified|created|edited|touched|accessed|synced|refreshed|checked|seen|fetched|read|written|last_updated|last_modified|last_edited|last_accessed|last_seen|last_touched)_at|last_(?:modified|updated|edited|accessed|seen|synced|refreshed)(?:_time|_timestamp|_ms)?|(?:server_|client_|event_|record_|row_)?(?:timestamp|time_ms|epoch_ms|ts)|mtime|atime|ctime|(?:row_|lock_|optimistic_|entity_|record_|doc_|schema_|data_|object_)?(?:version|ver|rev|revision|generation)|e_?tag|__?v|__?rev|__?etag|__?ts|(?:request|req|trace|correlation|span|tx|transaction|audit|event|invocation|operation|call)_id|nonce|csrf_?token|xsrf_?token|seq(?:uence)?(?:_?(?:num|number|id|no))?|(?:update|edit|write|mutation|modify|access|view|hit|read|sync|monotonic)_(?:count|counter|num|number)|monotonic_?counter|checksum|digest)$/i

/** Volatile metadata leaf (`R3-C-2`: timestamps, versions, etags, trace ids, churn counters) excluded from `stateDelta`. */
export const isVolatileMetadataLeaf = (leaf: string): boolean =>
  VOLATILE_METADATA_FIELD_RE.test(leaf)

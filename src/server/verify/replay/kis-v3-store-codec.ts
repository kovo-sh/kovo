/**
 * c111 W0-B KIS v3 content-addressed storage codec (`kis-cas/v3`).
 *
 * A run's kernel-input snapshots re-carry the same exchange bodies attempt after attempt (each capsule cites the run's
 * growing ledger), so inline capsules cost O(N^2) bytes on multi-megabyte HTML runs. `kis-cas/v3` stores every
 * large string leaf and large JSON subtree of the tagged (`recordKernelCall`) tree ONCE per run in `kis_exchanges` keyed by `(run_id,
 * sha256)`, leaving a `{ $kis: 'exchange', sha256 }` reference in `snapshot_json` — O(N).
 *
 * Hydration is the single reader `readKernelInputSnapshot` (`kernel-input-snapshot.ts`): every reference resolves
 * through a run-scoped `KisExchangeResolver` and its body is re-digested; a missing body or a digest mismatch refuses
 * the whole capsule (fail closed, never a partially hydrated kernel input).
 */
import { createHash } from 'node:crypto'
import type { KisExchangeBlob } from '../../store.ts'

/** Codec stamp of a content-addressed capsule (legacy rows: no stamp = v1 plain JSON, `kis-tagged/v1` = v2 tagged). */
export const KIS_CAS_CODEC = 'kis-cas/v3' as const
/** The `$kis` tag of a content-addressed exchange reference. */
export const KIS_EXCHANGE_TAG = 'exchange' as const
/** The `$kis` tag of a content-addressed JSON subtree reference (body = the subtree's serialized tagged JSON). */
export const KIS_SUBTREE_TAG = 'subtree' as const
/**
 * The `$kis` tag of a content-addressed byte blob reference: a large `bytes` record (a binary export / archive body)
 * is stored once per run as the canonical base64 of its exact bytes (a sidecar `kis_exchanges` body), not as a
 * JSON-escaped Latin-1 string (up to 6 JSON bytes per raw byte), so a multi-MiB binary replays byte-identically.
 */
export const KIS_BLOB_TAG = 'blob' as const
/**
 * String leaves and serialized containers of at least this many UTF-8 bytes are content-addressed (smaller ones stay
 * inline: a reference costs ~90 bytes). Storage layout only: no body is ever truncated or elided, so this bounds nothing the kernel sees.
 */
const KIS_EXCHANGE_INLINE_MAX_BYTES = 4096

const SHA256_HEX = /^[0-9a-f]{64}$/

const kisExchangeDigest = (body: string): string =>
  createHash('sha256').update(body, 'utf8').digest('hex')

/** One body and the SHA-256 of it. {@link VerifiedKisBody.of} is its only mint, so the pair always matches. */
export class VerifiedKisBody {
  readonly sha256: string
  readonly body: string
  private constructor(sha256: string, body: string) {
    this.sha256 = sha256
    this.body = body
  }
  static of(body: string): VerifiedKisBody {
    return new VerifiedKisBody(kisExchangeDigest(body), body)
  }
  /** `body` as the one `sha256` cites; `digested` may answer from an equal body that was already digested. */
  static verify(
    sha256: string,
    body: string,
    digested: KisBodyDigester = VerifiedKisBody.of,
  ): VerifiedKisBody {
    const found = digested(body)
    if (found.sha256 !== sha256) throw new KisExchangeIntegrityError('digest_mismatch')
    return found
  }
}
/** The digest of one body, by its content alone. */
export type KisBodyDigester = (body: string) => VerifiedKisBody

/** Run-scoped lookup of one `kis_exchanges` body by digest (`null` = absent); a raw text is digested on every lookup. */
export type KisExchangeResolver = (sha256: string) => string | VerifiedKisBody | null
/** Inline-only capsules (cassettes, dumps, fixtures): any content-addressed reference fails closed as missing. */
export const KIS_INLINE_ONLY: KisExchangeResolver = () => null

/** Resolver over the blobs of one insert (the capsule just persisted, before any store round-trip). */
export function kisInsertExchangeResolver(
  exchanges: readonly KisExchangeBlob[],
): KisExchangeResolver {
  const bodies = new Map(exchanges.map(e => [e.sha256, e.body]))
  return sha256 => bodies.get(sha256) ?? null
}

export type KisExchangeIntegrityReason =
  | 'missing_exchange'
  | 'digest_mismatch'
  | 'malformed_exchange_ref'
/** A content-addressed reference that cannot be hydrated verbatim (the capsule is refused whole). */
export class KisExchangeIntegrityError extends Error {
  readonly reason: KisExchangeIntegrityReason
  constructor(reason: KisExchangeIntegrityReason) {
    super(`kis: content-addressed exchange ${reason}`)
    this.reason = reason
    this.name = 'KisExchangeIntegrityError'
  }
}

/** Hydrate one reference: the resolved body must digest to the cited SHA-256. */
export function resolveKisExchange(resolve: KisExchangeResolver, sha256: unknown): string {
  if (typeof sha256 !== 'string' || !SHA256_HEX.test(sha256))
    throw new KisExchangeIntegrityError('malformed_exchange_ref')
  const found = resolve(sha256)
  if (found === null) throw new KisExchangeIntegrityError('missing_exchange')
  if (typeof found === 'string') return VerifiedKisBody.verify(sha256, found).body
  if (found.sha256 !== sha256) throw new KisExchangeIntegrityError('digest_mismatch')
  return found.body
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Content-address every large leaf AND every large container of a tagged (`recordKernelCall`) tree, bottom-up
 * (Merkle-style): a string leaf of >= 4 KiB becomes `{ $kis: 'exchange', sha256 }` (body = the string), a `bytes`
 * record of >= 4 KiB becomes `{ $kis: 'blob', sha256 }` (body = canonical base64 of its bytes); then any
 * array / record / tagged record whose serialized JSON (children already externalized) is still >= 4 KiB becomes
 * `{ $kis: 'subtree', sha256 }` (body = that JSON, itself possibly citing nested references). A capsule of many
 * small-leaved parsed `responseJson` facts thus persists O(facts) reference bytes, each fact body once per run.
 * The root and the structural slots of tagged records (`map.entries` pairs, `set.values`, `object.value`) stay inline
 * so the tag decoder reads its shape unchanged. Deterministic: equal trees yield byte-identical output and the same
 * deduplicated blob list (first-seen, post-order), whichever `digested` answers.
 */
export function externalizeKisExchanges(
  encoded: unknown,
  digested: KisBodyDigester = VerifiedKisBody.of,
): {
  readonly tree: unknown
  readonly exchanges: KisExchangeBlob[]
} {
  const exchanges = new Map<string, KisExchangeBlob>()
  const cite = (tag: string, text: string): Record<string, unknown> => {
    const { sha256, body } = digested(text)
    if (!exchanges.has(sha256)) exchanges.set(sha256, { sha256, body })
    return { $kis: tag, sha256 }
  }
  const container = (node: unknown): unknown => {
    const json = JSON.stringify(node)
    return Buffer.byteLength(json, 'utf8') < KIS_EXCHANGE_INLINE_MAX_BYTES
      ? node
      : cite(KIS_SUBTREE_TAG, json)
  }
  const fields = (o: Record<string, unknown>): Record<string, unknown> =>
    Object.fromEntries(Object.entries(o).map(([k, x]) => [k, walk(x)]))
  const pair = (e: unknown): unknown => {
    if (!Array.isArray(e) || e.length !== 2)
      throw new TypeError('kis: cannot externalize malformed $kis map entry')
    return e.map(walk)
  }
  /** The node with its children externalized (the node itself stays inline). */
  const inner = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    if (!('$kis' in v)) return fields(v)
    const tag = v.$kis
    if (tag === 'bytes') return v
    if (tag === 'map' && Array.isArray(v.entries)) return { ...v, entries: v.entries.map(pair) }
    if (tag === 'set' && Array.isArray(v.values)) return { ...v, values: v.values.map(walk) }
    if (tag === 'object' && isRec(v.value)) return { ...v, value: fields(v.value) }
    throw new TypeError(`kis: cannot externalize malformed $kis record (${String(tag)})`)
  }
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string')
      return Buffer.byteLength(v, 'utf8') < KIS_EXCHANGE_INLINE_MAX_BYTES
        ? v
        : cite(KIS_EXCHANGE_TAG, v)
    if (typeof v !== 'object' || v === null) return v
    if (isRec(v) && v.$kis === 'bytes' && typeof v.latin1 === 'string')
      return v.latin1.length < KIS_EXCHANGE_INLINE_MAX_BYTES
        ? v
        : cite(KIS_BLOB_TAG, Buffer.from(v.latin1, 'latin1').toString('base64'))
    return container(inner(v))
  }
  const tree = inner(encoded)
  return { tree, exchanges: [...exchanges.values()] }
}

/** The exact bytes of one digest-verified `blob` body; a non-canonical base64 body is malformed (fail closed). */
export function kisBlobBytes(body: string): Uint8Array {
  const bytes = Buffer.from(body, 'base64')
  if (bytes.toString('base64') !== body) throw new TypeError('kis: malformed blob body')
  return Uint8Array.from(bytes)
}

/** Parse one digest-verified `subtree` body back to its (still tagged, possibly reference-citing) JSON value. */
export function parseKisSubtree(body: string): unknown {
  try {
    return JSON.parse(body)
  } catch (err) {
    if (err instanceof SyntaxError) throw new TypeError('kis: malformed subtree body')
    throw err
  }
}

/** Read-only SQLite surface (`node:sqlite` `DatabaseSync`) of a retained `kovo.sqlite` replayed offline. */
export interface KisSqliteReader {
  prepare(sql: string): { get(...params: string[]): unknown }
}
/**
 * Per-run `kis_exchanges` resolvers over a retained DB (one prepared lookup). A DB that predates the table resolves
 * nothing: its legacy v1 / v2 rows cite no reference, and a v3 row there fails closed as `missing_exchange`.
 */
export function sqliteKisExchangeResolvers(
  db: KisSqliteReader,
): (runId: string) => KisExchangeResolver {
  const present = db
    .prepare(
      "SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'kis_exchanges'",
    )
    .get()
  if (present === undefined) return () => KIS_INLINE_ONLY
  const lookup = db.prepare('SELECT body FROM kis_exchanges WHERE run_id = ? AND sha256 = ?')
  return runId => sha256 => {
    const row = lookup.get(runId, sha256)
    return isRec(row) && typeof row.body === 'string' ? row.body : null
  }
}

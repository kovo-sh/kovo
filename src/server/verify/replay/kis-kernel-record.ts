/**
 * KernelCallRecorder: ONE generic Map/Set-aware `$kis`-tagged JSON codec for every kernel family's persisted capsule.
 * Split from `kernel-input-snapshot.ts` (which re-exports the public symbols).
 */
import {
  KIS_BLOB_TAG,
  KIS_CAS_CODEC,
  KIS_EXCHANGE_TAG,
  KIS_SUBTREE_TAG,
  kisBlobBytes,
  parseKisSubtree,
} from './kis-v3-store-codec.ts'

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const KIS_TAG = '$kis'
const tagged = (tag: string, body: Record<string, unknown>): Record<string, unknown> => ({
  [KIS_TAG]: tag,
  ...body,
})

/** The `$kis` tag of a value the reader already holds: `kis-save-delta.ts` messages alone, never a persisted capsule. */
const KIS_KNOWN_TAG = 'known'
/** A reference to the value the reader holds as `id`. */
export const kisKnownRef = (id: number): unknown => tagged(KIS_KNOWN_TAG, { id })
/** What a value is recorded as: its own encoding, or a {@link kisKnownRef} to an equal one. */
export type KisIntern = (value: string | object, encode: () => unknown) => unknown
const NO_INTERN: KisIntern = (_value, encode) => encode()

/**
 * A recorded header map with each `undefined` value spelled `null`. The kernel reads both as an unrecorded value (the
 * plane is partly recorded), but JSON drops an `undefined` key, which would replay as a fully recorded plane.
 */
function withUnrecordedHeaders(field: string, v: unknown): unknown {
  if ((field !== 'requestHeaders' && field !== 'responseHeaders') || !isRec(v)) return v
  const entries = Object.entries(v)
  return entries.some(([, x]) => x === undefined)
    ? Object.fromEntries(entries.map(([k, x]) => [k, x ?? null]))
    : v
}

/**
 * Encode a kernel-call value as plain JSON: `Map` / `Set` / byte arrays become `$kis`-tagged records (nested at any depth),
 * a plain object that itself carries a `$kis` key is escaped, `undefined` fields drop (JSON semantics; a header
 * value never does: {@link withUnrecordedHeaders}). Cycles throw.
 */
export function recordKernelCall(value: unknown, intern: KisIntern = NO_INTERN): unknown {
  const open = new Set<object>()
  const enc = (v: unknown): unknown =>
    typeof v === 'string' || (typeof v === 'object' && v !== null)
      ? intern(v, () => encodeOne(v))
      : v
  const encodeOne = (v: string | object): unknown => {
    if (typeof v === 'string') return v
    if (open.has(v)) throw new TypeError('kis: cyclic kernel record')
    open.add(v)
    try {
      if (v instanceof Map)
        return tagged('map', { entries: [...v].map(([k, x]) => [enc(k), enc(x)]) })
      if (v instanceof Set) return tagged('set', { values: [...v].map(enc) })
      if (v instanceof Uint8Array)
        return tagged('bytes', {
          latin1: Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('latin1'),
        })
      const toJSON = (v as { toJSON?: unknown }).toJSON
      if (typeof toJSON === 'function') return enc(toJSON.call(v))
      if (Array.isArray(v)) return v.map(x => (x === undefined ? null : enc(x)))
      // `fromEntries` defines own properties: `out[k] = x` would run the `__proto__` setter and drop a recorded key.
      const out: Record<string, unknown> = Object.fromEntries(
        Object.entries(v)
          .filter(([, x]) => x !== undefined && typeof x !== 'function')
          .map(([k, x]) => [k, enc(withUnrecordedHeaders(k, x))]),
      )
      return KIS_TAG in out ? tagged('object', { value: out }) : out
    } finally {
      open.delete(v)
    }
  }
  return enc(value)
}

/** A `kis-tagged/v1` (v2) record never carries a content-addressed reference: one there is malformed. */
export const inlineOnlyExchange = (): never => {
  throw new TypeError(`kis: ${KIS_TAG}:${KIS_EXCHANGE_TAG} reference outside ${KIS_CAS_CODEC}`)
}

/** Exact inverse of `recordKernelCall`; a malformed `$kis` tag throws `TypeError` (fail closed, never guessed). */
export const replayKernelRecord = (value: unknown): unknown =>
  replayRecordWith(value, inlineOnlyExchange)

/** Everything but a delta message holds no value yet: a `known` reference there is malformed. */
const nothingKnown = (): never => {
  throw new TypeError(`kis: ${KIS_TAG}:${KIS_KNOWN_TAG} reference outside a save delta`)
}

/**
 * `replayKernelRecord` with `kis-cas/v3` exchange / subtree references hydrated by `deref` (digest-verified by caller),
 * and those of a save delta answered by `known`.
 */
export function replayRecordWith(
  value: unknown,
  deref: (sha256: unknown) => string,
  known: (id: unknown) => unknown = nothingKnown,
): unknown {
  const replay = (x: unknown): unknown => replayRecordWith(x, deref, known)
  const fields = (o: Record<string, unknown>) =>
    Object.fromEntries(Object.entries(o).map(([k, x]) => [k, replay(x)]))
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(replay)
  const rec = value as Record<string, unknown>
  if (!(KIS_TAG in rec)) return fields(rec)
  const tag = rec[KIS_TAG]
  if (
    tag === 'map' &&
    Array.isArray(rec.entries) &&
    rec.entries.every(e => Array.isArray(e) && e.length === 2)
  ) {
    return new Map(
      (rec.entries as Array<[unknown, unknown]>).map(([k, x]) => [replay(k), replay(x)]),
    )
  }
  if (tag === 'set' && Array.isArray(rec.values)) return new Set(rec.values.map(replay))
  if (tag === 'bytes' && typeof rec.latin1 === 'string')
    return Uint8Array.from(Buffer.from(rec.latin1, 'latin1'))
  if (tag === 'object' && isRec(rec.value)) return fields(rec.value)
  if (tag === KIS_KNOWN_TAG && Object.keys(rec).length === 2) return known(rec.id)
  if (tag === KIS_EXCHANGE_TAG && Object.keys(rec).length === 2) return deref(rec.sha256)
  if (tag === KIS_SUBTREE_TAG && Object.keys(rec).length === 2)
    return replay(parseKisSubtree(deref(rec.sha256)))
  if (tag === KIS_BLOB_TAG && Object.keys(rec).length === 2) return kisBlobBytes(deref(rec.sha256))
  throw new TypeError(`kis: malformed ${KIS_TAG} record (${String(tag)})`)
}

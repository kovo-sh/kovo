/**
 * Selectors behind the typed `object_binding_gap` witness of a tenancy `victim_object_binding_missing` rejection
 * (`layer: verify`, pure): the anchor root's id-keyed scalars (masked shape, never values) and the owner's credential
 * lineage after the create. Facts only, never a binding; the kernel's rejection stands and the witness's
 * `/kovo-sdk/errors/object_binding_gap.md` card carries the SDK v2 repair.
 */
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

type RootScalar = { readonly key: string; readonly value: string | number }

/** The string / number scalars of the anchor response root (an object, else `array[0]`), in key order. */
function rootScalarsOf(json: unknown): RootScalar[] {
  const root = Array.isArray(json) ? json[0] : json
  if (!root || typeof root !== 'object' || Array.isArray(root)) return []
  return Object.entries(root as Record<string, unknown>).flatMap(([key, value]) =>
    typeof value === 'string' || typeof value === 'number' ? [{ key, value }] : [],
  )
}

/** Masked shape of a scalar (type + length), never its value: a seed-carrying value is withheld outright. */
function maskedShape(value: string | number, canary: string): string {
  if (typeof value === 'number') return `number(${String(value).length})`
  return value.includes(canary) ? 'string(withheld: carries the canary)' : `string(${value.length})`
}

/** The anchor root's id-keyed scalars (`baselineIdKeyKind`) as `key:shape:kind` and their canary-free values. */
export function anchorRootIdsOf(
  anchor: RecordedProveExchange,
  canary: string,
): { readonly keys: readonly string[]; readonly values: readonly string[] } {
  const ided = rootScalarsOf(anchor.responseJson).flatMap(s => {
    const kind = baselineIdKeyKind(s.key)
    return kind ? [{ s, kind }] : []
  })
  return {
    keys: ided.map(({ s, kind }) => `${s.key}:${maskedShape(s.value, canary)}:${kind}`),
    values: ided.flatMap(({ s }) => {
      const v = String(s.value).trim()
      return v === '' || v.includes(canary) ? [] : [v]
    }),
  }
}

const fingerprintOf = (e: RecordedProveExchange): string =>
  (e.credentialFingerprint ?? '').trim().toLowerCase()
const setsCookie = (e: RecordedProveExchange): boolean =>
  Object.keys(e.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')
const ownerKey = (e: RecordedProveExchange): string =>
  `${e.actorPersona.trim().toLowerCase()}\u0000${(e.actorTenant ?? '').trim().toLowerCase()}`

/**
 * Host mirror of the kernel's owner credential lineage after the create (`tenancy-created-id.ts` `lineageAfter`): the
 * owner's (same persona + tenant) exchanges after `anchor` in `seq` order, each carrying a credential fingerprint equal to
 * the previous one or changed right after a `Set-Cookie` on it; the walk stops at a missing fingerprint or an unattested
 * change. `[0]` is the slot the kernel skips (flash replay).
 */
export function ownerLineageAfter(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
): readonly RecordedProveExchange[] {
  const owner = ownerKey(anchor)
  const after = exchanges
    .filter(e => e.seq > anchor.seq && ownerKey(e) === owner)
    .sort((a, b) => a.seq - b.seq)
  if (!fingerprintOf(anchor)) return []
  const reads: RecordedProveExchange[] = []
  let prev = anchor
  for (const cur of after) {
    const fp = fingerprintOf(cur)
    if (!fp || (fp !== fingerprintOf(prev) && !setsCookie(prev))) return reads
    reads.push(cur)
    prev = cur
  }
  return reads
}

/**
 * L9-05 K1: the host-derived session custody of one exchange (was the session it ran on still untouched?) and the
 * pre-redaction framing lines of its wire. Both ride inside the host-signed transcript entry.
 *
 * Leaf port: kernel modules import this file with `import type` only, so the fail-closed codecs below stay host-side.
 */
import type { WireBindingHmac } from './kernel-host-ports.ts'

/** What poisoned a session: the exchange's own accepted write, another landed write, or its principal's own write. */
export type SessionPoisonCause = 'accepted_write' | 'intervening_commit' | 'own_commit'

export type SessionCustodyGap =
  | 'fact_log_unbound'
  | 'arm_identity_unattested'
  | 'jar_lineage_gap'
  | 'unwindowed'
  | 'malformed_record'

export type SessionCustody =
  | { readonly kind: 'clean' }
  | {
      readonly kind: 'poisoned'
      readonly cause: SessionPoisonCause
      /** The poisoning exchange ids. */
      readonly by: readonly [string, ...string[]]
    }
  | { readonly kind: 'unattested'; readonly reason: SessionCustodyGap }

/**
 * L9-05 K1: the session fields every custody-reading entry carries. Both are claims: `cleanSession: false` is the host
 * taint, and clean credit is read only through `kernel/support/session-custody.ts` over the verified fact log.
 */
export interface SessionCustodyCarrier {
  cleanSession?: boolean
  sessionCustody?: Readonly<SessionCustody>
}

/** One framing header line the hop sent: its lower-cased name and the run-scoped HMAC of its value. */
export interface WireFramingLine {
  readonly name: string
  readonly valueHmac: WireBindingHmac
}

/** The framing plane of one hop, sorted by unique name (empty = none sent). An absent field means "not recorded". */
export type WireFraming =
  | { readonly kind: 'recorded'; readonly lines: readonly WireFramingLine[] }
  | {
      readonly kind: 'unattested'
      readonly reason: 'fact_log_unbound' | 'duplicate_carrier' | 'malformed_record'
    }

type WireFramingGap = Extract<WireFraming, { readonly kind: 'unattested' }>['reason']

/** `Record`s, so a new member is a compile error until its codec admits it. */
const POISON_CAUSES: Readonly<Record<SessionPoisonCause, true>> = Object.freeze({
  accepted_write: true,
  intervening_commit: true,
  own_commit: true,
})
const CUSTODY_GAPS: Readonly<Record<SessionCustodyGap, true>> = Object.freeze({
  fact_log_unbound: true,
  arm_identity_unattested: true,
  jar_lineage_gap: true,
  unwindowed: true,
  malformed_record: true,
})
const FRAMING_GAPS: Readonly<Record<WireFramingGap, true>> = Object.freeze({
  fact_log_unbound: true,
  duplicate_carrier: true,
  malformed_record: true,
})

const CLEAN: Readonly<SessionCustody> = Object.freeze({ kind: 'clean' })

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Exactly `keys` (given sorted) as own string keys: an extra or missing field never seals. */
function hasExactKeys(v: Readonly<Record<string, unknown>>, keys: readonly string[]): boolean {
  const own = Object.keys(v).sort()
  return own.length === keys.length && own.every((k, i) => k === keys[i])
}

const isMember = <K extends string>(set: Readonly<Record<K, true>>, v: unknown): v is K =>
  typeof v === 'string' && Object.hasOwn(set, v)

const isNonBlank = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''

const isHmacHex = (v: unknown): v is WireBindingHmac =>
  // @syntactic-regex: wire-grammar RFC 4648 base16 of an RFC 2104 HMAC-SHA256 digest — the `WireBindingHmac` encoding
  typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)

const unattestedCustody = (reason: SessionCustodyGap): Readonly<SessionCustody> =>
  Object.freeze({ kind: 'unattested', reason })

/** Exact-key codec + deep freeze of one recorded session custody; anything malformed decodes `malformed_record`. */
export function freezeSessionCustody(raw: unknown): Readonly<SessionCustody> {
  const malformed = unattestedCustody('malformed_record')
  if (!isRecord(raw)) return malformed
  if (raw.kind === 'clean') return hasExactKeys(raw, ['kind']) ? CLEAN : malformed
  if (raw.kind === 'unattested')
    return hasExactKeys(raw, ['kind', 'reason']) && isMember(CUSTODY_GAPS, raw.reason)
      ? unattestedCustody(raw.reason)
      : malformed
  if (raw.kind !== 'poisoned' || !hasExactKeys(raw, ['by', 'cause', 'kind'])) return malformed
  if (!isMember(POISON_CAUSES, raw.cause) || !Array.isArray(raw.by)) return malformed
  const ids: readonly unknown[] = Array.from(raw.by)
  if (!ids.every(isNonBlank)) return malformed
  const [first, ...rest] = ids
  if (first === undefined) return malformed
  return Object.freeze({
    kind: 'poisoned',
    cause: raw.cause,
    by: Object.freeze([first, ...rest] as const),
  })
}

/** Exact-key codec + deep freeze of one recorded framing plane; a repeated name is ambiguous and never recorded. */
export function freezeWireFraming(raw: unknown): Readonly<WireFraming> {
  const gap = (reason: WireFramingGap): Readonly<WireFraming> =>
    Object.freeze({ kind: 'unattested', reason })
  if (!isRecord(raw)) return gap('malformed_record')
  if (raw.kind === 'unattested')
    return hasExactKeys(raw, ['kind', 'reason']) && isMember(FRAMING_GAPS, raw.reason)
      ? gap(raw.reason)
      : gap('malformed_record')
  if (raw.kind !== 'recorded' || !hasExactKeys(raw, ['kind', 'lines']))
    return gap('malformed_record')
  if (!Array.isArray(raw.lines)) return gap('malformed_record')
  const byName = new Map<string, WireFramingLine>()
  for (const line of Array.from<unknown>(raw.lines)) {
    if (!isRecord(line) || !hasExactKeys(line, ['name', 'valueHmac']))
      return gap('malformed_record')
    const { name, valueHmac } = line
    if (!isNonBlank(name) || name !== name.trim().toLowerCase() || !isHmacHex(valueHmac))
      return gap('malformed_record')
    if (byName.has(name)) return gap('duplicate_carrier')
    byName.set(name, Object.freeze({ name, valueHmac }))
  }
  const lines = [...byName.values()].sort((a, b) => (a.name < b.name ? -1 : 1))
  return Object.freeze({ kind: 'recorded', lines: Object.freeze(lines) })
}

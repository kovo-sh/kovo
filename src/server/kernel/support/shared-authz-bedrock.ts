/**
 * Shared AuthZ bedrock (pure k2 support leaf: no I/O, clocks, randomness or env): the small custody, identity and
 * fact-graph primitives that oracles outside the tenancy / RBAC families also read. It never imports a k3 oracle, nor
 * any module that re-exports it, so those families can be deleted without touching its other callers.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  buildOracleFactGraphWith,
  stableJson,
  type OracleExchangeLike,
} from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange, MintedCanaryInput } from '../fact-graph/types.ts'
import { decodeFormFields } from '../../protocol/operation-ir.ts'
import type { KernelHandleUniverse } from '../primitives/obligation-types.ts'
import { isDecimalIntKey } from './carries-token.ts'
import { sealedRequestOf, type SealedRequest } from './principal-planes.ts'
import { selfIdNorm } from './response-leaves.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import { reqValue, sameConcreteTarget } from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'

/** Their own k1 / k2 leaves already hold these; callers outside the RBAC family read them from here. */
export { sealFactCustodyView, type FactCustodyView } from '../evidence-view/custody-view.ts'
export { hasAmbiguousQuerySyntax } from './capability-lattice.ts'

// ---- fork universe ----

/**
 * P46: the state universe the host's dispatch ledger attests a hop reached (the live target or one lab fork), or an
 * explicit `unattested`: the hop may have touched any universe, so nothing is isolated (fail closed). Every host producer
 * and the replay hydrator must state it; leaving it out is a compile error.
 */
export interface HostUniverseStamp {
  readonly stateUniverse: KernelHandleUniverse
}

// ---- id tokens and keys ----

/**
 * Maximal `[A-Za-z0-9_-]` runs of `s` that are id-shaped (an alphanumeric first character and a digit: the oracles'
 * `isIdSegment` over such a run); a char walk.
 */
export function idTokens(s: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of `${s} `) {
    const lo = ch.toLowerCase()
    if ((lo >= 'a' && lo <= 'z') || (ch >= '0' && ch <= '9') || ch === '_' || ch === '-') cur += ch
    else {
      if (/^[A-Za-z0-9]/.test(cur) && /\d/.test(cur)) out.push(cur)
      cur = ''
    }
  }
  return out
}

/** A small positive decimal integer (<= 15 digits, no sign, no leading zero): never a run-unique baseline id alone. */
export const isSmallIntKey = (t: unknown): t is string =>
  typeof t === 'string' && t.length <= 15 && isDecimalIntKey(t)

const PRIMARY_ID_KEYS: readonly string[] = Object.freeze(['id', '_id', 'uuid'])
/**
 * FIX-C10V9-RBAC-SERIAL-ID-AND-HTML-ALIVE: an eligible normalized entity / primary id is 2..128 chars, or one positive
 * serial digit `1`-`9` (a serial PK); `0` and any other one-char value never bind (shared with the host resolver).
 */
export const isSerialEntityId = (s: string): boolean =>
  s.length <= 128 && (s.length >= 2 || (s.length === 1 && s >= '1' && s <= '9'))
export function readOwnPrimaryId(rec: Record<string, unknown>): string | null {
  for (const k of PRIMARY_ID_KEYS) {
    const v = rec[k]
    if (typeof v === 'string' || typeof v === 'number') {
      const s = normStr(String(v))
      if (isSerialEntityId(s)) return s
    }
  }
  return null
}

/** Canonical custody anchor set: normalized, non-empty, minus excluded values. */
export function canonicalCustodyAnchors(
  raw: readonly unknown[] | null | undefined,
  excluded: readonly string[] = [],
): readonly string[] {
  const ex = new Set(excluded.map(selfIdNorm).filter(Boolean)),
    out = new Set<string>()
  for (const v of raw ?? []) {
    const n = selfIdNorm(v)
    if (n.length >= 2 && !ex.has(n)) out.add(n)
  }
  return Object.freeze([...out].sort())
}

// ---- sealed transcript and fact graph ----

const CUSTODY_EPOCH = Object.freeze({ id: 'tenancy-fact-transcript' })
/**
 * C60-S6G: one legacy host-window EvidenceView of `fs` (`null` when the seal refuses it: an empty, duplicate or
 * unsequenced id). Raw bodies and order are read only through it, never from raw custody fields.
 */
export function sealFactTranscript(fs: readonly FactExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges: fs,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}

/**
 * Header names trimmed and lower-cased for the repeat fingerprint only (the graph keeps the recorded headers). Moved with
 * its reading unchanged: when one hop records a name in two spellings, the later spelling is the one compared.
 */
const normHeaders = (
  h: Readonly<Record<string, string>> | undefined,
): Readonly<Record<string, string>> | null =>
  h ? Object.fromEntries(Object.entries(h).map(([k, v]) => [k.trim().toLowerCase(), v])) : null

/** Seq-sorted graph; repeats dedup; conflicts fail closed (raw projection: `fact-graph/oracle-fact-adapter.ts`). */
export const buildOracleFactGraph = (
  exchanges: readonly OracleExchangeLike[],
  mintedCanaries?: readonly MintedCanaryInput[],
): EvidenceFactGraph =>
  buildOracleFactGraphWith(
    exchanges,
    { isAnon: isAnonExchange, headerKey: normHeaders },
    mintedCanaries,
  )

/** BH58: id at any request-body leaf (raw/form-decoded text, JSON, non-query args); too deep fails closed. */
const leafCarries = (v: unknown, id: string, d = 0): boolean =>
  d > 8 ||
  (typeof v === 'string' || typeof v === 'number'
    ? boundedContains(String(v), id)
    : !!v && typeof v === 'object' && Object.values(v).some(x => leafCarries(x, id, d + 1)))
/** Decoded urlencoded fields through the shared REST codec: a repeated key keeps every value. */
const formFields = (text: string): Record<string, unknown> => decodeFormFields(text, null).fields
const hasNum = (v: unknown, d = 0): boolean =>
  d > 8 ||
  typeof v === 'number' ||
  (!!v && typeof v === 'object' && Object.values(v).some(x => hasNum(x, d + 1)))
/** BH58: same target; a REST probe whose body carries a target id binds only a control sending the same body (raw
 * bytes when it parses to numbers: unsafe integers collide after JSON parsing) under the same content-type (the
 * bytes only address the object under the media type the server decodes them with). An unreadable probe body may
 * carry the id; an unreadable control body never matches. */
export function sameConcreteObject(
  ctl: FactExchange,
  pf: FactExchange,
  ids: readonly string[],
): boolean {
  if (!sameConcreteTarget(ctl, pf)) return false
  const [c, p] = [sealedRequestOf(ctl), sealedRequestOf(pf)]
  const body = (f: FactExchange, r: SealedRequest) =>
      `${(f.requestHeaders['content-type'] ?? '').trim().toLowerCase()}\n${stableJson(reqValue(r))}`,
    q = formFields(pf.pathAndQuery.split('#')[0]?.split('?')[1] ?? '')
  const carries = (id: string) =>
    p === null ||
    leafCarries([p.json, p.text, formFields(p.text ?? '')], id) ||
    leafCarries(
      Object.entries(pf.args).flatMap(([k, v]) => (Object.hasOwn(q, k) ? [] : [v])),
      id,
    )
  if (!ids.some(id => id && carries(id))) return true
  return (
    c !== null &&
    p !== null &&
    body(ctl, c) === body(pf, p) &&
    (c.text === p.text || !hasNum(p.json))
  )
}

/**
 * The sealed response plane the server-rendered HTML bindings read (`oracles/tenancy-created-id-html-read.ts`,
 * `oracles/tenancy-created-id.ts`): one record sealed alone in a legacy host-window `EvidenceView`, its decoded query
 * pairs and its response wire text, read in credit (`responseCarries`) or veto (`responseMayCarry`) polarity.
 * Pure: zero I/O, sealed facts only.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { sealFactTranscript } from './tenancy-wire-primitives.ts'
import { sealedBodyText } from '../wire-leaves.ts'

/** `s` holds none of `chars` (a fragment / query / escape / matrix spelling makes a target ambiguous). */
export const free = (s: string, chars: string): boolean => [...chars].every(ch => !s.includes(ch))
/** C60: `f` sealed alone in a legacy host-window `EvidenceView`; null when the seal refuses it (a status-less record). */
export function sealedRef(f: FactExchange) {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? { v, r } : null
}
/** `f`'s sealed request target carries no query pair (an undecodable, contradicted or unsealed target does). */
export function queryFree(f: FactExchange): boolean {
  const s = sealedRef(f),
    q = s?.v.queryPairs(s.r)
  return q?.ok === true && q.value.length === 0
}
/** `f`'s sealed response wire text: `''` = none recorded; null = unobservable (cut, pre-parsed only, unsealed). */
export function responseText(f: FactExchange): string | null {
  const s = sealedRef(f)
  return s ? sealedBodyText(s.v, s.r, 'response') : null
}
/** Credit: the sealed response text carries `c`; veto ({@link responseMayCarry}): it does, or it is unobservable. */
export const responseCarries = (f: FactExchange, c: string): boolean =>
  !!responseText(f)?.includes(c)
export const responseMayCarry = (f: FactExchange, c: string) => (responseText(f) ?? c).includes(c)
/** The methods of an in-place write that may carry a canary in its request (`POST` / `PUT` / `PATCH`). */
export const CREATE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH'])

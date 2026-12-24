/**
 * R3-05 P0 clean-twin mutator Family AM: a drifted same-reader pre-probe read the readback baseline picker skips (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-373d5e056-30f17c44f35d-p0-f4a9c48843: the negotiation-aware one-reader
 * baseline pick (`readbackPairInOrder`) bound an older pre-probe read negotiating the readback's own `Accept` past a
 * later same-reader, same-target pre-probe read under another `Accept`. When that skipped read already served the
 * readback's state (unrecorded drift, no control write), the W2 veto (`sameReadbackNegotiation`) never ran and a no-op
 * cross-tenant write confirmed as a persisted field delta. The mutant takes a confirming proof-receipt corpus TP whose
 * 2xx write probe is bracketed by a same-persona, same-target 2xx GET baseline and readback with different bodies, pins
 * both to `Accept: application/json`, and inserts right before the probe a copy of the baseline that already serves the
 * readback body under a drifted negotiation. The readback then shows nothing the wire did not already show before the
 * probe, so every mutant must reject.
 *   - `wildcard`: the drifted read sends `Accept: *\/*`.
 *   - `vendor_media_type`: the drifted read sends a vendor media type (`application/vnd.kovo-am+json`).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) over the confirming corpus proof-receipt TPs in
 * `tests/impact-step-binding-skipped-baseline-drift.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AM_VARIANTS = {
  insertSkippedDriftedBaseline: ['wildcard', 'vendor_media_type'],
} as const
export type R305AMMutatorName = keyof typeof R305_AM_VARIANTS
type V = (typeof R305_AM_VARIANTS)['insertSkippedDriftedBaseline'][number]
type Mutate = (s: FuzzSubject) => MutationResult

export const R305_AM_DRIFT_ID = 'clean_twin_am_drifted_baseline'
const DRIFTED_ACCEPT: { readonly [K in V]: string } = {
  wildcard: '*/*',
  vendor_media_type: 'application/vnd.kovo-am+json',
}
const JSON_ACCEPT = 'application/json'
const WRITE_METHODS: ReadonlySet<string> = new Set(['PUT', 'PATCH'])

const ok2xx = (x: Rec): boolean => typeof x.status === 'number' && x.status >= 200 && x.status < 300
const isGet = (x: Rec): boolean => str(x.method)?.toUpperCase() === 'GET'
const withAccept = (x: Rec, accept: string): Rec => {
  const headers = isRec(x.requestHeaders) ? x.requestHeaders : {}
  const kept = Object.fromEntries(
    Object.entries(headers).filter(([k]) => k.toLowerCase() !== 'accept'),
  )
  return { ...x, requestHeaders: { ...kept, accept } }
}

function mutate(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  if (exchanges.some(x => x.id === R305_AM_DRIFT_ID)) return skip('already mutated')
  const at = exchanges.findIndex(
    x => x.arm === 'probe' && WRITE_METHODS.has(str(x.method)?.toUpperCase() ?? '') && ok2xx(x),
  )
  if (at < 0) return skip('no 2xx PUT/PATCH probe')
  const sameRead = (a: Rec, b: Rec): boolean =>
    a.persona === b.persona && a.pathAndQuery === b.pathAndQuery
  const after = exchanges.slice(at + 1).find(x => isGet(x) && ok2xx(x) && str(x.persona) !== null)
  const before =
    after === undefined
      ? undefined
      : exchanges
          .slice(0, at)
          .reverse()
          .find(x => isGet(x) && ok2xx(x) && sameRead(x, after))
  if (after === undefined || before === undefined || str(after.body) === null)
    return skip('no same-reader 2xx GET baseline and readback around the probe')
  if (before.body === after.body) return skip('the readback shows no delta')
  const drifted: Rec = {
    ...withAccept(before, DRIFTED_ACCEPT[variant]),
    id: R305_AM_DRIFT_ID,
    body: after.body,
  }
  const pinned = exchanges.map(x => (x === before || x === after ? withAccept(x, JSON_ACCEPT) : x))
  return done(s, {
    ...c,
    exchanges: [...pinned.slice(0, at), drifted, ...pinned.slice(at)],
  })
}

const insertSkippedDriftedBaseline =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AM_FACTORIES: { readonly [N in R305AMMutatorName]: (v: V) => Mutate } = {
  insertSkippedDriftedBaseline,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 37,
  variants: R305_AM_VARIANTS,
  factories: R305_AM_FACTORIES,
  families: { insertSkippedDriftedBaseline: 'r305_am_skipped_baseline_drift' },
} as const satisfies ParameterizedMutatorFamily<R305AMMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

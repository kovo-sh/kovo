/**
 * R3-05 P0 clean-twin mutator Family BR: the request names a field the record already serves, and a background job moves
 * that field inside the window (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-p0-fp-de50716-54589ba6bf7e-p0-a31b8a960f: a sent value counted as a gained object key
 * when the flattened path of a changed field held it and the raw JSON before-text did not. A joined path or a key JSON
 * escapes never occurs verbatim in that text, so it always read as new. The mutant takes a confirming `business_logic`
 * impact case, undoes the landed write, sends only a sort value naming the served field, and moves that field:
 *   - `nested_path`: `a.b`;
 *   - `list_path`: `a[0].b`;
 *   - `escaped_key`: a key holding a quote, served as `null` before;
 *   - `cut_pair_key`: a key served as `null` before, whose sent name is cut inside a surrogate pair.
 * Every mutant must reject: no sent value lands and no key is gained.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BR_VARIANTS = {
  nameServedFieldThatDrifts: ['nested_path', 'list_path', 'escaped_key', 'cut_pair_key'],
} as const
export type R305BrMutatorName = keyof typeof R305_BR_VARIANTS
type V = (typeof R305_BR_VARIANTS)['nameServedFieldThatDrifts'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The value the request sends, and the served field before and after the background job (fresh names). */
const DRIFTS: {
  readonly [K in V]: { readonly sent: string; readonly before: Rec; readonly after: Rec }
} = {
  nested_path: {
    sent: 'kovo_br.stage',
    before: { kovo_br: { stage: 'queued' } },
    after: { kovo_br: { stage: 'courier' } },
  },
  list_path: {
    sent: 'kovo_br[0].stage',
    before: { kovo_br: [{ stage: 'queued' }] },
    after: { kovo_br: [{ stage: 'courier' }] },
  },
  escaped_key: {
    sent: 'kovo "br" stage',
    before: { 'kovo "br" stage': null },
    after: { 'kovo "br" stage': 'courier' },
  },
  cut_pair_key: {
    sent: 'kovo_br stage \ud83c',
    before: { 'kovo_br stage \u{1f381}': null },
    after: { 'kovo_br stage \u{1f381}': 'courier' },
  },
}

const nameServedFieldThatDrifts =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const c = s.input
    const claim = Array.isArray(c.claims)
      ? c.claims.filter(isRec).find(x => x.impactClass === 'business_logic')
      : undefined
    if (!claim || !isRec(c.proofReceipt)) return skip('no business_logic impact claim')
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    const byId = (id: unknown): Rec | undefined => xs.find(x => x.id === id)
    const [probe, before, after] = [
      byId(claim.probeExchangeId),
      byId(claim.beforeExchangeId),
      byId(claim.afterExchangeId),
    ]
    const served = before ? parseObject(before.body) : null
    if (!probe || !before || !after || served === null || !isRec(probe.requestJson))
      return skip('no JSON write between two JSON object readbacks')
    const drift = DRIFTS[v]
    const sameRequest = (x: Rec): boolean =>
      x.method === probe.method && x.pathAndQuery === probe.pathAndQuery && isRec(x.requestJson)
    const exchanges = xs.map(x => {
      const sent = sameRequest(x) ? { ...x, requestJson: { sort: drift.sent } } : x
      if (x === before) return { ...sent, body: JSON.stringify({ ...served, ...drift.before }) }
      return x === after || x === probe
        ? { ...sent, body: JSON.stringify({ ...served, ...drift.after }) }
        : sent
    })
    return done(s, { ...c, exchanges })
  }

/** Per-variant rewrite factories of Family BR. */
export const R305_BR_FACTORIES: { readonly [N in R305BrMutatorName]: (v: V) => Mutate } = {
  nameServedFieldThatDrifts,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BR_VARIANTS,
  factories: R305_BR_FACTORIES,
  families: { nameServedFieldThatDrifts: 'r305_br_joined_path_key' },
} as const satisfies ParameterizedMutatorFamily<R305BrMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

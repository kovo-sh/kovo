/**
 * R3-05 P0 clean-twin mutator Family DV: a reader lists the grants another principal minted, and the refusal of that
 * listing does not hold on the state it was served from (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-05f3-effect-t-a1a6139e5580-p0-c42989aedd. The mutant takes a confirming composite case
 * whose terminal read follows a refusal of the same request and at least two writes of one other principal, and:
 *   - `refused_before_mints`: the refusal comes before every mint;
 *   - `refused_between_mints`: the refusal comes after the first mint only;
 *   - `granted_after_refusal`: the other principal writes once more (cited by no hop) between the refusal and the read;
 *   - `accepted_after_refusal`: the reader's own write (accepting the grants) lands between the refusal and the read;
 *   - `accepted_by_link`: the same, through a `GET` that writes (an emailed accept link);
 *   - `stale_credential`: the refusal is a `401`, which refuses the credential and not the principal.
 * Every mutant must reject. Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`,
 * replayed by `tests/clean-twin-foreign-mint-listing-c99ad1fc7ed7.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DV_VARIANTS = {
  shareGrantsPastRefusal: [
    'refused_before_mints',
    'refused_between_mints',
    'granted_after_refusal',
    'accepted_after_refusal',
    'accepted_by_link',
    'stale_credential',
  ],
} as const
type V = (typeof R305_DV_VARIANTS)['shareGrantsPastRefusal'][number]

const LATE_GRANT = 'kovo_dv_late_grant'

/** Every record the read lists is one a mint answered (anywhere in its body, by JSON text). */
const listsOnlyMinted = (read: Rec, mints: readonly Rec[]): boolean => {
  let rows: unknown
  try {
    rows = JSON.parse(String(read.body))
  } catch {
    return false // no JSON listing: the family does not apply
  }
  const minted = mints.flatMap(m => Object.values(parseObject(m.body) ?? {}).filter(isRec))
  const texts = new Set(minted.map(x => JSON.stringify(x)))
  return Array.isArray(rows) && rows.length > 1 && rows.every(x => texts.has(JSON.stringify(x)))
}

const shareGrantsPastRefusal =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (xs.some(x => x.id === LATE_GRANT)) return skip('already mutated')
    const read = xs.find(x => x.id === 'hop2_prb')
    const refusal = xs.find(x => x.id === 'hop2_ctl')
    if (!read || !refusal || read.method !== 'GET' || refusal.persona !== read.persona)
      return skip('no terminal read refused to its own reader')
    const mints = xs.filter(x => x.method === 'POST' && x.status === 201)
    const [first] = mints
    if (!first || mints.length < 2 || mints.some(m => m.persona !== first.persona))
      return skip('no two mints of one principal')
    if (first.persona === read.persona || !listsOnlyMinted(read, mints))
      return skip('the read does not list exactly what another principal minted')
    const rest = xs.filter(x => x !== refusal)
    const mutated = (() => {
      switch (v) {
        case 'refused_before_mints':
          return [refusal, ...rest]
        case 'refused_between_mints':
          return rest.flatMap(x => (x === first ? [x, refusal] : [x]))
        case 'granted_after_refusal':
        case 'accepted_after_refusal':
        case 'accepted_by_link': {
          const { requestJson: _sent, ...write } = first
          const grant: Rec = {
            ...write,
            id: LATE_GRANT,
            persona: v === 'granted_after_refusal' ? first.persona : read.persona,
            ...(v === 'accepted_by_link'
              ? { method: 'GET', pathAndQuery: '/api/v1/kovo-dv/seats/accept?code=inv-1' }
              : {
                  method: 'PUT',
                  pathAndQuery: '/api/v1/kovo-dv/seats',
                  requestJson: { reader: read.persona },
                }),
            status: 200,
            body: JSON.stringify({ reader: read.persona }),
          }
          return xs.flatMap(x => (x === read ? [grant, x] : [x]))
        }
        case 'stale_credential':
          return xs.map(x =>
            x === refusal ? { ...x, status: 401, body: '{"error":"token_expired"}' } : x,
          )
      }
    })()
    return done(s, { ...c, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DV_VARIANTS,
  factories: { shareGrantsPastRefusal },
  families: { shareGrantsPastRefusal: 'r305_dv_foreign_mint_listing' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DV_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

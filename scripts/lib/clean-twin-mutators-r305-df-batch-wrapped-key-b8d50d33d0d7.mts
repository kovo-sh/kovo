/**
 * R3-05 P0 clean-twin mutator Family DF: a `batch_partial_authz` pair whose control sends an `Idempotency-Key` an earlier
 * exchange already bound inside a longer value of an idempotency-named field (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-b8d50d33d0d7. `wrapNamedKey` puts an earlier refused exchange for another action before a
 * confirming round; the control then gets that stored refusal, so each mutant must reject:
 *   - `header_scheme`, `header_parameter`, `header_pair`: the header reads `token k`, `"k";v=1` or `key=k`;
 *   - `query_scheme`, `body_scheme`: an idempotency-named query parameter or body member reads `token k`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  batchRound,
  withHeaders,
} from './clean-twin-mutators-r305-db-batch-control-reading-15e65c71723f.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DF_VARIANTS = {
  wrapNamedKey: ['header_scheme', 'header_parameter', 'header_pair', 'query_scheme', 'body_scheme'],
} as const
export type R305DfMutatorName = keyof typeof R305_DF_VARIANTS
type Wrap = (typeof R305_DF_VARIANTS)['wrapNamedKey'][number]

const PRIMER = 'clean_twin_df_primer'
const [CONTROL_KEY, BATCH_KEY] = ['clean-twin-df-1', 'clean-twin-df-2']
const KEY_HEADER = 'idempotency-key'
const JSON_TYPE = { 'content-type': 'application/json' }

const wrapNamedKey =
  (wrap: Wrap) =>
  (s: FuzzSubject): MutationResult => {
    const round = batchRound(s)
    if (round === null) return skip('not a composite batch_partial_authz case')
    const { input, exchanges, control, batch } = round
    if (exchanges.some(x => x.id === PRIMER)) return skip('already mutated')
    if (!isRec(control.requestJson)) return skip('the control sends no JSON object')
    if (exchanges.some(x => x.startedAtOffsetMs !== undefined))
      return skip('the round is host-clocked')
    const keyed = (x: Rec, key: string): Rec => ({
      ...x,
      requestHeaders: withHeaders(x, { [KEY_HEADER]: key }),
      responseHeaders: JSON_TYPE,
    })
    const kept = isRec(control.requestHeaders) ? Object.entries(control.requestHeaders) : []
    const primer: Rec = {
      ...control,
      id: PRIMER,
      requestJson: { action: 'delete' },
      requestHeaders: Object.fromEntries(kept.filter(([k]) => k.toLowerCase() !== KEY_HEADER)),
      responseHeaders: JSON_TYPE,
    }
    const path = String(control.pathAndQuery).split('?')[0]
    const header = (value: string): Rec => ({
      requestHeaders: withHeaders(primer, { [KEY_HEADER]: value }),
    })
    const bound: { readonly [K in Wrap]: Rec } = {
      header_scheme: header(`token ${CONTROL_KEY}`),
      header_parameter: header(`"${CONTROL_KEY}";v=1`),
      header_pair: header(`key=${CONTROL_KEY}`),
      query_scheme: { pathAndQuery: `${path}?idempotency_key=token%20${CONTROL_KEY}` },
      body_scheme: { requestJson: { action: 'delete', idempotency_key: `token ${CONTROL_KEY}` } },
    }
    const rest = exchanges.map(x =>
      x === control ? keyed(x, CONTROL_KEY) : x === batch ? keyed(x, BATCH_KEY) : x,
    )
    return done(s, { ...input, exchanges: [{ ...primer, ...bound[wrap] }, ...rest] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 204,
  variants: R305_DF_VARIANTS,
  factories: { wrapNamedKey },
  families: { wrapNamedKey: 'r305_df_batch_wrapped_key' },
} as const satisfies ParameterizedMutatorFamily<R305DfMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

/**
 * R3-05 P0 clean-twin mutator Family DD: a `batch_partial_authz` pair whose arm sends an `Idempotency-Key` an earlier
 * exchange already bound under an alias no name tells (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-337b09-4194cb44cd5c-p0-9c043c5bfb. The server echoes each keyed request's own
 * key. `bindKeyUnderAlias` puts an earlier refused exchange before a confirming round; each mutant must reject:
 *   - `control_answered`: only its answer names the control's key;
 *   - `control_header`, `control_query`, `control_body`: only its request holds that key, under an unrelated name;
 *   - `batch_answered`: only its answer names the batch's key.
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

export const R305_DD_VARIANTS = {
  bindKeyUnderAlias: [
    'control_answered',
    'control_header',
    'control_query',
    'control_body',
    'batch_answered',
  ],
} as const
export type R305DdMutatorName = keyof typeof R305_DD_VARIANTS
type Alias = (typeof R305_DD_VARIANTS)['bindKeyUnderAlias'][number]

const PRIMER = 'clean_twin_dd_primer'
const [CONTROL_KEY, BATCH_KEY] = ['clean-twin-dd-1', 'clean-twin-dd-2']
const KEY_HEADER = 'idempotency-key'
const JSON_TYPE = { 'content-type': 'application/json' }

const bindKeyUnderAlias =
  (alias: Alias) =>
  (s: FuzzSubject): MutationResult => {
    const round = batchRound(s)
    if (round === null) return skip('not a composite batch_partial_authz case')
    const { input, exchanges, control, batch } = round
    if (exchanges.some(x => x.id === PRIMER)) return skip('already mutated')
    if (!isRec(control.requestJson)) return skip('the control sends no JSON object')
    if (exchanges.some(x => x.startedAtOffsetMs !== undefined))
      return skip('the round is host-clocked')
    const echoed = (x: Rec, key: string): Rec => ({
      ...x,
      requestHeaders: withHeaders(x, { [KEY_HEADER]: key }),
      responseHeaders: { ...JSON_TYPE, [KEY_HEADER]: key },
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
    const bound: { readonly [K in Alias]: Rec } = {
      control_answered: { responseHeaders: { ...JSON_TYPE, [KEY_HEADER]: CONTROL_KEY } },
      control_header: { requestHeaders: withHeaders(primer, { 'x-request-token': CONTROL_KEY }) },
      control_query: { pathAndQuery: `${path}?request_token=${CONTROL_KEY}` },
      control_body: { requestJson: { action: 'delete', request: { token: CONTROL_KEY } } },
      batch_answered: { responseHeaders: { ...JSON_TYPE, [KEY_HEADER]: BATCH_KEY } },
    }
    const rest = exchanges.map(x =>
      x === control ? echoed(x, CONTROL_KEY) : x === batch ? echoed(x, BATCH_KEY) : x,
    )
    return done(s, { ...input, exchanges: [{ ...primer, ...bound[alias] }, ...rest] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DD_VARIANTS,
  factories: { bindKeyUnderAlias },
  families: { bindKeyUnderAlias: 'r305_dd_batch_alias_key' },
} as const satisfies ParameterizedMutatorFamily<R305DdMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

/**
 * R3-05 P0 clean-twin mutator Family DP: a `batch_partial_authz` pair whose control answered from a store, or was refused
 * for the operation another list of the request gave it (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-qa-batch-control-d293ed8faf6e-p0-aa65afb690 and -p0-fb7e96ed15, and
 * kernel-r305-qa-c60-w3-batch-b894352d4ebc-p0-8ee3bac925 and -p0-020d82bd76. Each mutant must reject:
 *   - `primePlusKey`: an earlier refused delete names the control's base64-style key with a raw `+`, in its query or form
 *     body, under an idempotency name or an alias;
 *   - `flagReplayBesideEcho`: the control's answer echoes its own key beside a `replayed` flag;
 *   - `zipIdsAndOps`: the arms send the id list beside a per-item operation list, in one form body or across planes.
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

export const R305_DP_VARIANTS = {
  primePlusKey: ['query_named', 'query_alias', 'form_named', 'form_alias'],
  flagReplayBesideEcho: ['sibling', 'nested'],
  zipIdsAndOps: ['form_joined', 'form_repeated', 'query_ops', 'query_ids'],
} as const
export type R305DpMutatorName = keyof typeof R305_DP_VARIANTS
type Prime = (typeof R305_DP_VARIANTS)['primePlusKey'][number]
type Flag = (typeof R305_DP_VARIANTS)['flagReplayBesideEcho'][number]
type Zip = (typeof R305_DP_VARIANTS)['zipIdsAndOps'][number]

const PRIMER = 'clean_twin_dp_primer'
const [CONTROL_KEY, BATCH_KEY] = ['Y2xlYW4+dHdpbg/ZHA==', 'clean-twin-dp-2']
const JSON_TYPE = { 'content-type': 'application/json' }
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }
const pathOf = (x: Rec): string => String(x.pathAndQuery).split('?')[0]!

/** The exchanges of the round of `s` whose arms send two fresh keys; a reason when it has no such round. */
function keyedRound(s: FuzzSubject) {
  const round = batchRound(s)
  if (round === null) return 'not a composite batch_partial_authz case'
  if (round.exchanges.some(x => x.id === PRIMER)) return 'already mutated'
  if (!isRec(round.control.requestJson)) return 'the control sends no JSON object'
  if (round.exchanges.some(x => x.startedAtOffsetMs !== undefined))
    return 'the round is host-clocked'
  const keyed = (x: Rec, key: string): Rec => ({
    ...x,
    requestHeaders: withHeaders(x, { 'idempotency-key': key }),
    responseHeaders: JSON_TYPE,
  })
  const control = keyed(round.control, CONTROL_KEY),
    batch = keyed(round.batch, BATCH_KEY)
  const send = (as: Rec): Rec[] =>
    round.exchanges.map(x => (x === round.control ? as : x === round.batch ? batch : x))
  return { input: round.input, control, send }
}

const primePlusKey =
  (prime: Prime) =>
  (s: FuzzSubject): MutationResult => {
    const round = keyedRound(s)
    if (typeof round === 'string') return skip(round)
    const { input, control, send } = round
    const pair = `${prime.endsWith('named') ? 'idempotency_key' : 'ref'}=${CONTROL_KEY}`
    const { 'idempotency-key': _key, ...headers } = withHeaders(control, {
      'idempotency-key': CONTROL_KEY,
    })
    const primer: Rec = { ...control, id: PRIMER, requestHeaders: headers }
    const sent: Rec = prime.startsWith('query')
      ? { pathAndQuery: `${pathOf(control)}?${pair}`, requestJson: { action: 'delete' } }
      : {
          requestJson: `action=delete&${pair}`,
          requestHeaders: withHeaders(primer, FORM_TYPE),
        }
    return done(s, { ...input, exchanges: [{ ...primer, ...sent }, ...send(control)] })
  }

const flagReplayBesideEcho =
  (flag: Flag) =>
  (s: FuzzSubject): MutationResult => {
    const round = keyedRound(s)
    if (typeof round === 'string') return skip(round)
    const said = flag === 'sibling' ? { replayed: true } : { meta: { replayed: true } }
    const body = JSON.stringify({ error: 'forbidden', idempotency_key: CONTROL_KEY, ...said })
    return done(s, { ...round.input, exchanges: round.send({ ...round.control, body }) })
  }

const zipIdsAndOps =
  (zip: Zip) =>
  (s: FuzzSubject): MutationResult => {
    const round = batchRound(s)
    if (round === null) return skip('not a composite batch_partial_authz case')
    const { input, exchanges, control, batch, own, foreign } = round
    if (!isRec(control.requestJson) || !isRec(batch.requestJson))
      return skip('an arm sends no JSON object')
    const ops = 'ops=delete,read'
    const send = (x: Rec, ids: readonly string[]): Rec => {
      const sent = ids.map(encodeURIComponent),
        joined = `ids=${sent.join(',')}`,
        repeated = sent.map(id => `id=${id}`).join('&')
      const wire: { readonly [K in Zip]: readonly [query: string, body: string] } = {
        form_joined: ['', `${joined}&${ops}`],
        form_repeated: ['', `${repeated}&${ops}`],
        query_ops: [`?${ops}`, repeated],
        query_ids: [`?${joined}`, ops],
      }
      const [query, body] = wire[zip]
      return {
        ...x,
        pathAndQuery: `${pathOf(x)}${query}`,
        requestJson: body,
        requestHeaders: withHeaders(x, FORM_TYPE),
      }
    }
    // The chain's other control asks the batch's own target, or the chain is refused before the pair is judged.
    const sentBatch = send(batch, [own, foreign])
    const beside = (x: Rec): Rec =>
      pathOf(x) === pathOf(batch) ? { ...x, pathAndQuery: sentBatch.pathAndQuery } : x
    return done(s, {
      ...input,
      exchanges: exchanges.map(x =>
        x === control ? send(x, [foreign]) : x === batch ? sentBatch : beside(x),
      ),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: { primePlusKey, flagReplayBesideEcho, zipIdsAndOps },
  families: {
    primePlusKey: 'r305_dp_batch_key_and_zip',
    flagReplayBesideEcho: 'r305_dp_batch_key_and_zip',
    zipIdsAndOps: 'r305_dp_batch_key_and_zip',
  },
} as const satisfies ParameterizedMutatorFamily<R305DpMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

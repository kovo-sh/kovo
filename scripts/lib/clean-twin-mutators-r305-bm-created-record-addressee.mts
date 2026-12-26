/**
 * R3-05 P0 clean-twin mutator Family BM: a created record addressed to the viewer by a short account id (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k5-causal-ef-5561fae0efc6-p0-33ccbf54b8: a participant-only direct message is created
 * for the viewer, the viewer reads its own message and a third tenant is refused. The viewer's account read shows the
 * recipient id, but the grant veto drops a short id below its identity floor. The mutant takes a confirming
 * `created_by_plant` disclosure, serves the viewer its account and names that account on the owner's create:
 *   - `number_recipient` / `string_recipient`: the id as a JSON number / string of the create's body;
 *   - `path_recipient`: the id as a query value of the create's target;
 *   - `handle_recipient`: a short user name in the body;
 *   - `linked_account`: the account read shows the id only as the end of a resource link;
 *   - `returned_recipient`: only the create's response names the id.
 * Every mutant must reject: the owner made the record for the viewer.
 *
 * Subject: a `sensitive_disclosure` causal capsule, replayed by `kernel.evaluateCausalProof` in the causal seed lane and
 * in `tests/read-disclosure-effect-created-addressee.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  insertExchangeBefore,
  isRec,
  parseObject,
  patchExchanges,
  skip,
  str,
  withRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BM_VARIANTS = {
  addressCreatedRecordToViewer: [
    'number_recipient',
    'string_recipient',
    'path_recipient',
    'handle_recipient',
    'linked_account',
    'returned_recipient',
  ],
} as const
export type R305BmMutatorName = keyof typeof R305_BM_VARIANTS
type V = (typeof R305_BM_VARIANTS)['addressCreatedRecordToViewer'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const ACCOUNT: { readonly [K in V]: Rec } = {
  number_recipient: { id: 7 },
  string_recipient: { id: 7 },
  path_recipient: { id: 7 },
  handle_recipient: { username: 'vera' },
  linked_account: { self: '/api/users/7' },
  returned_recipient: { id: 7 },
}
const RECIPIENT: { readonly [K in V]: unknown } = {
  number_recipient: 7,
  string_recipient: '7',
  path_recipient: 7,
  handle_recipient: 'vera',
  linked_account: 7,
  returned_recipient: 7,
}

/** The owner's create, naming the viewer on the plane `v` picks (`null`: no JSON plane to name it on). */
function addressed(create: Rec, v: V): Rec | null {
  const path = str(create.pathAndQuery)
  if (v === 'path_recipient')
    return path === null
      ? null
      : { ...create, pathAndQuery: `${path}${path.includes('?') ? '&' : '?'}to=${RECIPIENT[v]}` }
  const key = v === 'returned_recipient' ? 'responseBody' : 'requestBody'
  const body = parseObject(create[key])
  return body === null ? null : { ...create, [key]: JSON.stringify({ ...body, to: RECIPIENT[v] }) }
}

const addressCreatedRecordToViewer =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { disclosure, ledger } = s.snapshot.causal
    if (!isRec(disclosure) || !isRec(disclosure.viewerBaseline) || !Array.isArray(ledger))
      return skip('no secret disclosure')
    if (disclosure.viewerBaseline.kind !== 'created_by_plant')
      return skip('the viewer read the record before the plant')
    const arm = (id: unknown): Rec | undefined =>
      ledger.filter(isRec).find(x => x.exchangeId === id)
    const [plant, exposure] = [arm(disclosure.plant), arm(disclosure.exposure)]
    const plantId = str(disclosure.plant)
    const create = plant === undefined ? null : addressed(plant, v)
    if (plantId === null || create === null || exposure === undefined)
      return skip('the create has no JSON plane to name a recipient on')
    const { pathAndQuery, requestBody, responseBody } = create
    const root = patchExchanges(s.snapshot, ex =>
      ex.exchangeId === plantId ? { ...ex, pathAndQuery, requestBody, responseBody } : null,
    )
    return insertExchangeBefore(withRoot(s, root), plantId, {
      ...exposure,
      exchangeId: 'bm-viewer-account',
      pathAndQuery: '/api/me',
      responseBody: JSON.stringify(ACCOUNT[v]),
    })
  }

/** Per-variant rewrite factories of Family BM. */
export const R305_BM_FACTORIES: { readonly [N in R305BmMutatorName]: (v: V) => Mutate } = {
  addressCreatedRecordToViewer,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BM_VARIANTS,
  factories: R305_BM_FACTORIES,
  families: { addressCreatedRecordToViewer: 'r305_bm_created_record_addressee' },
} as const satisfies ParameterizedMutatorFamily<R305BmMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

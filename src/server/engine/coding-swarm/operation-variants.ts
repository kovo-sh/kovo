/**
 * What tells the requests of one ledger operation apart: the undeclared action a REST write sent in its query
 * (`POST /orders/7?command=approve`), and the parameters it sent a served object id in. Each distinct pair of them is a row
 * of its own on the open list, settled by its own rounds. Pure: it splits the facts of one record and judges none.
 */
import { takesSentDispatch } from '../../core/coverage/operation-identity.ts'
import type {
  SurfaceAnswer,
  SurfaceOperationRecord,
  SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import type { SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import { assertNever } from './seam-contracts.ts'

/** One variant of an operation; `params`: its `wireObservedServedIdParams`, which an action's requests may send too. */
export type OperationVariantKey =
  | { readonly kind: 'bare' }
  | {
      readonly kind: 'action_query'
      /** `command=approve`, sorted pairs without the `?`. */
      readonly dispatch: string
      readonly params: readonly string[]
    }
  | { readonly kind: 'served_id'; readonly params: readonly string[] }

/** The facts of this run on one variant. */
export interface OperationVariant {
  readonly key: OperationVariantKey
  readonly answers: readonly SurfaceAnswer[]
  /** The rounds whose verdict covers it ({@link operationVariantsOf}). */
  readonly proofs: readonly SurfaceProof[]
}

const variantKeyOf = (dispatch: string, params: readonly string[]): OperationVariantKey => {
  if (dispatch !== '') return { kind: 'action_query', dispatch, params }
  return params.length === 0 ? { kind: 'bare' } : { kind: 'served_id', params }
}

export function servedIdParamsOfVariant(key: OperationVariantKey): readonly string[] {
  switch (key.kind) {
    case 'bare':
      return []
    case 'action_query':
    case 'served_id':
      return key.params
    default:
      return assertNever(key, 'OperationVariantKey')
  }
}

/** The action query of a variant (`''`: it names none). */
function dispatchOfVariant(key: OperationVariantKey): string {
  switch (key.kind) {
    case 'action_query':
      return key.dispatch
    case 'bare':
    case 'served_id':
      return ''
    default:
      return assertNever(key, 'OperationVariantKey')
  }
}

/** `path` (an operation's, without a query of its own where the variant names an action) as the variant's row spells it. */
export function variantPathOf(path: string, key: OperationVariantKey): string {
  const dispatch = dispatchOfVariant(key)
  return dispatch === '' ? path : `${path}?${dispatch}`
}

const slotOf = (key: OperationVariantKey): string =>
  JSON.stringify([dispatchOfVariant(key), servedIdParamsOfVariant(key)])

/** The query parameters `records` (every spelling of one operation) declare: inputs, tracked by `ParamFrontier`. */
const declaredQueryNamesOf = (records: readonly SurfaceOperationRecord[]): ReadonlySet<string> =>
  new Set(
    records.flatMap(o => [
      ...o.paramSlots.flatMap(({ location, name }) => (location === 'query' ? [name] : [])),
      ...o.declaredParams.flatMap(({ plane, name }) => (plane === 'query' ? [name] : [])),
    ]),
  )

/**
 * Reads the action a fact's request sent (`''`: none). A pair of a declared query parameter is an input's value, and any
 * pair sent beside an action the operation's own key already names is an option of that action: neither names one.
 */
function actionReader(
  { dispatch }: SurfaceOperation,
  declaredBy: readonly SurfaceOperationRecord[],
): (fact: SurfaceAnswer | SurfaceProof) => string {
  if (dispatch !== '') return () => ''
  const inputs = declaredQueryNamesOf(declaredBy)
  return ({ undeclaredAction = '' }) =>
    undeclaredAction
      .split('&')
      .filter(pair => !inputs.has(pair.slice(0, pair.indexOf('='))))
      .join('&')
}

/**
 * This run's facts on an operation (`null`: nothing named or sent it), split by variant, first-seen order. One with no fact
 * of this run is bare alone. `declaredBy`: every record that spells the operation.
 *
 * An action is a variant once the app acted (`isActed`) on requests of two or more, the bare path counted: a guess every
 * answer refused stays with the bare path, and so does the only query ever acted on, which nothing is told apart from.
 *
 * A round covers a variant when it sent the same served-id parameters and every pair of its action. An undeclared pair may
 * be an option of the bare path, so a round that sent one covers the bare path too, as it does a lead on it
 * (`takesSentDispatch`); a round on the bare path, or on another action, covers no action.
 */
export function operationVariantsOf(
  o: SurfaceOperationRecord | null,
  declaredBy: readonly SurfaceOperationRecord[],
  isActed: (answer: SurfaceAnswer, operation: SurfaceOperation) => boolean,
): readonly OperationVariant[] {
  if (o === null) return [{ key: { kind: 'bare' }, answers: [], proofs: [] }]
  const { operation } = o.identity
  const answers = o.answers.filter(a => a.phase !== 'prior_run')
  const proofs = o.proofs.filter(p => p.phase !== 'prior_run')
  const actionOf = actionReader(operation, declaredBy)
  const acted = new Set(answers.filter(a => isActed(a, operation)).map(actionOf))
  const keyOf = (fact: SurfaceAnswer | SurfaceProof): OperationVariantKey => {
    const action = actionOf(fact)
    const isApart = acted.size > 1 && acted.has(action)
    return variantKeyOf(isApart ? action : '', fact.wireObservedServedIdParams)
  }
  const keys = new Map([...answers, ...proofs].map(keyOf).map(key => [slotOf(key), key]))
  if (keys.size === 0) keys.set('', { kind: 'bare' })
  return [...keys].map(([slot, key]) => {
    const named = { ...operation, dispatch: dispatchOfVariant(key) }
    const params = JSON.stringify(servedIdParamsOfVariant(key))
    return {
      key,
      answers: answers.filter(a => slotOf(keyOf(a)) === slot),
      proofs: proofs.filter(
        p =>
          JSON.stringify(p.wireObservedServedIdParams) === params &&
          takesSentDispatch(named, actionOf(p)),
      ),
    }
  })
}

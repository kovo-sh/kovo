/**
 * Which handler of one path a confirmed request chose, for an app that picks it by a parameter
 * (`/index.php?action=a`). Read from two host facts only: the parameters every cited request to that path sent
 * unchanged, and the operation the run's surface ledger reads off them (`OperationTemplateIndex`): a pair its source or a
 * spec declared, or, undeclared, the literal pairs of a front controller's own query. No parameter name is special.
 *
 * Where nothing is declared this errs both ways: a front controller's other fixed word (`&sort=asc`, a one-word search)
 * splits one bug in two, and a handler picked in a body or on any other path (`GET /list.php?view=a`) stays merged.
 */
import {
  concreteIdentityOf,
  type OperationIdentityResult,
  type OperationSpelling,
} from '../core/coverage/operation-identity.ts'
import type { MutationIdentity } from '../core/dedup/finding-fingerprint.ts'
import type { HeaderBag } from '../core/http/header-read.ts'
import { declarableFormPairsOf } from '../core/http/request-dispatch-identity.ts'
import { sentFormFieldsOf } from '../protocol/sent-form-fields.ts'

/** The operation a request names; `formPairs`: the declarable pairs of its body (`RunSurfaceLedger.identityOf`). */
export type OperationReader = (
  request: OperationSpelling,
  formPairs: readonly string[],
) => OperationIdentityResult

/** The reading of a caller without the run's ledger: nothing is declared. */
export const UNDECLARED_OPERATIONS: OperationReader = (request, formPairs) =>
  concreteIdentityOf(request, new Map(), formPairs)

/** One request the host recorded. */
export interface CitedRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: HeaderBag
  /** `null`: none, or not fully recorded. */
  readonly body: string | null
}

type Param = readonly [name: string, value: string]

const pathOf = (pathAndQuery: string): string => pathAndQuery.split('?', 1)[0]!

const queryOf = (pathAndQuery: string): Param[] => [
  ...new URLSearchParams(pathAndQuery.slice(pathOf(pathAndQuery).length)),
]

const valuesOf = (params: readonly Param[], name: string): string =>
  JSON.stringify(params.filter(([n]) => n === name).map(([, value]) => value))

/** The parameters of `sent` that each of `others` sent with the same values. */
const unchangedIn = (sent: readonly Param[], others: readonly (readonly Param[])[]): Param[] =>
  sent.filter(([name]) => others.every(o => valuesOf(o, name) === valuesOf(sent, name)))

/** The pairs (`action=a`, sorted) naming the handler `target` reached; `''`: its path and protocol operation alone do. */
export function confirmedDispatchOf(
  target: Pick<CitedRequest, 'origin' | 'method' | 'pathAndQuery'>,
  cited: readonly CitedRequest[],
  mutation: MutationIdentity,
  operationOf: OperationReader,
): string {
  const { origin, method, pathAndQuery } = target
  const path = pathOf(pathAndQuery)
  const sent = cited.filter(
    r => r.origin === origin && r.method === method && pathOf(r.pathAndQuery) === path,
  )
  // A proof may cite its changed request alone, so the input it is known to have changed is left out by name.
  const isKept =
    (plane: 'query' | 'body') =>
    ([name]: Param): boolean =>
      mutation.kind !== 'input' || mutation.input.location !== plane || mutation.input.name !== name
  const query = unchangedIn(
    queryOf(pathAndQuery),
    sent.map(r => queryOf(r.pathAndQuery)),
  ).filter(isKept('query'))
  const [form = [], ...otherForms] = sent.map(sentFormFieldsOfCited)
  const formPairs = declarableFormPairsOf(unchangedIn(form, otherForms).filter(isKept('body')))
  const search = new URLSearchParams(query.map(([name, value]) => [name, value])).toString()
  const named = operationOf(
    { origin, method, path: search ? `${path}?${search}` : path },
    formPairs,
  )
  return named.kind === 'identified' ? named.identity.operation.dispatch : ''
}

const sentFormFieldsOfCited = ({ headers, body }: CitedRequest): Param[] =>
  sentFormFieldsOf({ headers: headers ?? {}, body: body ?? '' })

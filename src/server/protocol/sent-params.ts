/**
 * The parameter names one request sent, per operation: query and body names apart, and GraphQL arguments by schema path.
 * It reads through the protocol codecs but not their `argSlots`, which merge the planes and stop at a slot bound. A
 * nested field of a REST body is named by its path (`meta.source`), as a spec declares it. Request headers and cookies are
 * parameters too, except those the host holds in custody and the ones that only shape the request ({@link isParamHeader}).
 * No value leaves this module. Pure: zero I/O.
 */
import { CREDENTIAL_HEADERS, isRfcShapingHeader } from '../core/http/credential-headers.ts'
import { assertNever } from '../../shared/run-status.ts'
import { parseGraphqlRequestView } from './codecs/graphql.ts'
import { decodeMultipartEnvelope, decodeRestRequest, headerCI } from './codecs/rest.ts'
import {
  graphqlRootArgsOf,
  graphqlRootCallsOf,
  jsonLeafPathsOf,
  UNREAD_PARAMS,
} from './graphql-root-args.ts'
import { toRequestView } from './operation-args.ts'
import type { ProtocolRequestInput, ProtocolRequestView } from './operation-types.ts'
import { type ParamName, paramNamesOf, type SentParams } from './param-name.ts'
import { isRecord } from './wire-error.ts'
import { bodyTextOf, type QueryPlane, queryPlaneOf } from './wire-payload.ts'

export type { ParamName, ParamPlane, SentParams } from './param-name.ts'

// @syntactic-regex: wire-grammar GraphQL-over-HTTP §5 request parameters — envelope member names, not a semantic wordlist
const GRAPHQL_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'query',
  'operationName',
  'variables',
  'extensions',
])

const fieldPathsOf = (fields: Readonly<Record<string, unknown>>): string[] =>
  Object.entries(fields).flatMap(([name, value]) => jsonLeafPathsOf(name, value))

/**
 * The field paths of a JSON body that is no object, and whether they name all of it: a list of objects is named by their
 * fields, while a scalar, or a list item that is no object, is input no name stands for.
 */
function documentFieldsOf(value: unknown): {
  readonly names: readonly string[]
  readonly unread: boolean
} {
  const items: readonly unknown[] = Array.isArray(value) ? value : [value]
  const records = items.filter(isRecord)
  return { names: records.flatMap(fieldPathsOf), unread: records.length < items.length }
}

/** The field paths of a REST body, and whether they name all of it. */
function bodyFieldsOf(view: ProtocolRequestView): {
  readonly names: readonly string[]
  readonly unread: boolean
} {
  // Decoded beside an empty query, `args` holds the body's own fields alone.
  const { args, bodyRead } = decodeRestRequest({ ...view, query: queryPlaneOf('exact', []) })
  switch (bodyRead.kind) {
    case 'none':
      return { names: [], unread: false }
    case 'fields':
      return { names: fieldPathsOf(args), unread: false }
    case 'document':
      return documentFieldsOf(bodyRead.value)
    case 'unread':
      return { names: fieldPathsOf(args), unread: true }
    default:
      return assertNever(bodyRead, 'RestBodyRead')
  }
}

/**
 * Which cookies and headers of a request the host put there or holds the session in (names only). `unattested`: no record
 * says, so no cookie of the request is read as a parameter.
 */
export type RequestCustody =
  | {
      readonly kind: 'attested'
      readonly cookieNames: ReadonlySet<string>
      readonly headerNames: ReadonlySet<string>
    }
  | { readonly kind: 'unattested' }

const UNATTESTED: RequestCustody = Object.freeze({ kind: 'unattested' })

/** Whether an app may read a header (lower case) as its own input: no credential carrier, no RFC / Fetch request shaping. */
export const isParamHeader = (name: string): boolean =>
  !CREDENTIAL_HEADERS.has(name) && !isRfcShapingHeader(name)

type Pair = readonly [name: string, value: unknown]

/** The headers a request sent as input, by lower-case name. */
const headerPairsOf = ({ headers }: ProtocolRequestView, custody: RequestCustody): Pair[] =>
  Object.entries(headers).filter(
    ([name]) =>
      isParamHeader(name) && !(custody.kind === 'attested' && custody.headerNames.has(name)),
  )

/** The cookies a request sent beside its session's. */
function cookiePairsOf({ headers }: ProtocolRequestView, custody: RequestCustody): Pair[] {
  if (custody.kind === 'unattested') return []
  return headerCI(headers, 'cookie')
    .split(';')
    .flatMap((pair): Pair[] => {
      const cut = pair.indexOf('=')
      const name = pair.slice(0, cut).trim()
      return cut < 0 || custody.cookieNames.has(name) ? [] : [[name, pair.slice(cut + 1).trim()]]
    })
}

/** The `filename` and `Content-Type` each named part of a readable multipart body sent. */
function partHeaderPairsOf({ headers, body }: ProtocolRequestView): Pair[] {
  const envelope = decodeMultipartEnvelope(headerCI(headers, 'content-type'), bodyTextOf(body))
  if (envelope?.boundarySource !== 'header') return []
  return envelope.parts.flatMap(({ name, filename, partContentType }): Pair[] => {
    if (name === null) return []
    const sent: Pair[] = [
      [`${name}.filename`, filename],
      [`${name}.content-type`, partContentType],
    ]
    return sent.filter(([, value]) => value !== undefined)
  })
}

const namesOf = (pairs: readonly Pair[]): string[] => pairs.map(([name]) => name)

/** The parameter names `req` sent: one entry for a REST request, one per root field call for a GraphQL one. */
export function sentParamsOf(
  req: ProtocolRequestInput,
  custody: RequestCustody = UNATTESTED,
): readonly SentParams[] {
  const view = toRequestView(req)
  const queryNames = view.query.pairs.map(([name]) => name)
  const isUnseen = view.query.kind === 'unseen_target'
  const besideBody = [
    ...paramNamesOf('header', namesOf(headerPairsOf(view, custody))),
    ...paramNamesOf('cookie', namesOf(cookiePairsOf(view, custody))),
  ]
  const graphql = parseGraphqlRequestView(view)
  if (graphql === null) {
    const body = bodyFieldsOf(view)
    const names = [
      ...paramNamesOf('query', queryNames),
      ...paramNamesOf('body', body.names),
      ...(body.unread ? [] : paramNamesOf('header', namesOf(partHeaderPairsOf(view)))),
      ...besideBody,
    ]
    return [{ rootField: null, names, unread: body.unread || isUnseen }]
  }
  // A repeated JSON key has two readings, and a server may run either document.
  const isAmbiguous =
    graphql.conflict || graphql.overflow || isUnseen || view.body.kind === 'json_duplicate_key'
  const calls = isAmbiguous
    ? [UNREAD_PARAMS]
    : graphql.pairs.flatMap(({ env, truncated }) =>
        truncated || env.query === undefined
          ? [UNREAD_PARAMS]
          : graphqlRootArgsOf(env.query, env.variables, env.operationName ?? null),
      )
  const beside = [...paramNamesOf('query', queryNames.filter(isBesideEnvelope)), ...besideBody]
  return beside.length === 0 ? calls : [...calls, { rootField: null, names: beside, unread: false }]
}

const isBesideEnvelope = (name: string): boolean => !GRAPHQL_ENVELOPE_KEYS.has(name)

/** Nothing of a value differs. */
const SAME = Symbol('same')

/** What `value` holds that `base` does not, containers walked by key and lists of one length by item. */
function changedPartOf(value: unknown, base: unknown): unknown {
  if (Array.isArray(value) && Array.isArray(base) && value.length === base.length) {
    const items = value.map((item, i) => changedPartOf(item, base[i])).filter(i => i !== SAME)
    return items.length === 0 ? SAME : items
  }
  if (!isRecord(value) || !isRecord(base)) return Object.is(value, base) ? SAME : value
  const members = Object.entries(value).flatMap(([key, member]) => {
    const changed = Object.hasOwn(base, key) ? changedPartOf(member, base[key]) : member
    return changed === SAME ? [] : [[key, changed] as const]
  })
  return members.length === 0 ? SAME : Object.fromEntries(members)
}

/** `pairs` as a record that keeps every copy of a name. */
const copiesOf = (pairs: readonly Pair[]): Record<string, unknown> =>
  Object.fromEntries(
    [...Map.groupBy(pairs, ([name]) => name)].map(([name, sent]) => [name, sent.map(p => p[1])]),
  )

const changedNamesOf = (pairs: readonly Pair[], base: readonly Pair[]): string[] => {
  const changed = changedPartOf(copiesOf(pairs), copiesOf(base))
  return isRecord(changed) ? Object.keys(changed) : []
}

/** The body fields whose value differs; `null`: a body the host could not read whole, or a change no field name stands for. */
function changedBodyFieldsOf(
  view: ProtocolRequestView,
  base: ProtocolRequestView,
): string[] | null {
  const read = (of: ProtocolRequestView) => {
    const query: QueryPlane = queryPlaneOf('exact', [])
    const { args, bodyRead } = decodeRestRequest({ ...of, query })
    if (bodyRead.kind === 'unread') return null
    return { value: bodyRead.kind === 'document' ? bodyRead.value : args }
  }
  const [sent, baseSent] = [read(view), read(base)]
  if (sent === null || baseSent === null) return null
  const changed = changedPartOf(sent.value, baseSent.value)
  if (changed === SAME) return []
  const { names, unread } = documentFieldsOf(changed)
  return unread ? null : [...names]
}

/**
 * The arguments some root field call received with another value in two sends of one document, defaults applied and each call
 * compared with itself; `null`: the documents differ, or were not read (a repeated JSON key has two readings).
 */
function changedArgsOf(view: ProtocolRequestView, base: ProtocolRequestView): string[] | null {
  const sole = (of: ProtocolRequestView) => {
    if (of.body.kind === 'json_duplicate_key') return null
    const read = parseGraphqlRequestView(of)
    const [pair, ...more] = read === null || read.conflict || read.overflow ? [] : read.pairs
    return pair === undefined || more.length > 0 || pair.truncated ? null : pair.env
  }
  const [env, baseEnv] = [sole(view), sole(base)]
  if (env?.query === undefined || env.query !== baseEnv?.query) return null
  const { query, operationName = null } = env
  if (operationName !== (baseEnv.operationName ?? null)) return null
  const [sent, baseSent] = [env, baseEnv].map(({ variables }) =>
    graphqlRootCallsOf(query, variables, operationName),
  )
  if (!sent || !baseSent || sent.undecided || baseSent.undecided) return null
  const baseArgs = new Map(baseSent.calls.map(({ at, args }) => [at, args]))
  return sent.calls.flatMap(({ at, args }) => {
    const changed = changedPartOf(args, baseArgs.get(at) ?? {})
    return isRecord(changed) ? fieldPathsOf(changed) : []
  })
}

/** One recorded request and whose headers and cookies it carried. */
export interface CustodiedRequest {
  readonly request: ProtocolRequestInput
  readonly custody: RequestCustody
}

/**
 * The parameters `probe` sent with another value than `control` did, or that `control` did not send (`[]`: none; `null`: the
 * two requests cannot be compared). Names only.
 */
export function changedParamsOf(
  probe: CustodiedRequest,
  control: CustodiedRequest,
): readonly ParamName[] | null {
  const [view, base] = [toRequestView(probe.request), toRequestView(control.request)]
  if ([view, base].some(v => v.query.kind === 'unseen_target')) return null
  const isGraphql = parseGraphqlRequestView(view) !== null
  if (isGraphql !== (parseGraphqlRequestView(base) !== null)) return null
  const fields = isGraphql ? changedArgsOf(view, base) : changedBodyFieldsOf(view, base)
  if (fields === null) return null
  const query = changedNamesOf(view.query.pairs, base.query.pairs)
  const headers = [
    ...changedNamesOf(headerPairsOf(view, probe.custody), headerPairsOf(base, control.custody)),
    ...(isGraphql ? [] : changedNamesOf(partHeaderPairsOf(view), partHeaderPairsOf(base))),
  ]
  const cookies = changedNamesOf(
    cookiePairsOf(view, probe.custody),
    cookiePairsOf(base, control.custody),
  )
  return [
    ...paramNamesOf('query', isGraphql ? query.filter(isBesideEnvelope) : query),
    ...paramNamesOf(isGraphql ? 'graphql_arg' : 'body', fields),
    ...paramNamesOf('header', headers),
    ...paramNamesOf('cookie', cookies),
  ]
}

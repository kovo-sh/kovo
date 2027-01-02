/**
 * Which known flaw a recorded request, proof or lead belongs to: the exact method and route shape, where a route with more
 * fixed segments goes first, as in any router. Pure over the answer key and the routes the run itself knew.
 */
import {
  erasedRoute,
  resolveUniqueRouteTemplate,
} from '../../../src/server/core/url/route-shape.ts'
import { splitLeadOperationKey } from '../../../src/server/core/url/lead-operation-key.ts'
import { isPlaceholderSegment } from '../../../src/server/core/url/route-template.ts'
import { splitOperationSuffix } from '../../../src/server/protocol/operation-key.ts'
import type { KnownCase } from './known-vulns-keys.ts'

/** A route the app declares, whether or not any known flaw is on it. */
export interface DeclaredRoute {
  readonly method: string
  readonly template: string
}

interface Endpoint {
  readonly caseId: string
  readonly method: string
  /** Without a query or an operation name. */
  readonly template: string
  readonly shape: string
  readonly query: URLSearchParams
  /** The operation of a single-address API; empty for a plain route. */
  readonly operation: string
}

const pathOf = (target: string): string => target.split(/[?#]/, 1)[0]!
const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)
/** A saved path has `[redacted]` or `[persona:...]` in place of a login. That may have been any fixed segment. */
const isRedacted = (segment: string): boolean => /\[|%5b/i.test(segment)

function endpointOf(caseId: string, method: string, pathTemplate: string): Endpoint {
  const { path, opId } = splitOperationSuffix(pathTemplate)
  const template = pathOf(path)
  const query = new URLSearchParams(path.slice(template.length))
  return { caseId, method, template, shape: erasedRoute(template), query, operation: opId }
}

export const endpointsOf = ({ method, pathTemplate, matchEndpoints }: KnownCase) => [
  { method, pathTemplate },
  ...matchEndpoints,
]

/** `/index.php?action=close` in a key asks for that action; a name without a value, for any. */
const hasQuery = (wanted: URLSearchParams, target: string): boolean => {
  const sent = new URLSearchParams(target.slice(pathOf(target).length).split('#', 1)[0])
  return [...wanted].every(([name, value]) =>
    value === '' ? sent.has(name) : sent.has(name, value),
  )
}

/** Same place in the tree, one step away, or beside it: worth a look, and no match. */
function isNear(template: string, path: string): boolean {
  const [own, other] = [segmentsOf(template), segmentsOf(path)]
  const isSame = (at: number) => isPlaceholderSegment(own[at]!) || own[at] === other[at]
  const shorter = Math.min(own.length, other.length)
  let shared = 0
  while (shared < shorter && isSame(shared)) shared += 1
  const hasFixed = own.slice(0, shared).some(segment => !isPlaceholderSegment(segment))
  if (!hasFixed) return false
  if (own.length === other.length)
    return shared === shorter || (shared === shorter - 1 && shared >= 2)
  return Math.abs(own.length - other.length) === 1 && shared === shorter
}

export class CaseMatcher {
  private readonly endpoints: readonly Endpoint[]
  private readonly templates = new Map<string, Set<string>>()
  /** The winning shape by method and path; null when no route, or more than one, fits. */
  private readonly shapes = new Map<string, string | null>()
  /** Endpoints of a single-address API whose key does not say which operation is meant. */
  private readonly unnamed = new Set<Endpoint>()
  /** Flaws whose route some request may have been to, although nothing says so for sure. */
  private readonly maybeSent = new Set<string>()

  constructor(cases: readonly KnownCase[], declared: readonly DeclaredRoute[]) {
    this.endpoints = cases.flatMap(known =>
      endpointsOf(known).map(({ method, pathTemplate }) =>
        endpointOf(known.caseId, method, pathTemplate),
      ),
    )
    for (const { method, template } of [...this.endpoints, ...declared])
      this.templates.set(method, (this.templates.get(method) ?? new Set()).add(pathOf(template)))
    for (const endpoint of this.endpoints)
      if (
        endpoint.operation === '' &&
        this.alike(endpoint).some(({ operation }) => operation !== '')
      )
        this.unnamed.add(endpoint)
  }

  private alike({ method, shape }: Pick<Endpoint, 'method' | 'shape'>): Endpoint[] {
    return this.endpoints.filter(other => other.method === method && other.shape === shape)
  }

  private shapeOf(method: string, path: string): string | null {
    const key = `${method} ${path}`
    const known = this.shapes.get(key)
    if (known !== undefined) return known
    const found = resolveUniqueRouteTemplate(this.templates.get(method) ?? [], path)
    const shape = found.kind === 'unique' ? erasedRoute(found.template) : null
    this.shapes.set(key, shape)
    if (shape === null || segmentsOf(path).some(isRedacted)) this.noteDoubt(method, path)
    return shape
  }

  /** A path two routes fit equally well, or with a segment taken out of it, may have been to any flaw it could fit. */
  private noteDoubt(method: string, path: string): void {
    const sent = segmentsOf(path)
    for (const endpoint of this.endpoints) {
      const own = segmentsOf(endpoint.template)
      const fits = own.every((segment, at) => {
        const actual = sent[at] ?? ''
        return isPlaceholderSegment(segment) || isRedacted(actual) || segment === actual
      })
      if (endpoint.method === method && own.length === sent.length && fits)
        this.maybeSent.add(endpoint.caseId)
    }
  }

  /**
   * The flaws on exactly this route. `operationOf` is asked only when the path fits, for the operation a single-address API
   * was sent; empty when it is a plain route or was not recorded.
   */
  match(method: string, target: string, operationOf: () => string): ReadonlySet<string> {
    const shape = this.shapeOf(method, pathOf(target))
    const here = shape === null ? [] : this.alike({ method, shape })
    if (here.length === 0) return new Set()
    const operation = operationOf()
    const hits = new Set<string>()
    for (const endpoint of here) {
      if (operation !== '' && endpoint.operation === '') this.unnamed.add(endpoint)
      if (operation === '' && endpoint.operation !== '') this.maybeSent.add(endpoint.caseId)
      if (operation === endpoint.operation && hasQuery(endpoint.query, target))
        hits.add(endpoint.caseId)
    }
    return hits
  }

  /** The same for Kovo's own name of an operation, `GET /loans/:id` or `POST /graphql#gql:query:loan`. */
  matchKey(operationKey: string): ReadonlySet<string> {
    const { method, path } = splitLeadOperationKey(operationKey)
    const { path: target, opId } = splitOperationSuffix(path)
    return this.match(method.toUpperCase(), target, () => opId)
  }

  // Ask these once every record has been matched: a record can show that an address serves many operations.

  isUnmatchable(caseId: string): boolean {
    return this.endpoints.every(own => own.caseId !== caseId || this.unnamed.has(own))
  }
  hasUnnamed(caseId: string): boolean {
    return [...this.unnamed].some(own => own.caseId === caseId)
  }
  isInDoubt(caseId: string): boolean {
    return this.maybeSent.has(caseId)
  }

  /** Other flaws with an endpoint of the same method, shape, operation and query. */
  sharingWith(caseId: string): string[] {
    const own = this.endpoints.filter(endpoint => endpoint.caseId === caseId)
    const others = own.flatMap(endpoint =>
      this.alike(endpoint).filter(
        other =>
          other.caseId !== caseId &&
          other.operation === endpoint.operation &&
          other.query.toString() === endpoint.query.toString(),
      ),
    )
    return [...new Set(others.map(other => other.caseId))]
  }

  isNearTo(caseId: string, target: string): boolean {
    return this.endpoints.some(own => own.caseId === caseId && isNear(own.template, pathOf(target)))
  }
}

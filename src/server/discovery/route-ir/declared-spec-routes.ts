/**
 * Declared-spec route IR (C42-W2-03): the repo's own OpenAPI / Swagger documents projected onto `RouteGuardIRRecord`s.
 *
 * Framework-agnostic by construction — no route-registration grammar, decorator, or router vocabulary: the walker's
 * bounded `declared_spec` file set (JSON / YAML, gitignore-aware, symlinks never followed), a structural document test
 * (`openapi` / `swagger` version + `paths` object), and the shared catalog primitives for `$ref`, parameter, request-body
 * key, and security-requirement reads. Every `paths` operation becomes one HTTP record anchored at its
 * declaring spec line, with its `?` / `#` multiplex key and its declared security (alternatives, scopes) kept.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { BodyParamLocation } from '../../core/http/body-media-location.ts'
import { type DeclaredBodySlot, declaredBodyFieldPaths } from '../graph/world-graph-openapi-body.ts'
import {
  type DeclaredSpecParam,
  readDeclaredSpecDocument,
  isOpenApiDocument,
  type OpenApiServerMount,
  resolveOpenApiServerMounts,
  type ServerMountGap,
} from '../graph/world-graph-openapi.ts'
import { parseJsonOrYaml } from '../providers/phase0/surface-parsers.ts'
import type {
  DeclaredMultiplex,
  DeclaredTransportTemplate,
  RouteGuardIRRecord,
  RouteIRParamLocation,
  RouteIRParamSlot,
  RouteIRResult,
  RouteIRSourceFile,
  RouteIRTruncation,
} from './types.ts'
import {
  DECLARED_SPEC_ROUTE_IR_BUDGET,
  readRouteIRPaths,
  selectRouteIRFiles,
  walkRouteIRFiles,
} from './walker.ts'

/**
 * Where the declared documents come from: a repo root walk, an already-enumerated repo-relative path list read from
 * `root` (no second walk; admitted against the budget before each read), or an in-memory source set.
 */
export type DeclaredSpecSource =
  | { readonly kind: 'root'; readonly root: string }
  | { readonly kind: 'listed'; readonly root: string; readonly paths: Iterable<string> }
  | { readonly kind: 'files'; readonly files: Iterable<RouteIRSourceFile> }

export interface ExtractDeclaredRouteIROptions {
  readonly source: DeclaredSpecSource
  readonly signal: AbortSignal | null
}

/** Where the `?` / `#` suffix of a route path starts (its length: no suffix). */
function suffixStart(routePath: string): number {
  const starts = [routePath.indexOf('?'), routePath.indexOf('#')].filter(at => at >= 0)
  return Math.min(routePath.length, ...starts)
}

/** `/users/{id}` -> `/users/:id`: the transport path only ({@link declaredMultiplexOf} reads the suffix). */
export function routeTemplateOf(routePath: string): DeclaredTransportTemplate {
  const transport = routePath.slice(0, suffixStart(routePath))
  return transport.replace(/\{([^}/]+)\}/g, ':$1') as DeclaredTransportTemplate
}

/** The `?` / `#` suffix of a declared route path; a bare trailing delimiter names nothing. */
export function declaredMultiplexOf(routePath: string): DeclaredMultiplex {
  const at = suffixStart(routePath)
  const rest = routePath.slice(at + 1)
  if (rest === '') return { kind: 'none' }
  return routePath[at] === '?'
    ? { kind: 'dispatch_query', query: `?${rest}` }
    : { kind: 'fragment', fragment: `#${rest}` }
}

/** The suffix that keeps multiplexed siblings apart in an operation key (`''`: not multiplexed). */
export function multiplexSuffixOf(multiplex: DeclaredMultiplex): string {
  switch (multiplex.kind) {
    case 'none':
      return ''
    case 'dispatch_query':
      return multiplex.query
    case 'fragment':
      return multiplex.fragment
    default:
      return assertNever(multiplex, 'DeclaredMultiplex')
  }
}

/** 1-based line of the first quoted or bare `rawPath:` key in `content` (1 when the key is not found verbatim). */
function keyLine(content: string, rawPath: string): number {
  const at = [`"${rawPath}"`, `'${rawPath}'`, `${rawPath}:`]
    .map(k => content.indexOf(k))
    .find(i => i >= 0)
  if (at === undefined) return 1
  let line = 1
  for (let i = content.indexOf('\n'); i >= 0 && i < at; i = content.indexOf('\n', i + 1)) line++
  return line
}

/** Route-IR slot location of a declared request-body media location (`body` is the JSON body key). */
const BODY_SLOT_LOCATION: Readonly<Record<BodyParamLocation, RouteIRParamLocation>> = {
  json: 'body',
  form: 'form',
  xml: 'xml',
}

function slotsOf(
  path: string,
  params: readonly DeclaredSpecParam[],
  body: readonly DeclaredBodySlot[],
): RouteIRParamSlot[] {
  const slots = new Map<string, RouteIRParamSlot>()
  const add = (s: RouteIRParamSlot): void => void slots.set(`${s.location}:${s.name}`, s)
  for (const seg of path.split('/'))
    if (seg.startsWith(':') && seg.length > 1) add({ name: seg.slice(1), location: 'path' })
  // Every declared location the shared reader maps (path / query / header / cookie / form) is kept: the same document
  // yields the same slots on the project-spec, repo route-IR, and runtime-served ingest paths.
  for (const p of params) add({ name: p.name, location: p.location })
  for (const b of body) add({ name: b.name, location: BODY_SLOT_LOCATION[b.location] })
  return [...slots.values()]
}

type DeclaredInputs = Pick<RouteGuardIRRecord, 'paramSlots' | 'paramRead'>

/** What two spellings of one operation (`/a` and `/a?`) declare: each slot once, read whole only when both were. */
export function unionInputs(held: DeclaredInputs, more: DeclaredInputs): DeclaredInputs {
  const slots = [...held.paramSlots, ...more.paramSlots]
  return {
    paramSlots: [...new Map(slots.map(s => [`${s.location}:${s.name}`, s])).values()],
    paramRead: held.paramRead === 'partial' ? 'partial' : more.paramRead,
  }
}

function inputFiles(source: DeclaredSpecSource, signal: AbortSignal | null) {
  switch (source.kind) {
    case 'root':
      return walkRouteIRFiles(source.root, DECLARED_SPEC_ROUTE_IR_BUDGET, signal ?? undefined)
    case 'listed':
      return readRouteIRPaths(
        source.root,
        source.paths,
        DECLARED_SPEC_ROUTE_IR_BUDGET,
        signal ?? undefined,
      )
    case 'files':
      return selectRouteIRFiles(source.files, DECLARED_SPEC_ROUTE_IR_BUDGET)
    default: {
      const never: never = source
      throw new Error(`declared spec routes: unknown source ${String(never)}`)
    }
  }
}

/** Project every repo-declared OpenAPI / Swagger operation onto the route IR (bounded, deterministic, total). */
export function extractDeclaredRouteIR(options: ExtractDeclaredRouteIROptions): RouteIRResult {
  const { signal } = options
  const input = inputFiles(options.source, signal)
  const maxRecords = DECLARED_SPEC_ROUTE_IR_BUDGET.maxRecords
  const byKey = new Map<string, RouteGuardIRRecord>()
  let dropped = 0
  let parseFailures = 0
  let unresolvedPathRefs = 0
  let incompleteBodies = 0
  let refusedPathKeys = 0
  const documentMounts: (readonly OpenApiServerMount[])[] = []
  const serverMountGaps = new Set<ServerMountGap>()
  // Documents reached through a relative-file `$ref`, parsed once (`null`: refused, unreadable or unparseable).
  const referenced = new Map<string, unknown>()
  const load = (path: string): unknown => {
    if (!referenced.has(path)) {
      const text = input.readReferenced(path)
      referenced.set(path, text === null ? null : parseJsonOrYaml(text))
    }
    return referenced.get(path)
  }
  for (const file of input.files) {
    if (signal?.aborted)
      throw signal.reason ?? new DOMException('declared spec routes aborted', 'AbortError')
    const doc = parseJsonOrYaml(file.content)
    if (!isOpenApiDocument(doc)) {
      parseFailures++
      continue
    }
    const read = readDeclaredSpecDocument(doc, { kind: 'repo_file', path: file.path, load })
    unresolvedPathRefs += read.unresolvedPathRefs
    incompleteBodies += read.incompleteBodies
    refusedPathKeys += read.refusedPathKeys
    documentMounts.push(resolveOpenApiServerMounts(doc).mounts)
    for (const gap of read.serverMountGaps) serverMountGaps.add(gap)
    for (const op of read.operations) {
      const pathTemplate = routeTemplateOf(op.routePath)
      const multiplex = declaredMultiplexOf(op.routePath)
      const opKey = `http:${op.method} ${pathTemplate}${multiplexSuffixOf(multiplex)}`
      const line = keyLine(file.content, op.rawPath)
      const key = `${opKey}@${file.path}:${line}`
      const paramSlots = slotsOf(pathTemplate, op.params, declaredBodyFieldPaths(op.bodies))
      const { paramRead } = op
      const held = byKey.get(key)
      if (held !== undefined) {
        // Two keys spell one operation on one line: the first declaration stands, with the other's parameters added.
        byKey.set(key, { ...held, ...unionInputs(held, { paramSlots, paramRead }) })
        continue
      }
      if (byKey.size >= maxRecords) {
        dropped++
        continue
      }
      byKey.set(key, {
        opKey,
        method: op.method,
        pathTemplate,
        multiplex,
        rawPath: op.rawPath,
        mounts: op.mounts,
        sourceFile: file.path,
        line,
        security: op.security,
        paramSlots,
        paramRead,
      })
    }
  }
  const truncated: RouteIRTruncation[] = [...input.truncated]
  if (dropped > 0) truncated.push({ budget: 'maxRecords', limit: maxRecords, dropped })
  const records = [...byKey.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([, r]) => r)
  return {
    records,
    filesScanned: input.files.length,
    truncated,
    diagnostics: {
      parseFailures,
      unresolvedPathRefs,
      incompleteBodies,
      serverMountGaps: [...serverMountGaps],
      refusedPathKeys,
    },
    documentMounts,
    coverage: input.coverage,
  }
}

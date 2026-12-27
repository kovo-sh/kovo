/**
 * Stage-1 `$0` structural index (C56 W0 M11a): ONE deterministic JSONL doc on the run-shared plane
 * (`/kovo-shared/structural-index.jsonl`) that a white-box audit / verify worker slices with `jq` / `rg` before reading
 * any source. It is a pure projection of route records the host already holds — never a second walk, never a
 * framework-specific extractor:
 *   - `declaredRoutes`: the operations the ONE surface walk (`buildSurfaceTopology`) read from the repo's own documents, on
 *     each server that deploys them (the `openapi-routes.jsonl` rows);
 *   - `runtimeRoutes`: the operations of documents that came from outside the repo (stored on the project, or served by
 *     the target), so a repo that commits no spec still gets an index. Their `opKey` / `pathTemplate` are spelled as in
 *     `openapi-routes.jsonl` (server mount, multiplex suffix and any non-target origin included).
 *
 *   {kind:'route', opKey, method, pathTemplate, declaredAt, handlerAt, params}  one row per operation and location;
 *   {kind:'spec',  path, operations}                                    one row per document, with its `route` row count.
 *
 * `handlerAt` is the declared handler location when the declaring source names one (`null` otherwise: resolving a
 * handler is the agent's navigation, not a host heuristic). Every other file, schema / IDL documents included, is
 * listed raw in `repo-files.txt`. Rows are sorted (kind, then key), so the same repo always yields byte-identical
 * output. Bounded by the codec's registered ceilings (`DECLARED_SPEC_ROUTE_IR_BUDGET` records): this module adds no
 * ceiling of its own and drops only a runtime row that repeats an indexed `(opKey, declaredAt)`.
 */
import { join } from 'node:path'
import { defineContract, post } from '../core/contracts/index.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../core/scratch/shared-plane-files.ts'
import { unionSlots } from './route-ir/declared-spec-routes.ts'
import type { RouteGuardIRRecord, RouteIRParamSlot } from './route-ir/types.ts'

/** One row per operation and location, strictly ordered: `distinctDeclaredRoutes` keeps one row of each. */
const SORTED_UNIQUE = defineContract(
  'discovery.structural_index.sorted_unique_bijection',
  'hard_abort',
)

/** The structural index doc name on the run-shared plane (`/kovo-shared/structural-index.jsonl`). */
export const STRUCTURAL_INDEX_DOC = 'structural-index.jsonl'

export interface StructuralRouteRow {
  readonly kind: 'route'
  readonly opKey: string
  readonly method: string
  readonly pathTemplate: string
  /** `file:line` of the declaring document entry (a served document is named by its URL). */
  readonly declaredAt: string
  /** `file:line` of the declared handler, `null` when the declaration names none. */
  readonly handlerAt: string | null
  readonly params: readonly RouteIRParamSlot[]
}

export interface StructuralSpecRow {
  readonly kind: 'spec'
  readonly path: string
  readonly operations: number
}

export type StructuralIndexRow = StructuralRouteRow | StructuralSpecRow

export interface Stage1StructuralIndex {
  readonly rows: readonly StructuralIndexRow[]
  readonly routes: number
  readonly specs: number
}

/** A route the host holds from a document outside the repo (an `openapi-routes.jsonl` row satisfies it). */
export interface RuntimeRouteSource {
  readonly opKey: string
  readonly method: string
  readonly pathTemplate: string
  readonly sourceFile: string
  readonly line: number
  readonly paramSlots: readonly RouteIRParamSlot[]
}

/** A route one of the repo's own documents declares, with its handler location when the declaration names one. */
export type DeclaredRouteSource = RuntimeRouteSource & Pick<RouteGuardIRRecord, 'handler'>

/** What the index projects: the ONE walk's operations plus the runtime rows the repo does not already declare. */
export interface Stage1StructuralIndexInput {
  readonly declaredRoutes: readonly DeclaredRouteSource[]
  readonly runtimeRoutes: readonly RuntimeRouteSource[]
}

const at = (file: string, line: number): string => `${file}:${line}`
const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const byOperation = (a: StructuralRouteRow, b: StructuralRouteRow): number =>
  byString(a.opKey, b.opKey) || byString(a.declaredAt, b.declaredAt)

const locationKey = (r: RuntimeRouteSource): string => `${r.opKey}@${at(r.sourceFile, r.line)}`

/**
 * One row per operation and location. Placing `/items` and `/v2/items` on servers `/v1` and `/v2` spells `/v2/items`
 * twice, on one line when the document is minified: the first declaration stands, with the other's parameters added.
 */
export function distinctDeclaredRoutes<T extends DeclaredRouteSource>(routes: readonly T[]): T[] {
  const byLocation = new Map<string, T>()
  for (const route of routes) {
    const key = locationKey(route)
    const held = byLocation.get(key)
    const paramSlots = held && unionSlots(held.paramSlots, route.paramSlots)
    byLocation.set(key, held && paramSlots ? { ...held, paramSlots } : route)
  }
  return [...byLocation.values()]
}

const routeRow = (r: RuntimeRouteSource, handlerAt: string | null): StructuralRouteRow => ({
  kind: 'route',
  opKey: r.opKey,
  method: r.method,
  pathTemplate: r.pathTemplate,
  declaredAt: at(r.sourceFile, r.line),
  handlerAt,
  params: r.paramSlots,
})

/** Build the index (pure, deterministic: the same input always yields the same rows in the same order). */
export function buildStage1StructuralIndex(
  input: Stage1StructuralIndexInput,
): Stage1StructuralIndex {
  // Runtime documents are target-controlled: a repeat among them is dropped here, so only a host bug trips the contract.
  const indexed = new Set(input.declaredRoutes.map(locationKey))
  const runtimeRoutes = input.runtimeRoutes.filter(r => {
    const key = locationKey(r)
    if (indexed.has(key)) return false
    indexed.add(key)
    return true
  })
  const routes: StructuralRouteRow[] = [
    ...input.declaredRoutes.map(r =>
      routeRow(r, r.handler ? at(r.handler.file, r.handler.line) : null),
    ),
    ...runtimeRoutes.map(r => routeRow(r, null)),
  ].sort(byOperation)
  const repeated = routes.filter((r, i) => i > 0 && byOperation(routes[i - 1]!, r) >= 0).length
  post(SORTED_UNIQUE, repeated === 0, { routes: routes.length, repeated })
  const perSpec = new Map<string, number>()
  for (const r of [...input.declaredRoutes, ...runtimeRoutes])
    perSpec.set(r.sourceFile, (perSpec.get(r.sourceFile) ?? 0) + 1)
  const specs: StructuralSpecRow[] = [...perSpec]
    .sort(([a], [b]) => byString(a, b))
    .map(([path, operations]) => ({ kind: 'spec', path, operations }))
  return {
    rows: [...routes, ...specs],
    routes: routes.length,
    specs: specs.length,
  }
}

/** Write `structural-index.jsonl` into the plane's host dir (atomic, umask-immune shared mode; failures throw). */
export function writeStage1StructuralIndex(index: Stage1StructuralIndex, outDir: string): void {
  const text = index.rows.map(r => `${JSON.stringify(r)}\n`).join('')
  writeFileAtomic(join(outDir, STRUCTURAL_INDEX_DOC), text, SHARED_FILE_MODE)
}

/** Secret-free index telemetry (row counts per kind). */
export function bumpStage1StructuralIndex(
  bump: (name: string, delta?: number) => void,
  index: Stage1StructuralIndex,
): void {
  bump('surface.structural_index.routes', index.routes)
  bump('surface.structural_index.specs', index.specs)
}

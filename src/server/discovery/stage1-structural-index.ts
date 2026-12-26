/**
 * Stage-1 `$0` structural index (C56 W0 M11a): ONE deterministic JSONL doc on the run-shared plane
 * (`/kovo-shared/structural-index.jsonl`) that a white-box audit / verify worker slices with `jq` / `rg` before reading
 * any source. It is a pure projection of the ONE surface walk (`buildSurfaceTopology`: the declared OpenAPI / Swagger
 * operations read from the repo topology file list) — never a second walk, never a framework-specific extractor:
 *
 *   {kind:'route', opKey, method, pathTemplate, declaredAt, handlerAt, params}  one row per declared operation;
 *   {kind:'spec',  path, operations}                                              one row per declaring spec document.
 *
 * `handlerAt` is the declared handler location when the declaring source names one (`null` otherwise: resolving a
 * handler is the agent's navigation, not a host heuristic). Every other file, schema / IDL documents included, is
 * listed raw in `repo-files.txt`. Rows are sorted (kind, then key), so the same repo always yields byte-identical
 * output. Bounded by the walk's registered ceilings (`DECLARED_SPEC_ROUTE_IR_BUDGET` records): this module adds no
 * ceiling of its own and drops nothing.
 */
import { join } from 'node:path'
import { defineContract, post } from '../core/contracts/index.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../core/scratch/shared-plane-files.ts'
import type { RouteGuardIRRecord, RouteIRParamSlot } from './route-ir/types.ts'

/** One row per declared operation, strictly ordered: the walk already keeps one record per operation and location. */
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
  /** `file:line` of the declaring document entry. */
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

/** What the index projects: the ONE walk's declared-spec operations. */
export interface Stage1StructuralIndexInput {
  readonly declaredRoutes: readonly RouteGuardIRRecord[]
}

const at = (file: string, line: number): string => `${file}:${line}`
const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const byOperation = (a: StructuralRouteRow, b: StructuralRouteRow): number =>
  byString(a.opKey, b.opKey) || byString(a.declaredAt, b.declaredAt)

/** Build the index (pure, deterministic: the same input always yields the same rows in the same order). */
export function buildStage1StructuralIndex(
  input: Stage1StructuralIndexInput,
): Stage1StructuralIndex {
  const routes: StructuralRouteRow[] = input.declaredRoutes
    .map(r => ({
      kind: 'route' as const,
      opKey: r.opKey,
      method: r.method,
      pathTemplate: r.pathTemplate,
      declaredAt: at(r.sourceFile, r.line),
      handlerAt: r.handler ? at(r.handler.file, r.handler.line) : null,
      params: r.paramSlots,
    }))
    .sort(byOperation)
  const repeated = routes.filter((r, i) => i > 0 && byOperation(routes[i - 1]!, r) >= 0).length
  post(SORTED_UNIQUE, repeated === 0, { routes: routes.length, repeated })
  const perSpec = new Map<string, number>()
  for (const r of input.declaredRoutes)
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

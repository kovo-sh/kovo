/**
 * Stage-1 `$0` structural index (C56 W0 M11a): ONE deterministic JSONL doc on the run-shared plane
 * (`/kovo-shared/structural-index.jsonl`) that a white-box audit / verify worker slices with `jq` / `rg` before reading
 * any source. It is a pure projection of the ONE surface walk (`buildSurfaceTopology`: the repo topology file list plus
 * the declared OpenAPI / Swagger operations read from it) — never a second walk, never a framework-specific extractor:
 *
 *   {kind:'route',  opKey, method, pathTemplate, declaredAt, handlerAt, params}  one row per declared operation;
 *   {kind:'spec',   path, operations}                                              one row per declaring spec document;
 *   {kind:'schema', path, format}                                                  one row per schema-language document.
 *
 * `handlerAt` is the declared handler location when the declaring source names one (`null` otherwise: resolving a
 * handler is the agent's navigation, not a host heuristic). `format` is the file extension of a schema / IDL language
 * document (format identity only, never a semantic classification). Rows are sorted (kind, then key), so the same repo
 * always yields byte-identical output. Bounded by the walk's registered ceilings (`DEFAULT_ROUTE_IR_BUDGET` files,
 * `DECLARED_SPEC_ROUTE_IR_BUDGET` records): this module adds no ceiling of its own and drops nothing.
 */
import { extname, join } from 'node:path'
import { SHARED_FILE_MODE, writeFileAtomic } from '../core/scratch/shared-plane-files.ts'
import type { RouteGuardIRRecord, RouteIRParamSlot } from './route-ir/types.ts'

/** The structural index doc name on the run-shared plane (`/kovo-shared/structural-index.jsonl`). */
export const STRUCTURAL_INDEX_DOC = 'structural-index.jsonl'

/** Schema / IDL document formats (file-format identity by extension, never a name or vocabulary match). */
const SCHEMA_FORMAT_EXTS: Readonly<Record<string, true>> = {
  '.graphql': true,
  '.graphqls': true,
  '.gql': true,
  '.proto': true,
  '.thrift': true,
  '.avsc': true,
  '.xsd': true,
  '.sql': true,
  '.prisma': true,
}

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

export interface StructuralSchemaRow {
  readonly kind: 'schema'
  readonly path: string
  readonly format: string
}

export type StructuralIndexRow = StructuralRouteRow | StructuralSpecRow | StructuralSchemaRow

export interface Stage1StructuralIndex {
  readonly rows: readonly StructuralIndexRow[]
  readonly routes: number
  readonly specs: number
  readonly schemas: number
}

/** What the index projects: the ONE walk's admitted file list and its declared-spec operations. */
export interface Stage1StructuralIndexInput {
  readonly repoFiles: readonly string[]
  readonly declaredRoutes: readonly RouteGuardIRRecord[]
}

const at = (file: string, line: number): string => `${file}:${line}`
const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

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
    .sort((a, b) => byString(a.opKey, b.opKey) || byString(a.declaredAt, b.declaredAt))
  const perSpec = new Map<string, number>()
  for (const r of input.declaredRoutes)
    perSpec.set(r.sourceFile, (perSpec.get(r.sourceFile) ?? 0) + 1)
  const specs: StructuralSpecRow[] = [...perSpec]
    .sort(([a], [b]) => byString(a, b))
    .map(([path, operations]) => ({ kind: 'spec', path, operations }))
  const schemas: StructuralSchemaRow[] = input.repoFiles
    .filter(Boolean)
    .map(path => ({ kind: 'schema' as const, path, format: extname(path).toLowerCase() }))
    .filter(r => Object.hasOwn(SCHEMA_FORMAT_EXTS, r.format))
    .sort((a, b) => byString(a.path, b.path))
  return {
    rows: [...routes, ...specs, ...schemas],
    routes: routes.length,
    specs: specs.length,
    schemas: schemas.length,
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
  bump('surface.structural_index.schemas', index.schemas)
}

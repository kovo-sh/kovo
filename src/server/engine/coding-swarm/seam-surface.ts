/**
 * Live execution seam `/surface/` binding (C44-W0-02): the ONE runtime `surface` port of the production `Execution` /
 * `runCell` spine.
 *
 *   - topology: a white-box run builds the `$0` universal repo topology digest once at bind time
 *     (`buildSurfaceTopology`: ONE repo walk, `discovery/surface-topology.ts`; an unreadable repo root fails fast) and
 *     reads the repo's declared OpenAPI / Swagger documents from that walk's file list (never a second walk), then
 *     records its `surface.repo_topology.*` / `surface.openapi_routes.*` telemetry;
 *   - seed: when the seam sandbox prepares the run-shared plane (`seam-workspace.ts`, mounted read-only at
 *     `/kovo-shared` in every workspace) `seedSharedPlane` writes `repo-files.txt` + `repo-tree.md` +
 *     `openapi-routes.jsonl` into it (`writeSurfaceTopologyDocs`, the SAME writer the app projector uses), so the
 *     docs ride the ONE host-written plane beside the wire index and page bundles; it also starts the fail-open
 *     `code-graph.sqlite` + `code-graph.md` build (`code-graph-plane.ts`) over the same repo root. Declared-spec
 *     routes are advisory leads: the surface ledger lists them as `declared_spec` operations, unsent until a request
 *     reaches one. The repo's GraphQL root fields go to `graphql-operations.jsonl` (`declared-graphql-surface.ts`): a schema
 *     names no URL, so they join the ledger once the wire shows the path that serves them. Black-box runs have no repo,
 *     so nothing is written; `read().repoTree` serves the same
 *     digest to the Coordinator opening;
 *   - read: the live wire templates (the seam vault port: captured catalog + session routes) and the live role-denial
 *     ledger pairs (query-stripped paths), the same two inputs the app projector writes. Each template
 *     carries its host `provenance` (the seam vault mixes captured, declared and placeholder rows; `sources: []`);
 *   - seed manifest: a run that carries a lab seed manifest publishes its canary-free projection to
 *     `seed-manifest.json` on the plane (`publishSeedManifest`, black- and white-box; a canary leak throws before any
 *     write). Disk only: `read()` and every session opening are byte-identical with or without it;
 *   - personas: EVERY run (persona-file and lab-seeded, black- and white-box) publishes `personas.json` on the plane
 *     (`publishPlanePersonas`): the same `sandboxPersonaViews` projection `kovo.personas` returns, so an operator's
 *     sanitized `roleLabel` (`personaLabelOf`) reaches the agent as `label`. Disk + sandbox only, never a prompt.
 *
 * The plane's lifetime (allocation, run-scratch residency, cleanup) is owned by the seam sandbox, not this binding.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import type { KovoScanRuntime, RuntimeSurfaceSnapshot } from '../../core/ports/kovo-scan-runtime.ts'
import {
  appendLineShared,
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import {
  bumpRepoTopology,
  REPO_TOPOLOGY_DOCS,
  writeRepoTopologyDocs,
} from '../../discovery/repo-topology.ts'
import {
  stageExternalReport,
  type ExternalReportIntake,
} from '../../discovery/external-report-intake.ts'
import { buildSurfaceTopology, type SurfaceTopology } from '../../discovery/surface-topology.ts'
import { declaredTemplateOf } from '../../discovery/declared-spec-operation.ts'
import {
  placeDeclaredRoute,
  type PlacedDeclaredRoute,
} from '../../discovery/graph/world-graph-openapi.ts'
import { multiplexSuffixOf, unionInputs } from '../../discovery/route-ir/declared-spec-routes.ts'
import type { RouteGuardIRRecord } from '../../discovery/route-ir/types.ts'
import { PLAIN_STEP, type Turn0Timeline } from '../../observability/turn0-timeline.ts'
import type { LiveRoleDenialPair } from '../live-role-denial-ledger.ts'
import { redact } from '../../redact.ts'
import { RUN_SHARED_SDK_DIRNAME } from '../../runtime/sandbox/worker-backend-mounts.ts'
import { renderRunKovoSdkDts } from '../../verify/coding-prove/kovo-sdk-dts.ts'
import {
  sandboxPersonaViews,
  type CodingProvePersonaInfo,
} from '../../verify/coding-prove/prove-host-core.ts'
import type { ExploreRoundCustody } from '../../verify/coding-prove/prove-fork-universe.ts'
import { countHostMarkers, publishSeedManifest, type SeedManifest } from './shared-plane-surface.ts'
import { resolveCodeGraphStageWaitMs } from '../../core/budgets/run-safety-budgets-code-graph.ts'
import { stageCodeGraph } from './code-graph-plane.ts'
import { declaredGraphqlRowsOf, writeDeclaredGraphqlDoc } from './declared-graphql-surface.ts'
import { KOVO_SDK_DTS_FILE } from './kovo-run-render.ts'
import { OPENAPI_ROUTES_DOC, SEED_MANIFEST_FILE } from './shared-plane-readme.ts'

export { OPENAPI_ROUTES_DOC } from './shared-plane-readme.ts'
/** Every doc `writeSurfaceTopologyDocs` writes. */
export const SURFACE_TOPOLOGY_DOCS: readonly string[] = [...REPO_TOPOLOGY_DOCS, OPENAPI_ROUTES_DOC]

/** One `openapi-routes.jsonl` row (advisory location + declared shape). */
export interface OpenapiRouteRow {
  readonly opKey: string
  readonly method: string
  /** Template as declared, `?dispatch` / `#fragment` of a multiplexed key included. */
  readonly pathTemplate: string
  readonly sourceFile: string
  readonly line: number
  readonly security: RouteGuardIRRecord['security']
  readonly paramSlots: RouteGuardIRRecord['paramSlots']
  readonly paramRead: RouteGuardIRRecord['paramRead']
}

/** `sourceFile` directory of a row read from a spec stored on the project (a served spec names its exchange body). */
export const PROJECT_SPEC_SOURCE_DIR = 'project-spec/'

/**
 * The ONE `openapi-routes.jsonl` row of a declared-spec route-IR record on one server it is placed on (repo walk, served
 * and project specs): a bare path on `target`, an origin-qualified one elsewhere.
 */
export function openapiRouteRow(
  r: RouteGuardIRRecord,
  route: PlacedDeclaredRoute,
  target: string,
): OpenapiRouteRow {
  const transport = declaredTemplateOf({ kind: 'openapi', route }, target)
  const pathTemplate = `${transport}${multiplexSuffixOf(r.multiplex)}`
  return {
    opKey: `http:${r.method} ${pathTemplate}`,
    method: r.method,
    pathTemplate,
    sourceFile: r.sourceFile,
    line: r.line,
    security: r.security,
    paramSlots: r.paramSlots,
    paramRead: r.paramRead,
  }
}

/** The run's origins, the target first: where a repo spec's declared servers may attach. */
export type SurfaceOrigins = readonly [target: string, ...others: string[]]

/**
 * One row per operation and location. Placing `/items` and `/v2/items` on servers `/v1` and `/v2` spells `/v2/items`
 * twice, on one line when the document is minified: the first declaration stands, with the other's parameters added.
 */
function distinctDeclaredRoutes(routes: readonly OpenapiRouteRow[]): OpenapiRouteRow[] {
  const byLocation = new Map<string, OpenapiRouteRow>()
  for (const route of routes) {
    const key = `${route.opKey}@${route.sourceFile}:${route.line}`
    const held = byLocation.get(key)
    byLocation.set(key, held ? { ...held, ...unionInputs(held, route) } : route)
  }
  return [...byLocation.values()]
}

/**
 * The repo specs' rows, one per in-scope server that deploys the operation (`placeDeclaredRoute`). An operation whose
 * servers name no host may be deployed on any of the run's origins, so it is a row on each; beside a server that does name
 * one, a relative server is the target's. `openapi-routes.jsonl` lists exactly these.
 */
export function repoSpecRows(
  records: readonly RouteGuardIRRecord[],
  origins: SurfaceOrigins,
): OpenapiRouteRow[] {
  const [target] = origins
  const inScope = new Set(origins.map(o => o.toLowerCase()))
  return distinctDeclaredRoutes(
    records.flatMap(r =>
      placeDeclaredRoute(r, r.mounts.some(m => m.kind === 'absolute') ? [target] : origins, o =>
        inScope.has(o.toLowerCase()),
      ).routes.map(route => openapiRouteRow(r, route, target)),
    ),
  )
}

/**
 * The ONE surface topology doc writer (`SURFACE_TOPOLOGY_DOCS` into `outDir`, atomic at `SHARED_FILE_MODE`; any write
 * failure throws). `repoRows` are the walk's `repoSpecRows`; `projectRow` lets the app projector redact persona secrets out of each route row.
 */
export function writeSurfaceTopologyDocs(
  t: SurfaceTopology,
  repoRows: readonly OpenapiRouteRow[],
  outDir: string,
  projectRow: (row: OpenapiRouteRow) => unknown,
): void {
  writeRepoTopologyDocs(t.digest, outDir)
  const rows = repoRows.map(r => `${JSON.stringify(projectRow(r))}\n`)
  writeFileAtomic(join(outDir, OPENAPI_ROUTES_DOC), rows.join(''), SHARED_FILE_MODE)
}

/**
 * The plane's published `openapi-routes.jsonl` rows (`[]` when the run plane holds none: a black-box run or a spec-less
 * repo before any served spec was folded). A host-written row that fails to parse throws (never silently skipped).
 */
export function planeOpenapiRoutesOf(planeHostDir: string): OpenapiRouteRow[] {
  let text: string
  try {
    text = readFileSync(join(planeHostDir, OPENAPI_ROUTES_DOC), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  return text
    .split('\n')
    .filter(line => line !== '')
    .map(line => JSON.parse(line) as OpenapiRouteRow)
}

/** Secret-free surface walk telemetry (topology + advisory declared-spec routes). */
export function bumpSurfaceTopology(
  bump: (name: string, delta?: number) => void,
  t: SurfaceTopology,
): void {
  bumpRepoTopology(bump, t.digest.telemetry)
  bump('surface.openapi_routes.records', t.openapiRoutes.records.length)
  const dropped = t.openapiRoutes.truncated.reduce((n, x) => n + x.dropped, 0)
  if (dropped > 0) bump('surface.openapi_routes.truncated', dropped)
  const { parseFailures, unresolvedPathRefs, incompleteBodies, serverMountGaps } =
    t.openapiRoutes.diagnostics
  if (parseFailures > 0) bump('surface.openapi_routes.parse_failures', parseFailures)
  if (unresolvedPathRefs > 0)
    bump('surface.openapi_routes.unresolved_path_refs', unresolvedPathRefs)
  if (incompleteBodies > 0) bump('surface.openapi_routes.incomplete_bodies', incompleteBodies)
  for (const gap of serverMountGaps) bump(`surface.openapi_routes.server_mount_gap.${gap}`)
  // Why an empty declared-spec walk is empty (counts-only): no spec-kind file vs non-spec JSON/YAML vs ceiling drops.
  const { eligibleFiles, ineligibleFiles, emptyReason } = t.openapiRoutes.coverage
  bump('surface.openapi_routes.eligible_files', eligibleFiles)
  bump('surface.openapi_routes.ineligible_files', ineligibleFiles)
  if (emptyReason !== null) bump(`surface.openapi_routes.empty.${emptyReason}`)
}

/** Counts-only outcome of reading the repo's GraphQL schema documents. */
function bumpDeclaredGraphql(
  bump: (name: string, delta?: number) => void,
  g: ReturnType<typeof declaredGraphqlRowsOf>,
): void {
  bump('surface.graphql_sdl.operations', g.rows.length)
  if (g.unread > 0) bump('surface.graphql_sdl.unread_documents', g.unread)
  if (g.withheldDocuments > 0) bump('surface.graphql_sdl.withheld_documents', g.withheldDocuments)
}

export interface SeamSurfaceDeps {
  /** Unread since the plane stopped waiting for the code graph; kept so existing callers still compile. */
  readonly runtime: HostRuntime
  /** White-box repository root; `null` => black-box (no topology, nothing seeded). */
  readonly repoRoot: string | null
  readonly origins: SurfaceOrigins
  readonly listTemplates: KovoScanRuntime['vault']['listTemplates']
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
  /** The run's stamped operator `--report` intake (`null` = none): staged onto the plane for black- and white-box. */
  readonly externalReport: ExternalReportIntake | null
  /** The run's lab seed manifest (host-side shape; absent / `null` = the run was not lab-seeded). */
  readonly seedManifest?: SeedManifest | null
  /** Stored OpenAPI references (`projectSpecOpenapiRowsOf`) + Phase-0 served specs (`phase0ServedSpecsOf`). */
  readonly runtimeSpecRows: readonly OpenapiRouteRow[]
  readonly timeline: Turn0Timeline
}

export interface SeamSurfaceBinding {
  readonly port: KovoScanRuntime['surface']
  /**
   * Write the topology docs (white-box only), the stamped external report and the seed manifest (any mode) into the
   * run-shared plane's host dir; write failures and seed-manifest refusals throw. White-box: also starts the code-graph
   * build and never waits for it: sessions open on its `pending` status line, and a later sub-worker's opening carries
   * the published summary. Never rejects for the graph.
   */
  seedSharedPlane(sharedDir: string, signal: AbortSignal): Promise<void>
  /** Teardown: abort every code-graph build still running (parser threads terminated), then join them (never rejects). */
  drainCodeGraph(): Promise<void>
}

/** The run's one repo walk, recorded as the scan for declared API specs. */
const scanDeclaredSpecs = (repoRoot: string, timeline: Turn0Timeline): SurfaceTopology =>
  timeline.surface.trace({
    ...PLAIN_STEP,
    atom: { kind: 'api_specs_scanned' },
    run: () => buildSurfaceTopology(repoRoot, null),
    succeeded: ({ openapiRoutes }) => ({
      kind: 'api_specs_scanned',
      specPaths: [...new Set(openapiRoutes.records.map(r => r.sourceFile))],
    }),
  })

const recordNoCodeGraph = (timeline: Turn0Timeline): void =>
  timeline.codeGraph.trace({
    ...PLAIN_STEP,
    atom: { kind: 'code_graph_not_run' },
    run: () => undefined,
    succeeded: () => ({ kind: 'code_graph_not_run', reason: 'no_repository' }),
  })

export function createSeamSurface(deps: SeamSurfaceDeps): SeamSurfaceBinding {
  const { repoRoot, timeline } = deps
  const topology = repoRoot === null ? null : scanDeclaredSpecs(repoRoot, timeline)
  if (repoRoot === null) recordNoCodeGraph(timeline)
  const repoRows = topology && repoSpecRows(topology.openapiRoutes.records, deps.origins)
  const graphql =
    topology === null || repoRoot === null ? null : declaredGraphqlRowsOf(repoRoot, topology)
  if (graphql !== null) bumpDeclaredGraphql(deps.bump, graphql)
  if (topology !== null) bumpSurfaceTopology(deps.bump, topology)
  const read = (): RuntimeSurfaceSnapshot => ({
    templates: deps.listTemplates().map(t => ({ ...t, sources: [] })),
    roleDenials: deps.rolePairs().map(p => ({
      method: p.method,
      path: p.pathAndQuery.split(/[?#]/, 1)[0] ?? '',
      allowedPersona: p.ownerCredKey,
      deniedPersona: p.memberCredKey,
      deniedStatus: p.memberStatus,
    })),
    repoTree: topology?.digest.repoTree ?? null,
  })
  const builds = new Set<Promise<void>>() // in-flight code-graph builds (run-scoped; emptied as each settles)
  const closing = new AbortController() // aborted by `drainCodeGraph`: a graph nobody will query is not worth a wait
  return {
    port: { read },
    async seedSharedPlane(sharedDir) {
      if (deps.externalReport !== null) {
        const report = deps.externalReport
        timeline.workspace.trace({
          ...PLAIN_STEP,
          atom: { kind: 'operator_report_staged' },
          run: () => stageExternalReport(report, sharedDir),
          succeeded: () => ({
            kind: 'operator_report_staged',
            files: timeline.files(sharedDir, [report.sharedDoc]),
          }),
        })
        deps.bump('surface.external_report.staged')
      }
      if (deps.seedManifest) {
        const manifest = deps.seedManifest
        timeline.workspace.trace({
          ...PLAIN_STEP,
          atom: { kind: 'seed_manifest_published' },
          run: () => publishSeedManifest(sharedDir, manifest),
          succeeded: () => ({
            kind: 'seed_manifest_published',
            files: timeline.files(sharedDir, [SEED_MANIFEST_FILE]),
          }),
        })
        deps.bump('seam.shared_plane.seed_manifest_published')
      }
      if (topology !== null && repoRows !== null)
        timeline.surface.trace({
          ...PLAIN_STEP,
          atom: { kind: 'repo_tree_and_routes_written' },
          run: () => writeSurfaceTopologyDocs(topology, repoRows, sharedDir, row => row),
          succeeded: () => ({
            kind: 'repo_tree_and_routes_written',
            files: timeline.files(sharedDir, SURFACE_TOPOLOGY_DOCS),
          }),
        })
      if (graphql !== null && graphql.rows.length > 0)
        writeDeclaredGraphqlDoc(graphql.rows, sharedDir)
      // black- and white-box, before turn 1
      timeline.surface.trace({
        ...PLAIN_STEP,
        atom: { kind: 'spec_routes_added' },
        run: () => seedRuntimeSpecRows(sharedDir, deps.runtimeSpecRows, deps.bump),
        succeeded: added => {
          const fromProject = added.filter(r => r.sourceFile.startsWith(PROJECT_SPEC_SOURCE_DIR))
          return {
            kind: 'spec_routes_added',
            projectSpecRouteCount: fromProject.length,
            servedSpecRouteCount: added.length - fromProject.length,
          }
        },
      })
      if (repoRoot === null) return
      deps.bump('surface.mounted')
      // `stageCodeGraph` never rejects (a failed build is counted, fail-open); the set tracks it for the teardown join.
      const build = stageCodeGraph(repoRoot, sharedDir, deps.bump, closing.signal, timeline)
      builds.add(build)
      void build.finally(() => builds.delete(build))
    },
    async drainCodeGraph() {
      closing.abort(new Error('the run surface is closing'))
      await Promise.all([...builds])
    },
  }
}

/**
 * Whether `openapi-routes.jsonl`, whose operations `held` names, needs a row more for the operation `key`: its first one,
 * and the first that was read in part, which a row read whole does not say.
 */
export function takeSpecRow(
  held: Set<string>,
  key: string,
  { paramRead }: { readonly paramRead?: OpenapiRouteRow['paramRead'] },
): boolean {
  const said = paramRead === 'partial' ? `partial ${key}` : key
  if (held.has(said)) return false
  held.add(key).add(said)
  return true
}

/** The `rows` that `held` does not carry yet (`takeSpecRow`; the held rows win). */
function unheldRows(
  held: readonly OpenapiRouteRow[],
  rows: readonly OpenapiRouteRow[],
): OpenapiRouteRow[] {
  const keys = new Set<string>()
  for (const r of held) takeSpecRow(keys, r.opKey, r)
  return rows.filter(r => takeSpecRow(keys, r.opKey, r))
}

/**
 * Append the project-spec and Phase-0 served-spec rows whose `opKey` the plane's `openapi-routes.jsonl` does not hold yet (the repo
 * walk's rows win), so the Root's turn 1 and `seedDeclaredRoutes` already see the project-declared operations.
 * Returns the appended rows.
 */
function seedRuntimeSpecRows(
  sharedDir: string,
  rows: readonly OpenapiRouteRow[],
  bump: (name: string, delta?: number) => void,
): readonly OpenapiRouteRow[] {
  if (rows.length === 0) return []
  const fresh = unheldRows(planeOpenapiRoutesOf(sharedDir), rows)
  bump('surface.openapi_routes.runtime_spec_rows', fresh.length)
  if (fresh.length === 0) return fresh
  mkdirShared(sharedDir)
  appendLineShared(
    join(sharedDir, OPENAPI_ROUTES_DOC),
    fresh.map(r => JSON.stringify(r)).join('\n'),
  )
  return fresh
}

type CodeGraphStageWait = 'settled' | 'timeout' | 'aborted'

/**
 * Wait for `build` unless `signal` aborts or the registered stage-wait ceiling passes first; the two fail-open
 * outcomes are counted (`surface.code_graph.stage_wait_{timeout,aborted}`). The timer and the abort listener are
 * released on every outcome, so nothing outlives the wait.
 */
export async function awaitCodeGraphStage(
  runtime: HostRuntime,
  build: Promise<void>,
  signal: AbortSignal,
  bump: (name: string, delta?: number) => void,
): Promise<void> {
  if (signal.aborted) {
    bump('surface.code_graph.stage_wait_aborted')
    return
  }
  let timer: HostTimer | undefined
  let onAbort: () => void = () => {}
  const outcome = await Promise.race<CodeGraphStageWait>([
    build.then(() => 'settled' as const),
    new Promise(resolve => {
      timer = runtime.schedule(resolveCodeGraphStageWaitMs(), () => resolve('timeout'), 'ref')
    }),
    new Promise(resolve => {
      onAbort = () => resolve('aborted')
      signal.addEventListener('abort', onAbort, { once: true })
    }),
  ])
  timer?.dispose()
  signal.removeEventListener('abort', onAbort)
  if (outcome !== 'settled') bump(`surface.code_graph.stage_wait_${outcome}`)
}

/** Plane file holding the run's persona views (`/kovo-shared/personas.json`, the `kovo.personas` projection). */
export const PLANE_PERSONAS_FILE = 'personas.json'

const HOST_MARKER_PREFIX = 'kovo_'
const MARKER_RUN_CHAR = /[A-Za-z0-9_-]/

/** Replace every `[A-Za-z0-9_-]` run holding a host canary marker (`countHostMarkers`) with `[redacted]`. */
function redactHostMarkers(text: string): string {
  let out = ''
  let cursor = 0
  for (let at = text.indexOf(HOST_MARKER_PREFIX); at !== -1;) {
    let end = at
    while (end < text.length && MARKER_RUN_CHAR.test(text.charAt(end))) end += 1
    if (countHostMarkers(text.slice(at, end)) > 0) {
      out += `${text.slice(cursor, at)}[redacted]`
      cursor = end
    }
    at = text.indexOf(HOST_MARKER_PREFIX, Math.max(at + 1, cursor))
  }
  return `${out}${text.slice(cursor)}`
}

/**
 * The agent-visible form of an operator `roleLabel`: host canary markers, the persona's own current / historical
 * credential values (exact match) and credential shapes (bearer, JWT, cookie / token key-values; `redact`) are
 * redacted. Fail closed: a label still holding a marker after the scrub is withheld (`null`), as is an empty one.
 */
export function personaLabelOf(
  roleLabel: string | null | undefined,
  personaSecrets: readonly (string | null | undefined)[],
): string | null {
  const raw = roleLabel?.trim() ?? ''
  if (raw.length === 0) return null
  const secrets = personaSecrets
    .filter((v): v is string => typeof v === 'string' && v.length > 0)
    .map(value => ({ value, placeholder: '[redacted]' }))
  const label = redact(redactHostMarkers(raw), secrets).trim()
  return label.length === 0 || countHostMarkers(label) > 0 ? null : label
}

/**
 * Atomically publish `<sharedDir>/personas.json` (`{ personas: SandboxPersonaView[] }`, the whole-roster projection
 * `kovo.personas` scopes per round). `exploreSendable` follows the run's explore custody (`exploreSendsAs`): every
 * persona where explore rounds run on their own lab fork, else the recon lane alone.
 * The same ids bind `<sharedDir>/kovo-sdk/kovo.d.ts` (`KovoPersonaId` = this run's roster), the one place per-run persona
 * literals live: the prompt and the slim index never carry them.
 * Fails closed BEFORE any write when the serialized body still holds a host canary marker.
 */
export function publishPlanePersonas(
  sharedDir: string,
  personas: readonly CodingProvePersonaInfo[],
  custody: ExploreRoundCustody['custody'],
): { readonly hostPath: string; readonly personas: number } {
  const views = sandboxPersonaViews(personas, custody)
  const body = `${JSON.stringify({ personas: views }, null, 2)}\n`
  const markers = countHostMarkers(body)
  if (markers > 0)
    throw new Error(
      `${PLANE_PERSONAS_FILE}: ${markers} host canary marker(s) in the persona views; nothing published`,
    )
  mkdirShared(sharedDir)
  const hostPath = join(sharedDir, PLANE_PERSONAS_FILE)
  writeFileAtomic(hostPath, body, SHARED_FILE_MODE)
  const sdkDir = join(sharedDir, RUN_SHARED_SDK_DIRNAME)
  mkdirShared(sdkDir)
  const dts = renderRunKovoSdkDts(personas.map(p => p.id))
  writeFileAtomic(join(sdkDir, KOVO_SDK_DTS_FILE), dts, SHARED_FILE_MODE)
  return { hostPath, personas: views.length }
}

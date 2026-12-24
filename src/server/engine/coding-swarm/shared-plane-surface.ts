/**
 * Run-shared plane surface facts of the production coding swarm (C44 cutover): the ONE place the swarm's raw surface
 * lives for every session, black-box and white-box alike (`/kovo-shared`, read-only in every workspace; host-only
 * `<scratch>/shared` without one — `run-artifacts.ts`).
 *
 *   - `observed-surface.jsonl`: the raw observed runtime surface (captured wire templates, projected `/surface/`
 *     templates, live role denials) plus `declared` templates no exchange attests (never `wire`; placeholders are
 *     left out), one JSON object per line, published atomically by every session opening (the
 *     Coordinator and each worker publish the same host facts; the newest snapshot wins, never a merge);
 *   - `wire-index.jsonl` + `bundles/`: appended / archived live by every worker's `kovo.browser` /
 *     `kovo.fetchPageBundles` rounds (`har-scratch-sink.ts`, `prove-shared-plane.ts`); this module only counts frames;
 *   - `repo-tree.md` (+ `repo-files.txt` when the live seam seeded it): the `$0` repo topology digest
 *     (`discovery/repo-topology.ts`) the surface port serves; published when absent or stale;
 *   - `shared-facts.jsonl`: the durable mirror of every `kovo-board fact` (`SharedFactMirror`): one `{seq, workerId,
 *     text}` line per board fact (already exact-deduplicated and entry-bounded by the board), full `redact()` applied
 *     to the text before the write so no secret shape reaches durable disk;
 *   - `seed-manifest.json`: the canary-free projection of a lab run's seed recipe (`publishSeedManifest`), disk-only:
 *     its presence never changes a session opening (`renderSharedPlaneFacts` leaves it out of the entry listing).
 *
 * Inline renders are bounded by physical byte shares only (head-first, omissions counted and pointed at the full doc).
 */
import { readFile } from 'node:fs/promises'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  detectOperationProtocol,
  extractApiNamespace,
  type OperationProtocol,
} from '../../core/coverage/obligation-priority.ts'
import type {
  KovoScanRuntime,
  RuntimeSurfaceRoleDenial,
  RuntimeSurfaceTemplate,
  RuntimeWireTemplate,
} from '../../core/ports/kovo-scan-runtime.ts'
import { REPO_FILES_DOC, REPO_TREE_DOC, topDirectoryRows } from '../../discovery/repo-topology.ts'
import {
  appendLineShared,
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import type { PersonaAuthKind, PersonaPrivilege } from '../../../domain.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { HOST_MARKER_RE } from '../../verify/coding-prove/support/host-persona-directory.ts'
import { assertNever } from './seam-contracts.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { readCodeGraphSummary } from './code-graph-plane.ts'
import {
  bootMountPrefixesOf,
  routeShapeKeyOf,
  type MountPrefixEvidence,
} from './route-mount-prefix.ts'
import {
  APP_PRELUDE_FILE,
  CODE_GRAPH_HEADS_FILE,
  CODE_GRAPH_SUMMARY_FILE,
  isInFlightPlaneEntry,
  OPENAPI_ROUTES_DOC,
  SEED_MANIFEST_FILE,
  SHARED_FACTS_FILE,
  SHARED_PLANE_README_FILE,
} from './shared-plane-readme.ts'
import type { SwarmSharedFact } from './swarm-board.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'

/** Plane file holding the raw observed runtime surface. */
export const OBSERVED_SURFACE_FILE = 'observed-surface.jsonl'

type Captured<T extends RuntimeWireTemplate> = T & { readonly provenance: 'captured' }

const isCaptured = <T extends RuntimeWireTemplate>(t: T): t is Captured<T> =>
  t.provenance === 'captured'

/** One observed-surface arm: the host fact a line came from (`record.source`) and its detected wire protocol. */
interface ObservedSurfaceArm<Source extends string, Fact> {
  readonly protocol: OperationProtocol
  readonly record: { readonly source: Source } & Fact
}

/**
 * One raw observed-surface line (`/kovo-shared/observed-surface.jsonl`): a closed 4-arm union discriminated by
 * `record.source` — a captured wire template, a captured projected `/surface/` template, a declared template no exchange
 * attests, or a live role denial. A `declared` template can never ride a `wire` / `surface` arm (compile error).
 */
export type ObservedSurfaceLine =
  | ObservedSurfaceArm<'wire', Captured<RuntimeWireTemplate>>
  | ObservedSurfaceArm<'surface', Captured<RuntimeSurfaceTemplate>>
  | ObservedSurfaceArm<'declared', RuntimeWireTemplate & { readonly provenance: 'declared' }>
  | ObservedSurfaceArm<'role_denial', RuntimeSurfaceRoleDenial>

/** Attach the detected protocol to one observed record (templates carry an opId; denials only a concrete path). */
function observedLine(record: ObservedSurfaceLine['record']): ObservedSurfaceLine {
  switch (record.source) {
    case 'wire':
      return { protocol: detectOperationProtocol(record.pathTemplate, record.opId), record }
    case 'surface':
      return { protocol: detectOperationProtocol(record.pathTemplate, record.opId), record }
    case 'declared':
      return { protocol: detectOperationProtocol(record.pathTemplate, record.opId), record }
    case 'role_denial':
      return { protocol: detectOperationProtocol(record.path), record }
    default:
      return assertNever(record, 'ObservedSurfaceLine.record')
  }
}

/** The vault line of one host-held template: `wire` iff captured, `declared`, or none for a host placeholder. */
function templateLinesOf(t: RuntimeWireTemplate): ObservedSurfaceLine[] {
  const { provenance } = t
  switch (provenance) {
    case 'captured':
      return [observedLine({ source: 'wire', ...t, provenance })]
    case 'declared':
      return [observedLine({ source: 'declared', ...t, provenance })]
    case 'placeholder':
      return []
    default:
      return assertNever(provenance, 'RuntimeWireTemplate.provenance')
  }
}

/** Raw surface lines: captured wire templates, declared templates, captured `/surface/` templates, role denials. */
export function observedSurfaceLines(
  rt: Pick<KovoScanRuntime, 'vault' | 'surface'>,
): ObservedSurfaceLine[] {
  const snapshot = rt.surface.read()
  return [
    ...rt.vault.listTemplates().flatMap(templateLinesOf),
    ...(snapshot?.templates ?? [])
      .filter(isCaptured)
      .map(t => observedLine({ source: 'surface', ...t })),
    ...(snapshot?.roleDenials ?? []).map(d => observedLine({ source: 'role_denial', ...d })),
  ]
}

/** The model-visible path of a plane file. */
export function planePath(plane: RunSharedPlane, file: string): string {
  return join(plane.mountedAt, file)
}

/** Atomically publish the observed surface into the plane; returns its model-visible path. */
export function publishObservedSurface(
  plane: RunSharedPlane,
  lines: readonly ObservedSurfaceLine[],
): string {
  mkdirShared(plane.hostDir)
  const body = lines.map(l => `${JSON.stringify({ protocol: l.protocol, ...l.record })}\n`).join('')
  writeFileAtomic(join(plane.hostDir, OBSERVED_SURFACE_FILE), body, SHARED_FILE_MODE)
  return planePath(plane, OBSERVED_SURFACE_FILE)
}

/** Publish the walk's repo topology digest onto the plane when absent or stale; returns its shown path. */
export function publishRepoTree(plane: RunSharedPlane, repoTree: string): string {
  const host = join(plane.hostDir, REPO_TREE_DOC)
  if (!existsSync(host) || readFileSync(host, 'utf8') !== repoTree) {
    mkdirShared(plane.hostDir)
    writeFileAtomic(host, repoTree, SHARED_FILE_MODE)
  }
  return planePath(plane, REPO_TREE_DOC)
}

/** One section's measured bytes: its fixed `overhead` (title, hint, omission marker) and its whole `body`. */
export interface SectionBytes {
  readonly overhead: number
  readonly body: number
}

const sum = (ns: readonly number[]): number => ns.reduce((a, n) => a + n, 0)

/**
 * Split `budget` bytes across sections by their measured bytes. Sections that fit together each get their whole need;
 * otherwise every non-empty section keeps its overhead and the rest of the budget is shared in proportion to body
 * bytes (when even the overheads overflow, whole needs share proportionally). An empty section takes no share.
 */
export function proportionalByteShares(
  budget: number,
  sections: readonly SectionBytes[],
): number[] {
  const needs = sections.map(s => (s.body === 0 ? 0 : s.overhead + s.body))
  const total = sum(needs)
  if (total <= budget) return needs
  const overhead = sum(sections.map(s => (s.body === 0 ? 0 : s.overhead)))
  if (overhead >= budget) return needs.map(n => Math.floor((budget * n) / total))
  const bodies = sum(sections.map(s => s.body))
  return sections.map(s =>
    s.body === 0 ? 0 : s.overhead + Math.floor(((budget - overhead) * s.body) / bodies),
  )
}

/** Non-empty lines of a plane doc; `null` when the doc is not on the plane (never a silent `0`). */
function planeDocLines(planeHostDir: string, doc: string): string[] | null {
  const host = join(planeHostDir, doc)
  if (!existsSync(host)) return null
  return readFileSync(host, 'utf8')
    .split('\n')
    .filter(l => l.trim() !== '')
}

/**
 * `declared_routes=<n>`: the distinct declared `METHOD /shape` operations (`routeShapeKeyOf`) of the plane's `openapi-routes.jsonl`, the ONE doc
 * holding repo-walked, project-spec and runtime-served OpenAPI rows (black- and white-box alike). No row at all names
 * that no spec declared a route.
 */
function declaredRoutesFact(planeHostDir: string, whitebox: boolean): string {
  const ops = (planeDocLines(planeHostDir, OPENAPI_ROUTES_DOC) ?? []).map(l => {
    const { method, pathTemplate } = JSON.parse(l) as { method: string; pathTemplate: string }
    return routeShapeKeyOf(`${method.toUpperCase()} ${pathTemplate}`)
  })
  const count = new Set(ops).size
  if (count > 0) return `declared_routes=${count} (${OPENAPI_ROUTES_DOC})`
  return whitebox
    ? 'declared_routes=0 (no static spec — map /repos entrypoints & sinks)'
    : 'declared_routes=0 (no declared or served spec at boot)'
}

/**
 * `Observed live base prefix(es): …`, whether or not a spec declared routes (a repo spec may omit the deployment mount):
 * the prefixes of the run's boot wire evidence and attested auth pathnames, the same inference the boot spec probe
 * walks (`bootMountPrefixesOf`); `''` when none, so a run without the fact pays zero prompt bytes.
 */
function observedLivePrefixesFact(i: RootOrientationCardInput): string {
  const prefixes = bootMountPrefixesOf(i.authPaths, i.bootEvidence)
  return prefixes.length === 0 ? '' : `Observed live base prefix(es): ${prefixes.join(', ')}`
}

/** One distinct observed route: its uppercase HTTP method and its path (template or denied path) with any `#opId`. */
interface ObservedRoute {
  readonly namespace: string
  readonly method: string
  readonly path: string
}

/**
 * The route one surface line names. A broker wire template, a projected `/surface/` template and a role denial spelling
 * the same method and path are ONE route (`observedRoutesOf` deduplicates); per-line provenance stays in the plane doc.
 */
function observedRouteOf(l: ObservedSurfaceLine): ObservedRoute {
  const r = l.record
  const method = r.method.toUpperCase()
  switch (r.source) {
    case 'wire':
    case 'surface':
    case 'declared':
      return {
        namespace: extractApiNamespace(r.pathTemplate, r.opId),
        method,
        path: r.opId === undefined ? r.pathTemplate : `${r.pathTemplate} #${r.opId}`,
      }
    case 'role_denial':
      return { namespace: extractApiNamespace(r.path, undefined), method, path: r.path }
    default:
      return assertNever(r, 'ObservedSurfaceLine.record')
  }
}

const observedRoutesOf = (observed: readonly ObservedSurfaceLine[]): ObservedRoute[] => [
  ...new Map(
    observed.map(observedRouteOf).map(r => [`${r.method} ${r.path}`, r] as const),
  ).values(),
]

/** `N declared route(s) no exchange attests: …` over the `declared` lines no observed route spells; `''` when none. */
function declaredOnlyFact(
  declared: readonly ObservedSurfaceLine[],
  observed: readonly ObservedRoute[],
): string {
  const seen = new Set(observed.map(r => `${r.method} ${r.path}`))
  const n = observedRoutesOf(declared).filter(r => !seen.has(`${r.method} ${r.path}`)).length
  return n === 0
    ? ''
    : `Declared, not observed on the wire: ${n} route(s) (source "declared" in ${OBSERVED_SURFACE_FILE})`
}

const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** `items` grouped by `keyOf`, groups and members in first-seen order. */
function groupBy<T>(items: readonly T[], keyOf: (item: T) => string): [string, T[]][] {
  const out = new Map<string, T[]>()
  for (const item of items) {
    const held = out.get(keyOf(item))
    if (held === undefined) out.set(keyOf(item), [item])
    else held.push(item)
  }
  return [...out]
}

/**
 * The distinct observed routes by canonical API namespace (`extractApiNamespace`: query / `#<opId>` stripped, object-id
 * first segments folded to `/`, multiplexed ops `#<protocol>`-marked), largest group first. Every namespace row
 * (`<ns> <routes>: GET×2 POST×1`) precedes every route row (`GET,POST <template>`), so a tight byte share drops route
 * detail before it drops a namespace.
 */
function observedNamespaceRows(routes: readonly ObservedRoute[]): string[] {
  const groups = groupBy(routes, r => r.namespace).sort(
    ([a, x], [b, y]) => y.length - x.length || byString(a, b),
  )
  const methodsOf = (rs: readonly ObservedRoute[]) =>
    groupBy(rs, r => r.method).sort(([a], [b]) => byString(a, b))
  return [
    ...groups.map(
      ([ns, rs]) =>
        `${ns} ${rs.length}: ${methodsOf(rs)
          .map(([m, of]) => `${m}×${of.length}`)
          .join(' ')}`,
    ),
    ...groups.flatMap(([, rs]) =>
      groupBy(rs, r => r.path).map(
        ([path, of]) =>
          `  ${methodsOf(of)
            .map(([m]) => m)
            .join(',')} ${path}`,
      ),
    ),
  ]
}

/** The on-disk source docs a white-box card points at (never inlined): each published doc with its measured size. */
function sourceDocPointers(planeHostDir: string): string {
  const docs = [REPO_TREE_DOC, CODE_GRAPH_HEADS_FILE].flatMap(doc => {
    const lines = planeDocLines(planeHostDir, doc)
    return lines === null ? [] : [`${doc} (${lines.length} line(s))`]
  })
  return docs.length === 0 ? '' : `Source topology on disk (rg / sed it): ${docs.join(', ')}`
}

/** Keep the head of `lines` within `share` bytes; the rest is one omission line pointing at the full doc. */
function headWithinBytes(
  lines: readonly string[],
  share: number,
  fullDoc: string,
): { readonly text: string; readonly omitted: number } {
  const kept: string[] = []
  let bytes = 0
  for (const line of lines) {
    const next = Buffer.byteLength(line, 'utf8') + 1
    if (bytes + next > share) break
    kept.push(line)
    bytes += next
  }
  const omitted = lines.length - kept.length
  if (omitted > 0)
    kept.push(`…${omitted} line(s) omitted (opening byte share); full doc: ${fullDoc} on the plane`)
  return { text: kept.join('\n'), omitted }
}

/**
 * `Personas (planted record markers): owner=2 peer=1 anon=0` — every configured persona with the count of its
 * operator-registered planted records (raw host facts; their tenant / role / lane labels sit in the run facts).
 */
function personaPlantedFact(personas: RootOrientationCardInput['personas']): string {
  if (personas.length === 0) return 'Personas: none configured.'
  const rows = personas.map(p => `${p.id}=${p.canaryMarkers?.length ?? 0}`)
  return `Personas (planted record markers): ${rows.join(' ')}`
}

/** Upper bound on one `headWithinBytes` omission line, excluding the doc path. */
const CARD_OMISSION_RESERVE_BYTES = 96

export interface RootOrientationCardInput {
  /** `true` when the run has a repository: the card adds the file count and the on-disk source doc pointers. */
  readonly whitebox: boolean
  /** Host dir of the run-shared plane (its docs are counted and pointed at; only the code-graph summary is inlined). */
  readonly planeHostDir: string
  readonly observed: readonly ObservedSurfaceLine[]
  /** The run's pre-Turn-0 wire evidence (`bootMountEvidenceOf`), the same facts the boot spec probe walks. */
  readonly bootEvidence: readonly MountPrefixEvidence[]
  /** Non-secret pathnames of the personas' attested auth URLs (base-prefix evidence; never a query). */
  readonly authPaths: readonly string[]
  readonly floorSummary: string
  /** The run's configured personas (`id` + operator-registered canary markers of their planted records). */
  readonly personas: readonly Pick<SwarmFloorPersona, 'id' | 'canaryMarkers'>[]
  /** The registered opening ceiling the card renders within (`resolveSwarmSessionBriefMaxBytes`). */
  readonly maxBytes: number
}

export interface RootOrientationCard {
  readonly text: string
  readonly bytes: number
  /** Bytes of the repo topology facts (counts line + on-disk doc pointers); `0` on a black-box run. */
  readonly repoTopologyBytes: number
  /** Top-level directory rows the card shows; `0` on a black-box run or before the file list exists. */
  readonly sourceDirectoryRows: number
  /** Directory / namespace / code-graph lines dropped to fit `maxBytes` (each section points at its full doc). */
  readonly omittedLines: number
}

/**
 * The Root's Turn-0 orientation card (c90 M3): pure structural facts the Root slices areas from, rendered ONCE at boot
 * into its brief (so every checkpoint reset re-delivers it verbatim): the host floor result, every configured persona
 * with its planted-record count, the observed live base prefixes, the declared route count, the distinct observed routes
 * by canonical API namespace with their HTTP methods and (white-box) the file count, the on-disk topology docs, one
 * row per top-level directory and (once built) the plane's `code-graph.md` summary. Deeper directories stay on disk
 * (`repo-tree.md`). The directory, namespace and code-graph sections share `maxBytes` via `proportionalByteShares`;
 * dropped lines are counted and point at the full doc.
 * `seed-manifest.json` never renders.
 */
export function buildRootOrientationCard(i: RootOrientationCardInput): RootOrientationCard {
  const title = '[orientation card] host $0 structural facts (full docs on the run-shared plane):'
  const floor = `Host deterministic floor (already ran): ${i.floorSummary}`
  const personas = personaPlantedFact(i.personas)
  const livePrefixes = observedLivePrefixesFact(i)
  const declared = declaredRoutesFact(i.planeHostDir, i.whitebox)
  const repoFiles = planeDocLines(i.planeHostDir, REPO_FILES_DOC)
  const files = repoFiles?.length ?? 'absent'
  const directoryRows = i.whitebox && repoFiles !== null ? topDirectoryRows(repoFiles) : []
  const topology = [
    `Structural counts: ${i.whitebox ? `files=${files} ` : ''}${declared}`,
    i.whitebox ? sourceDocPointers(i.planeHostDir) : '',
  ]
    .filter(Boolean)
    .join('\n')
  const routes = observedRoutesOf(i.observed.filter(l => l.record.source !== 'declared'))
  const declaredOnly = declaredOnlyFact(
    i.observed.filter(l => l.record.source === 'declared'),
    routes,
  )
  const head = [title, floor, personas, livePrefixes, topology, declaredOnly]
    .filter(Boolean)
    .join('\n')
  const reserve = (sectionTitle: string, doc: string): number =>
    Buffer.byteLength(`${sectionTitle}\n${doc}`, 'utf8') + CARD_OMISSION_RESERVE_BYTES
  // The plane's code-graph summary once its build finished (white-box; absent while pending or after a failed build).
  const graphLines = (readCodeGraphSummary(i.planeHostDir) ?? '')
    .split('\n')
    .filter(l => l.trim() !== '')
  const directories = {
    title: `Top-level source directories (${directoryRows.length}; files = whole subtree):`,
    lines: directoryRows,
    doc: REPO_TREE_DOC,
  }
  const sections = [
    directories,
    {
      title: `Observed surface by API namespace (${routes.length} distinct route(s)):`,
      lines: observedNamespaceRows(routes),
      doc: OBSERVED_SURFACE_FILE,
    },
    {
      title: `Code graph (${CODE_GRAPH_SUMMARY_FILE}; query: kovo-graph):`,
      lines: graphLines,
      doc: CODE_GRAPH_SUMMARY_FILE,
    },
  ]
  const shares = proportionalByteShares(
    Math.max(0, i.maxBytes - Buffer.byteLength(head, 'utf8') - 1),
    sections.map(s => ({
      overhead: reserve(s.title, s.doc),
      body: sum(s.lines.map(l => Buffer.byteLength(l, 'utf8') + 1)),
    })),
  )
  let omittedLines = 0
  let sourceDirectoryRows = 0
  const rendered = sections.map((s, n) => {
    if (s.lines.length === 0) return ''
    const r = headWithinBytes(
      s.lines,
      Math.max(0, (shares[n] ?? 0) - reserve(s.title, s.doc)),
      s.doc,
    )
    omittedLines += r.omitted
    if (s === directories) sourceDirectoryRows = s.lines.length - r.omitted
    return `${s.title}\n${r.text}`
  })
  const text = [head, ...rendered].filter(Boolean).join('\n')
  return {
    text,
    bytes: Buffer.byteLength(text, 'utf8'),
    repoTopologyBytes: i.whitebox ? Buffer.byteLength(topology, 'utf8') : 0,
    sourceDirectoryRows,
    omittedLines,
  }
}

/** Append one board fact to `shared-facts.jsonl` (one `O_APPEND` line) with full `redact()` applied to its text. */
export function appendSharedFact(
  plane: RunSharedPlane,
  fact: SwarmSharedFact,
  secrets: readonly NamedSecret[],
): void {
  mkdirShared(plane.hostDir)
  const line = JSON.stringify({
    seq: fact.seq,
    workerId: fact.workerId,
    route: fact.route,
    oracle: fact.oracle,
    text: redact(fact.text, secrets),
  })
  appendLineShared(join(plane.hostDir, SHARED_FACTS_FILE), line)
}

/**
 * The board fact plane's durable mirror (`SwarmBoardFactPlane.mirror`). The run's plane is known once the Root's
 * workspace opens; a fact posted before `bindPlane` is held (run-scoped) and written in post order at binding, so the
 * disk mirror always equals the board's facts. `dispose()` drops the plane and any held fact.
 */
export class SharedFactMirror {
  private plane: RunSharedPlane | null = null
  private readonly held: SwarmSharedFact[] = []
  private readonly secrets: () => readonly NamedSecret[]

  constructor(secrets: () => readonly NamedSecret[]) {
    this.secrets = secrets
  }

  /** Mirror one posted fact (held until the plane is bound). */
  append(fact: SwarmSharedFact): void {
    if (this.plane === null) this.held.push(fact)
    else appendSharedFact(this.plane, fact, this.secrets())
  }

  /** Bind the run's plane and flush every held fact in post order. */
  bindPlane(plane: RunSharedPlane): void {
    this.plane = plane
    for (const fact of this.held.splice(0)) appendSharedFact(plane, fact, this.secrets())
  }

  dispose(): void {
    this.plane = null
    this.held.length = 0
  }
}

/** Raw frame count of the given wire-index files (non-empty lines; a file no worker appended yet counts 0). */
export async function countWireIndexFrames(files: readonly string[]): Promise<number> {
  let frames = 0
  for (const file of files) {
    let text: string
    try {
      text = await readFile(file, 'utf8')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue // no worker browsed yet
      throw err
    }
    for (const raw of text.split('\n')) if (raw.trim() !== '') frames += 1
  }
  return frames
}

/** One raw fact line naming the plane and the entries it holds right now (sorted; directories end in `/`). */
export function renderSharedPlaneFacts(plane: RunSharedPlane): string {
  let entries: string[] = []
  if (existsSync(plane.hostDir)) {
    entries = readdirSync(plane.hostDir, { withFileTypes: true })
      // The seed manifest is documented by the static README only: listing it here would make the session opening
      // (the turn-0 prefix) differ between seeded and unseeded runs.
      // The app prelude is these facts, frozen: listing it would make every later opening differ from the frozen head.
      .filter(e => !isInFlightPlaneEntry(e.name))
      .filter(e => e.name !== SEED_MANIFEST_FILE && e.name !== APP_PRELUDE_FILE)
      .map(e => (e.isDirectory() ? `${e.name}/` : e.name))
      .sort()
  }
  return (
    `Run-shared plane (read-only, the same for every worker): ${plane.mountedAt} — ` +
    `${entries.length > 0 ? entries.join(', ') : 'empty so far'}; workers' kovo.browser / ` +
    'kovo.fetchPageBundles rounds append wire-index.jsonl and archive bundles/ there as they probe; ' +
    `every kovo-board fact is mirrored (redacted) to ${SHARED_FACTS_FILE}; ` +
    `${SHARED_PLANE_README_FILE} documents each file's schema.`
  )
}

/** One seeded persona slot: identity and auth shape only (credentials, sessions and canary markers never publish). */
export interface SeedManifestPersona {
  readonly handle: string
  readonly tenantRef: string | null
  readonly roleLabel: string
  readonly privilege: PersonaPrivilege | null
  readonly authKind: PersonaAuthKind
}

export type SeedObjectVisibility = 'private' | 'shared'

/** One seeded object: owner slot, tenant, visibility and where to read it (never its canary body). */
export interface SeedManifestObject {
  readonly slot: string
  readonly ownerHandle: string
  readonly tenantRef: string | null
  readonly visibility: SeedObjectVisibility
  readonly objectId: string
  readonly readPath: string
  readonly uses: readonly string[]
}

/**
 * The worker-visible seed manifest. A host-side manifest may carry host-only fields beside these (persona secrets,
 * canary markers, `foreignReadAtSeed` cross-tenant answers, telemetry): `publishSeedManifest` projects field by field,
 * so nothing outside this shape ever reaches the plane.
 */
export interface SeedManifest {
  readonly personas: readonly SeedManifestPersona[]
  readonly objects: readonly SeedManifestObject[]
  /** Startup feature flags active for the seeded target. */
  readonly featureFlags: readonly string[]
  /** Mock-service hostnames reachable from the target network. */
  readonly mockServices: readonly string[]
  readonly recipePinDigest: string
}

export type SeedManifestRefusalCode =
  | 'SEED_MANIFEST_CANARY_LEAK'
  | 'SEED_MANIFEST_HOST_FIELD_LEAK'
  | 'SEED_MANIFEST_INVALID'

/** A refused publish: nothing was written. The message never echoes the offending value. */
export class SeedManifestRefusal extends Error {
  readonly code: SeedManifestRefusalCode

  constructor(code: SeedManifestRefusalCode, message: string) {
    super(`${code}: ${message}`)
    this.name = 'SeedManifestRefusal'
    this.code = code
  }
}

const MARKER_CHAR = /[A-Za-z0-9_-]/

/** Host canary markers (`HOST_MARKER_RE`) anywhere in `text`, including ones embedded inside a longer value. */
export function countHostMarkers(text: string): number {
  let hits = 0
  for (let at = text.indexOf('kovo_'); at !== -1; at = text.indexOf('kovo_', at + 1)) {
    let end = at
    while (end < text.length && MARKER_CHAR.test(text.charAt(end))) end += 1
    for (let cut = at + 1; cut <= end; cut += 1) {
      if (HOST_MARKER_RE.test(text.slice(at, cut))) {
        hits += 1
        break
      }
    }
  }
  return hits
}

/** Field-by-field projection onto the worker-visible shape (host-only fields are dropped here). */
export function projectSeedManifest(raw: SeedManifest): SeedManifest {
  return {
    personas: raw.personas.map(p => ({
      handle: p.handle,
      tenantRef: p.tenantRef,
      roleLabel: p.roleLabel,
      privilege: p.privilege,
      authKind: p.authKind,
    })),
    objects: raw.objects.map(o => {
      if (o.visibility !== 'private' && o.visibility !== 'shared')
        throw new SeedManifestRefusal(
          'SEED_MANIFEST_INVALID',
          `object slot ${JSON.stringify(o.slot)} has no private / shared visibility`,
        )
      return {
        slot: o.slot,
        ownerHandle: o.ownerHandle,
        tenantRef: o.tenantRef,
        visibility: o.visibility,
        objectId: o.objectId,
        readPath: o.readPath,
        uses: [...o.uses],
      }
    }),
    featureFlags: [...raw.featureFlags],
    mockServices: [...raw.mockServices],
    recipePinDigest: raw.recipePinDigest,
  }
}

/**
 * The one seed-manifest leak guard (plane publish + scan intake stamp): refuses serialized manifest text holding a host
 * canary marker or a `foreignReadAtSeed` key. `outcome` names what the refusal skipped; the value is never echoed.
 */
export function assertSeedManifestCanaryFree(body: string, outcome: string): void {
  const markers = countHostMarkers(body)
  if (markers > 0)
    throw new SeedManifestRefusal(
      'SEED_MANIFEST_CANARY_LEAK',
      `${markers} host canary marker(s) in the projected seed manifest; ${outcome}`,
    )
  if (body.includes('"foreignReadAtSeed"'))
    throw new SeedManifestRefusal(
      'SEED_MANIFEST_HOST_FIELD_LEAK',
      `foreignReadAtSeed in the projected seed manifest; ${outcome}`,
    )
}

/**
 * Atomically publish the projected seed manifest to `<sharedDir>/seed-manifest.json` (temp + rename). Fails closed
 * BEFORE any write when the serialized projection still holds a host canary marker (a canary-shaped object id, path,
 * tenant or flag would let a worker reflect it on a clean twin) or a `foreignReadAtSeed` key.
 */
export function publishSeedManifest(
  sharedDir: string,
  raw: SeedManifest,
): { readonly hostPath: string; readonly personas: number; readonly objects: number } {
  const manifest = projectSeedManifest(raw)
  const body = `${JSON.stringify(manifest, null, 2)}\n`
  assertSeedManifestCanaryFree(body, 'nothing published')
  mkdirShared(sharedDir)
  const hostPath = join(sharedDir, SEED_MANIFEST_FILE)
  writeFileAtomic(hostPath, body, SHARED_FILE_MODE)
  return { hostPath, personas: manifest.personas.length, objects: manifest.objects.length }
}

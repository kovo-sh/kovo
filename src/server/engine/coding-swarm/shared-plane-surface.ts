/**
 * Run-shared plane surface facts of the production coding swarm (C44 cutover): the ONE place the swarm's raw surface
 * lives for every session, black-box and white-box alike (`/kovo-shared`, read-only in every workspace; host-only
 * `<scratch>/shared` without one — `run-artifacts.ts`).
 *
 *   - `observed-surface.jsonl`: the raw observed runtime surface (broker wire templates, projected `/surface/`
 *     templates, live role denials), one JSON object per line, published atomically by every session opening (the
 *     Coordinator and each worker publish the same host facts; the newest snapshot wins, never a merge);
 *   - `wire-index.jsonl` + `bundles/`: appended / archived live by every worker's `kovo.browser` /
 *     `kovo.fetchPageBundles` rounds (`har-scratch-sink.ts`, `prove-shared-plane.ts`); this module only counts frames;
 *   - `repo-tree.md` (+ `repo-files.txt` when the live seam seeded it): the `$0` repo topology digest
 *     (`discovery/repo-topology.ts`) the surface port serves, re-rendered with per-directory raw entrypoint counts
 *     once the plane holds the entrypoint-sink index (`planeRepoTree`); published when absent or stale;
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
import { AST_GUARD_ASYMMETRY_DOC } from '../../discovery/audit/cam-guard-asymmetry-map.ts'
import {
  renderRepoTree,
  REPO_FILES_DOC,
  REPO_TREE_DOC,
  repoTreeTelemetry,
} from '../../discovery/repo-topology.ts'
import { STRUCTURAL_INDEX_DOC } from '../../discovery/stage1-structural-index.ts'
import { ENTRYPOINT_SINK_INDEX_DOC } from '../../discovery/surface-entrypoint-sink-index.ts'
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
import {
  SEED_MANIFEST_FILE,
  SHARED_FACTS_FILE,
  SHARED_PLANE_README_FILE,
} from './shared-plane-readme.ts'
import type { SwarmSharedFact } from './swarm-board.ts'

/** Plane file holding the raw observed runtime surface. */
export const OBSERVED_SURFACE_FILE = 'observed-surface.jsonl'

/** One observed-surface arm: the host fact a line came from (`record.source`) and its detected wire protocol. */
interface ObservedSurfaceArm<Source extends string, Fact> {
  readonly protocol: OperationProtocol
  readonly record: { readonly source: Source } & Fact
}

/**
 * One raw observed-surface line (`/kovo-shared/observed-surface.jsonl`): a closed 3-arm union discriminated by
 * `record.source` — a broker-captured wire template, a projected `/surface/` template, or a live role denial.
 */
export type ObservedSurfaceLine =
  | ObservedSurfaceArm<'wire', RuntimeWireTemplate>
  | ObservedSurfaceArm<'surface', RuntimeSurfaceTemplate>
  | ObservedSurfaceArm<'role_denial', RuntimeSurfaceRoleDenial>

/** Attach the detected protocol to one observed record (templates carry an opId; denials only a concrete path). */
function observedLine(record: ObservedSurfaceLine['record']): ObservedSurfaceLine {
  switch (record.source) {
    case 'wire':
      return { protocol: detectOperationProtocol(record.pathTemplate, record.opId), record }
    case 'surface':
      return { protocol: detectOperationProtocol(record.pathTemplate, record.opId), record }
    case 'role_denial':
      return { protocol: detectOperationProtocol(record.path), record }
    default:
      return assertNever(record, 'ObservedSurfaceLine.record')
  }
}

/** Raw observed runtime surface lines: broker wire templates, projected `/surface/` templates, role denials. */
export function observedSurfaceLines(
  rt: Pick<KovoScanRuntime, 'vault' | 'surface'>,
): ObservedSurfaceLine[] {
  const snapshot = rt.surface.read()
  return [
    ...rt.vault.listTemplates().map(t => observedLine({ source: 'wire', ...t })),
    ...(snapshot?.templates ?? []).map(t => observedLine({ source: 'surface', ...t })),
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

/** Raw `entrypoint` rows per repo-relative file of an entrypoint-sink index doc (`at` = `<file>:<line>`). */
function entrypointsByFile(indexText: string): Map<string, number> {
  const byFile = new Map<string, number>()
  for (const line of indexText.split('\n')) {
    if (line.trim() === '') continue
    const row = JSON.parse(line) as { kind?: unknown; at?: unknown }
    if (row.kind !== 'entrypoint') continue
    if (typeof row.at !== 'string' || !row.at.includes(':'))
      throw new Error(`${ENTRYPOINT_SINK_INDEX_DOC}: entrypoint row without <file>:<line> at`)
    const file = row.at.slice(0, row.at.lastIndexOf(':'))
    byFile.set(file, (byFile.get(file) ?? 0) + 1)
  }
  return byFile
}

/**
 * The plane's repo topology digest: the walk's `repoTree` re-rendered with per-directory raw entrypoint counts once the
 * plane holds both `repo-files.txt` and the entrypoint-sink index (the walk runs before the index is built); the walk's
 * own digest otherwise. Deterministic over the plane docs, so the published doc and the Root card carry the same bytes.
 */
function planeRepoTree(planeHostDir: string, repoTree: string): string {
  const filesHost = join(planeHostDir, REPO_FILES_DOC)
  const indexHost = join(planeHostDir, ENTRYPOINT_SINK_INDEX_DOC)
  if (!existsSync(filesHost) || !existsSync(indexHost)) return repoTree
  const files = readFileSync(filesHost, 'utf8')
    .split('\n')
    .filter(f => f !== '')
  return renderRepoTree(files, repoTreeTelemetry(repoTree), {
    kind: 'indexed',
    byFile: entrypointsByFile(readFileSync(indexHost, 'utf8')),
  })
}

/** Publish the plane's repo topology digest (`planeRepoTree`) when absent or stale; returns its shown path. */
export function publishRepoTree(plane: RunSharedPlane, repoTree: string): string {
  const host = join(plane.hostDir, REPO_TREE_DOC)
  const tree = planeRepoTree(plane.hostDir, repoTree)
  if (!existsSync(host) || readFileSync(host, 'utf8') !== tree) {
    mkdirShared(plane.hostDir)
    writeFileAtomic(host, tree, SHARED_FILE_MODE)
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

/** Rows of one plane doc: `absent` when the doc is not on the plane (never a silent `0`). */
type PlaneDocRows = { readonly kind: 'absent' } | { readonly kind: 'rows'; readonly rows: number }

/** Non-empty lines of a plane doc, or only the JSONL rows whose `kind` equals `rowKind`. */
function planeDocRows(planeHostDir: string, doc: string, rowKind: string | null): PlaneDocRows {
  const host = join(planeHostDir, doc)
  if (!existsSync(host)) return { kind: 'absent' }
  const lines = readFileSync(host, 'utf8')
    .split('\n')
    .filter(l => l.trim() !== '')
  if (rowKind === null) return { kind: 'rows', rows: lines.length }
  const rows = lines.filter(l => (JSON.parse(l) as { kind?: unknown }).kind === rowKind).length
  return { kind: 'rows', rows }
}

const renderRows = (r: PlaneDocRows): string => (r.kind === 'rows' ? String(r.rows) : 'absent')

/**
 * The route identity of one observed line: a broker wire template and a projected `/surface/` template naming the same
 * `method pathTemplate #opId` are ONE route (namespace counts never double); a role denial keys on its concrete path.
 */
function observedRouteKey(l: ObservedSurfaceLine): string {
  const r = l.record
  switch (r.source) {
    case 'wire':
    case 'surface':
      return `template ${r.method.toUpperCase()} ${r.pathTemplate} #${r.opId ?? ''}`
    case 'role_denial':
      return `denial ${r.method.toUpperCase()} ${r.path}`
    default:
      return assertNever(r, 'ObservedSurfaceLine.record')
  }
}

/**
 * The observed surface grouped by the canonical API namespace (`extractApiNamespace`: query / `#<opId>` stripped,
 * object-id first segments folded to `/`, multiplexed ops `#<protocol>`-marked), largest group first (`<ns> <routes>`).
 * Counts are distinct routes (`observedRouteKey`); per-line `wire` / `surface` provenance stays in the plane doc.
 */
function observedRouteNamespaces(observed: readonly ObservedSurfaceLine[]): string[] {
  const byNamespace = new Map<string, Set<string>>()
  for (const l of observed) {
    const ns =
      l.record.source === 'role_denial'
        ? extractApiNamespace(l.record.path, undefined)
        : extractApiNamespace(l.record.pathTemplate, l.record.opId)
    const routes = byNamespace.get(ns) ?? new Set<string>()
    routes.add(observedRouteKey(l))
    byNamespace.set(ns, routes)
  }
  return [...byNamespace]
    .map(([ns, routes]) => [ns, routes.size] as const)
    .sort(([a, x], [b, y]) => y - x || (a < b ? -1 : a > b ? 1 : 0))
    .map(([ns, n]) => `${ns} ${n}`)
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

/** Upper bound on one `headWithinBytes` omission line, excluding the doc path. */
const CARD_OMISSION_RESERVE_BYTES = 96

export interface RootOrientationCardInput {
  /** The walk's `$0` repo topology digest (`null` = black-box); the card inlines the plane's published copy if any. */
  readonly repoTree: string | null
  /** Host dir of the run-shared plane (its structural docs are counted, never inlined). */
  readonly planeHostDir: string
  readonly observed: readonly ObservedSurfaceLine[]
  readonly floorSummary: string
  /** The registered opening ceiling the card renders within (`resolveSwarmSessionBriefMaxBytes`). */
  readonly maxBytes: number
}

export interface RootOrientationCard {
  readonly text: string
  readonly bytes: number
  /** Bytes of the inlined repo topology section (counts line + digest head); `0` on a black-box run. */
  readonly repoTopologyBytes: number
  /** Digest / prefix lines dropped to fit `maxBytes` (each section points at its full doc). */
  readonly omittedLines: number
}

/** `k=n` pairs of a count histogram, sorted by key (deterministic card bytes). */
const renderHistogram = (h: ReadonlyMap<string, number>): string =>
  [...h]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, n]) => `${k}=${n}`)
    .join(' ') || '-'

/**
 * Counts-only pointers at the `$0` white-box lead docs (never their rows, so no single verification class anchors the
 * Root's Turn-0 split): the sibling-guard asymmetry map's lead / controller line counts and the entrypoint-sink index's
 * row histogram over its own structural `kind` field plus the `sinkKind` field of its `sink` rows.
 */
function planeLeadDocsSection(planeHostDir: string): string {
  const asymHost = join(planeHostDir, AST_GUARD_ASYMMETRY_DOC)
  const asymLines = existsSync(asymHost) ? readFileSync(asymHost, 'utf8').split('\n') : null
  const asym =
    asymLines === null
      ? 'absent'
      : `controllers=${asymLines.filter(l => l.startsWith('## ')).length} ` +
        `handler_rows=${asymLines.filter(l => l.startsWith('  ')).length} ` +
        `unguarded_rows=${asymLines.filter(l => l.startsWith('  unguarded ')).length}`
  const indexHost = join(planeHostDir, ENTRYPOINT_SINK_INDEX_DOC)
  let index = 'absent'
  if (existsSync(indexHost)) {
    const kinds = new Map<string, number>()
    const sinkKinds = new Map<string, number>()
    const rows = readFileSync(indexHost, 'utf8')
      .split('\n')
      .filter(l => l.trim() !== '')
    for (const line of rows) {
      const row = JSON.parse(line) as { kind?: unknown; sinkKind?: unknown }
      const kind = String(row.kind)
      kinds.set(kind, (kinds.get(kind) ?? 0) + 1)
      if (kind === 'sink') {
        const sk = String(row.sinkKind)
        sinkKinds.set(sk, (sinkKinds.get(sk) ?? 0) + 1)
      }
    }
    index =
      `rows=${rows.length} kinds: ${renderHistogram(kinds)}; ` +
      `sink rows by sinkKind: ${renderHistogram(sinkKinds)}`
  }
  return [
    'Plane lead docs (counts only; read the rows on disk):',
    `  /kovo-shared/${AST_GUARD_ASYMMETRY_DOC} (access-control sibling-guard asymmetry): ${asym}`,
    `  /kovo-shared/${ENTRYPOINT_SINK_INDEX_DOC} (entrypoint -> guard -> sink, every class): ${index}`,
  ].join('\n')
}

/**
 * The Root's Turn-0 orientation card (c90 M3): pure structural facts the Root slices areas from, rendered ONCE at boot
 * into its brief (so every checkpoint reset re-delivers it verbatim): the host floor result, the observed surface by
 * canonical API namespace and (white-box) the plane docs' structural counts (`files`, `declared_routes`,
 * `entrypoint_rows`), the head of the `$0` repo topology digest and counts-only pointers at the `$0` lead docs
 * (`planeLeadDocsSection`: never their rows, so no single class anchors Turn 0). The namespace and digest sections share
 * `maxBytes` via `proportionalByteShares`; dropped lines are counted and point at the full doc. `seed-manifest.json`
 * never renders.
 */
export function buildRootOrientationCard(i: RootOrientationCardInput): RootOrientationCard {
  const title = '[orientation card] host $0 structural facts (full docs on the run-shared plane):'
  const floor = `Host deterministic floor (already ran): ${i.floorSummary}`
  const prefixes = observedRouteNamespaces(i.observed)
  const prefixTitle = `Observed surface by API namespace (${i.observed.length} line(s)):`
  const counts =
    i.repoTree === null
      ? ''
      : `Structural counts: files=${renderRows(planeDocRows(i.planeHostDir, REPO_FILES_DOC, null))} ` +
        `declared_routes=${renderRows(planeDocRows(i.planeHostDir, STRUCTURAL_INDEX_DOC, 'route'))} ` +
        `entrypoint_rows=${renderRows(planeDocRows(i.planeHostDir, ENTRYPOINT_SINK_INDEX_DOC, 'entrypoint'))}`
  const leads = i.repoTree === null ? '' : planeLeadDocsSection(i.planeHostDir)
  const treeTitle = `Repository topology (${REPO_TREE_DOC} head):`
  // The plane's published digest (`publishRepoTree`, entrypoint counts once indexed) is the doc workers read; before
  // publication the walk's own digest is the same tree without entrypoint counts.
  const published = join(i.planeHostDir, REPO_TREE_DOC)
  const repoTree =
    i.repoTree === null
      ? null
      : existsSync(published)
        ? readFileSync(published, 'utf8')
        : i.repoTree
  const treeLines = repoTree === null ? [] : repoTree.split('\n').filter(l => l.trim() !== '')
  const fixedBytes =
    Buffer.byteLength([title, floor, counts, leads].filter(Boolean).join('\n'), 'utf8') + 1
  const reserve = (sectionTitle: string, doc: string): number =>
    Buffer.byteLength(`${sectionTitle}\n${doc}`, 'utf8') + CARD_OMISSION_RESERVE_BYTES
  const sections = [
    { title: prefixTitle, lines: prefixes, doc: OBSERVED_SURFACE_FILE },
    { title: treeTitle, lines: treeLines, doc: REPO_TREE_DOC },
  ]
  const shares = proportionalByteShares(
    Math.max(0, i.maxBytes - fixedBytes),
    sections.map(s => ({
      overhead: reserve(s.title, s.doc),
      body: sum(s.lines.map(l => Buffer.byteLength(l, 'utf8') + 1)),
    })),
  )
  let omittedLines = 0
  const rendered = sections.map((s, n) => {
    if (s.lines.length === 0) return ''
    const r = headWithinBytes(
      s.lines,
      Math.max(0, (shares[n] ?? 0) - reserve(s.title, s.doc)),
      s.doc,
    )
    omittedLines += r.omitted
    return `${s.title}\n${r.text}`
  })
  const [prefixSection = '', treeSection = ''] = rendered
  const topology = [counts, treeSection].filter(Boolean).join('\n')
  const text = [title, floor, prefixSection, topology, leads].filter(Boolean).join('\n')
  return {
    text,
    bytes: Buffer.byteLength(text, 'utf8'),
    repoTopologyBytes: i.repoTree === null ? 0 : Buffer.byteLength(topology, 'utf8'),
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
  private readonly secrets: readonly NamedSecret[]

  constructor(secrets: readonly NamedSecret[]) {
    this.secrets = [...secrets]
  }

  /** Mirror one posted fact (held until the plane is bound). */
  append(fact: SwarmSharedFact): void {
    if (this.plane === null) this.held.push(fact)
    else appendSharedFact(this.plane, fact, this.secrets)
  }

  /** Bind the run's plane and flush every held fact in post order. */
  bindPlane(plane: RunSharedPlane): void {
    this.plane = plane
    for (const fact of this.held.splice(0)) appendSharedFact(plane, fact, this.secrets)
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
      .filter(e => !e.name.endsWith('.tmp') && e.name !== SEED_MANIFEST_FILE)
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

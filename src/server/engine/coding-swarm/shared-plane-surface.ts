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
 *     (`discovery/repo-topology.ts`) the surface port serves; published into the plane when absent;
 *   - `probe-coverage.jsonl`: deduplicated `(method, pathTemplate, persona, statusBucket)` lines appended after every
 *     worker's `kovo-run` explore round (`appendProbeCoverage`), bounded by `PROBE_COVERAGE_PLANE_MAX_BYTES`;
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
import { detectOperationProtocol } from '../../core/coverage/obligation-priority.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { REPO_TREE_DOC } from '../../discovery/repo-topology.ts'
import {
  appendLineShared,
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import type { PersonaAuthKind, PersonaPrivilege } from '../../../domain.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { HOST_MARKER_RE } from '../../verify/coding-prove/support/host-persona-directory.ts'
import type { ObservedSurfaceLine } from './coordinator-prompts.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import {
  SEED_MANIFEST_FILE,
  SHARED_FACTS_FILE,
  SHARED_PLANE_README_FILE,
} from './shared-plane-readme.ts'
import type { SwarmSharedFact } from './swarm-board.ts'
import { PROBE_COVERAGE_PLANE_MAX_BYTES } from '../../run-safety-budgets.ts'

/** Plane file holding the raw observed runtime surface. */
export const OBSERVED_SURFACE_FILE = 'observed-surface.jsonl'

/** Raw observed runtime surface lines: broker wire templates, projected `/surface/` templates, role denials. */
export function observedSurfaceLines(
  rt: Pick<KovoScanRuntime, 'vault' | 'surface'>,
): ObservedSurfaceLine[] {
  const snapshot = rt.surface.read()
  const op = (source: string, t: { readonly pathTemplate: string; readonly opId?: string }) => ({
    protocol: detectOperationProtocol(t.pathTemplate, t.opId),
    record: { source, ...t },
  })
  return [
    ...rt.vault.listTemplates().map(t => op('wire', t)),
    ...(snapshot?.templates ?? []).map(t => op('surface', t)),
    ...(snapshot?.roleDenials ?? []).map(d => ({
      protocol: detectOperationProtocol(d.path),
      record: { source: 'role_denial', ...d },
    })),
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

/** Publish the repo topology digest into the plane unless the live seam already seeded it; returns its shown path. */
export function publishRepoTree(plane: RunSharedPlane, repoTree: string): string {
  const host = join(plane.hostDir, REPO_TREE_DOC)
  if (!existsSync(host)) {
    mkdirShared(plane.hostDir)
    writeFileAtomic(host, repoTree, SHARED_FILE_MODE)
  }
  return planePath(plane, REPO_TREE_DOC)
}

/** Plane file holding the run's deduplicated explore probe coverage. */
export const PROBE_COVERAGE_FILE = 'probe-coverage.jsonl'

/**
 * One probe-coverage line. Secret-free by construction: the method, the id-folded / query-stripped path template, the
 * persona NAME (never its credential) and the status class; every field is already model-visible in the `[r<N>]` table.
 */
export interface ProbeCoverageRecord {
  readonly method: string
  readonly pathTemplate: string
  readonly persona: string
  readonly statusBucket: string
}

/**
 * Append the records not already in `probe-coverage.jsonl` (deduplicated against the file itself, so every worker of
 * the run shares one set without per-run host state). Synchronous read + umask-immune atomic rewrite (mode 0644 for
 * the container uid), so concurrent in-process workers never lose a line. Lines past `PROBE_COVERAGE_PLANE_MAX_BYTES`
 * are dropped and returned as `dropped` for the caller's truncation counter.
 */
export function appendProbeCoverage(
  plane: RunSharedPlane,
  records: readonly ProbeCoverageRecord[],
): { readonly appended: number; readonly dropped: number } {
  const host = join(plane.hostDir, PROBE_COVERAGE_FILE)
  let body = ''
  try {
    body = readFileSync(host, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err // first append of the run: start empty
  }
  const seen = new Set(body.split('\n'))
  let bytes = Buffer.byteLength(body, 'utf8')
  let appended = 0
  let dropped = 0
  for (const r of records) {
    const line = JSON.stringify({
      method: r.method,
      pathTemplate: r.pathTemplate,
      persona: r.persona,
      statusBucket: r.statusBucket,
    })
    if (seen.has(line)) continue
    const lineBytes = Buffer.byteLength(line, 'utf8') + 1
    if (bytes + lineBytes > PROBE_COVERAGE_PLANE_MAX_BYTES) {
      dropped += 1
      continue
    }
    seen.add(line)
    body += `${line}\n`
    bytes += lineBytes
    appended += 1
  }
  if (appended > 0) {
    mkdirShared(plane.hostDir)
    writeFileAtomic(host, body, SHARED_FILE_MODE)
  }
  return { appended, dropped }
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
    'kovo.fetchPageBundles rounds append wire-index.jsonl and archive bundles/ there as they probe; every kovo-run ' +
    `explore round appends its (method, pathTemplate, persona, statusBucket) lines to ${PROBE_COVERAGE_FILE}; ` +
    `every kovo-board fact is mirrored (redacted) to ${SHARED_FACTS_FILE}; ` +
    `${SHARED_PLANE_README_FILE} documents every file's schema with a jq one-liner.`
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

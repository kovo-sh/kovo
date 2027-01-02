/**
 * ENCODE-DAG-SPEED-POLICY (a + b): advisory `--dag` critical-path lint + the non-kernel Claude implement effort default.
 *
 * `lintDagParallelism` is purely advisory (its one input beyond the DAG is the `loadImportGraph` port): kovo-dispatch prints each hint as one
 * `[kovo-dispatch] DAG_PARALLELISM_HINT ...` stderr line (and `--dag --dry-run --json` carries them as
 * `dagParallelismHints`); it never blocks a dispatch.
 */

import { fileInLease } from './kovo-dispatch-greening.mjs'
import { streamKeyOf } from './merge-train-stream-key.mts'
import { headSymbolMap } from './symbol-facts.mts'
import { defaultSymbolMapCacheDir, type RepoSymbolMap } from './symbol-map.mts'

/** The parsed `--dag` node fields the lint reads (scripts/lib/kovo-dispatch-dag.mjs parseDagManifest). */
export interface DagLintNode {
  readonly id: string
  readonly kind: 'job' | 'cmd'
  readonly dependsOn: readonly string[]
  readonly lease?: readonly string[]
  readonly job?: { readonly stream: string; readonly mode: string }
  /** File-lease mutex upstreams: a real wait edge for the critical path (parseOrderEdges). */
  readonly leaseWait?: readonly string[]
  /** Per-node queue-wait branches (`agents/<stream>` or bare stream); in-DAG ones are wait edges. */
  readonly afterBranches?: readonly string[]
  /** Per-node `targetBranch`: the node already lands on a shared branch, so folding it saves no gate. */
  readonly targetBranch?: string | null
}

export type DagParallelismHintCode =
  | 'ZERO_OVERLAP_EDGE'
  | 'LEASE_OVERLAP_UNKNOWN'
  | 'SHARED_BROAD_GLOB_SERIALIZATION'
  | 'REDUNDANT_TRANSITIVE_DEP'
  | 'UNCOALESCED_CUTOVER_CHAIN'
  | 'CRITICAL_PATH_TOO_DEEP'
  | 'OVERSIZED_CRITICAL_BLOCKER'
  | 'COARSE_AFTER_BRANCH_BARRIER'

export interface DagParallelismHint {
  readonly code: DagParallelismHintCode
  readonly jobs: readonly string[]
  readonly hint: string
}

/** The per-SHA import graph (type-only imports included), or why it could not be read. */
export type DagImportGraph =
  | { readonly kind: 'loaded'; readonly map: Pick<RepoSymbolMap, 'files' | 'imports'> }
  | { readonly kind: 'unavailable'; readonly message: string }

export interface DagLintCliOpts {
  readonly targetBranch: string | null
  /** Called at most once, and only when two enumerable leases share no file. */
  readonly loadImportGraph: () => DagImportGraph
}

/** The import graph of `repoDir`'s HEAD through the shared symbol-map cache; a failure (no pool node too) is a value. */
export const headImportGraph = (repoDir: string) => (): DagImportGraph => {
  try {
    const { map } = headSymbolMap({ repoDir, cacheDir: defaultSymbolMapCacheDir() })
    return { kind: 'loaded', map }
  } catch (err) {
    return { kind: 'unavailable', message: err instanceof Error ? err.message : String(err) }
  }
}

/** A broad wildcard lease glob: one ending in `/**` or `/*` (its base dir is everything before the wildcard). */
const broadBase = (glob: string): string | null =>
  glob.endsWith('/**') ? glob.slice(0, -3) : glob.endsWith('/*') ? glob.slice(0, -2) : null

/** `a` covers `b` when they are the same dir or `b` sits under `a` (path-segment aware). */
const dirCovers = (a: string, b: string): boolean => a === b || a === '' || b.startsWith(`${a}/`)

function sharedBroadGlobs(a: readonly string[], b: readonly string[]): string[] {
  const out: string[] = []
  for (const ga of a) {
    const ba = broadBase(ga)
    if (ba === null) continue
    for (const gb of b) {
      const bb = broadBase(gb)
      if (bb !== null && (dirCovers(ba, bb) || dirCovers(bb, ba)))
        out.push(ga === gb ? ga : `${ga}~${gb}`)
    }
  }
  return out
}

/** Cutover/deletion stream ids follow the `c<N>-cutover` / `-delete-` / `-retire-` naming convention (merge-early-layer1.sh). */
const CUTOVER_STREAM_RE = /(?:^|[-_.])(?:cutover|delete|deletion|retire)(?:[-_.]|$)/

const isCutoverImplement = (n: DagLintNode): boolean =>
  n.kind === 'job' && n.job?.mode === 'implement' && CUTOVER_STREAM_RE.test(n.job.stream)

function ancestors(
  id: string,
  byId: ReadonlyMap<string, DagLintNode>,
  memo: Map<string, ReadonlySet<string>>,
): ReadonlySet<string> {
  const hit = memo.get(id)
  if (hit) return hit
  const acc = new Set<string>()
  memo.set(id, acc) // validateDag already rejected cycles; the early set only guards re-entry
  for (const d of byId.get(id)?.dependsOn ?? []) {
    acc.add(d)
    for (const a of ancestors(d, byId, memo)) acc.add(a)
  }
  return acc
}

function sharedGlobHints(
  nodes: readonly DagLintNode[],
  byId: ReadonlyMap<string, DagLintNode>,
): DagParallelismHint[] {
  const hints: DagParallelismHint[] = []
  for (const n of nodes) {
    for (const d of n.dependsOn) {
      const up = byId.get(d)
      if (!n.lease?.length || !up?.lease?.length) continue
      const shared = sharedBroadGlobs(up.lease, n.lease)
      if (!shared.length) continue
      hints.push({
        code: 'SHARED_BROAD_GLOB_SERIALIZATION',
        jobs: [d, n.id],
        hint: `${d} -> ${n.id} share broad lease ${shared.join(',')}; split into disjoint subpaths or separate substrate/fixture streams to run in parallel`,
      })
    }
  }
  return hints
}

function redundantDepHints(
  nodes: readonly DagLintNode[],
  byId: ReadonlyMap<string, DagLintNode>,
): DagParallelismHint[] {
  const memo = new Map<string, ReadonlySet<string>>()
  const hints: DagParallelismHint[] = []
  for (const n of nodes) {
    for (const d of n.dependsOn) {
      const via = n.dependsOn.find(o => o !== d && ancestors(o, byId, memo).has(d))
      if (via === undefined) continue
      hints.push({
        code: 'REDUNDANT_TRANSITIVE_DEP',
        jobs: [n.id, d, via],
        hint: `${n.id} dependsOn ${d} is already implied via ${via}; drop the direct edge`,
      })
    }
  }
  return hints
}

/** Maximal linear chains (in/out degree <= 1 inside the cutover subgraph) of 2..4 cutover/deletion implement jobs. */
function cutoverChainHints(
  nodes: readonly DagLintNode[],
  opts: DagLintCliOpts,
): DagParallelismHint[] {
  if (opts.targetBranch !== null) return []
  const cut = new Map(nodes.filter(isCutoverImplement).map(n => [n.id, n]))
  const ups = new Map<string, string[]>()
  const downs = new Map<string, string[]>()
  for (const n of cut.values()) {
    for (const d of n.dependsOn) {
      if (!cut.has(d)) continue
      ups.set(n.id, [...(ups.get(n.id) ?? []), d])
      downs.set(d, [...(downs.get(d) ?? []), n.id])
    }
  }
  const linearUp = (id: string): string | null => {
    const u = ups.get(id) ?? []
    return u.length === 1 && (downs.get(u[0]!) ?? []).length === 1 ? u[0]! : null
  }
  const hints: DagParallelismHint[] = []
  for (const id of cut.keys()) {
    if (linearUp(id) !== null) continue // not a chain head
    const chain = [id]
    for (;;) {
      const next = downs.get(chain.at(-1)!) ?? []
      if (next.length !== 1 || linearUp(next[0]!) === null) break
      chain.push(next[0]!)
    }
    if (chain.length < 2 || chain.length > 4) continue
    hints.push({
      code: 'UNCOALESCED_CUTOVER_CHAIN',
      jobs: chain,
      hint: `${chain.join(' -> ')} lands through ${chain.length} sequential merge-train gates; coalesce onto --target-branch agents/<slug> --promote-main`,
    })
  }
  return hints
}

type EdgeOverlap =
  | { readonly kind: 'linked' }
  /** `untracked`: leased source files absent at HEAD, whose future imports the graph cannot know. */
  | { readonly kind: 'independent'; readonly untracked: readonly string[] }
  | { readonly kind: 'unknown'; readonly reason: string }

const isGlob = (entry: string): boolean => /[*?{]/.test(entry) || entry.endsWith('/')
const normalized = (lease: readonly string[]): string[] => lease.map(f => f.replace(/^\.\//, ''))

type OverlapClassifier = (up: DagLintNode, down: DagLintNode) => EdgeOverlap

/** Do two jobs' leases share a file, or does either lease a file that a file of the other imports directly? */
function overlapClassifier(loadImportGraph: DagLintCliOpts['loadImportGraph']): OverlapClassifier {
  let graph: DagImportGraph | undefined
  let indexOf: ReadonlyMap<string, number> = new Map()
  return (up, down) => {
    for (const n of [up, down]) {
      if (!n.lease?.length) return { kind: 'unknown', reason: `${n.id} has no lease` }
      const glob = n.lease.find(isGlob)
      if (glob !== undefined) return { kind: 'unknown', reason: `${n.id} leases the glob ${glob}` }
    }
    const a = normalized(up.lease!)
    const b = normalized(down.lease!)
    if (a.some(f => b.includes(f))) return { kind: 'linked' }
    if (graph === undefined) {
      graph = loadImportGraph()
      if (graph.kind === 'loaded') indexOf = new Map(graph.map.files.map((f, i) => [f, i]))
    }
    if (graph.kind === 'unavailable')
      return { kind: 'unknown', reason: `import graph unavailable: ${graph.message}` }
    const { imports } = graph.map
    const indices = (files: readonly string[]): number[] => files.flatMap(f => indexOf.get(f) ?? [])
    const importsInto = (from: readonly number[], to: readonly number[]): boolean =>
      from.some(i => imports[i]!.some(t => to.includes(t)))
    const ia = indices(a)
    const ib = indices(b)
    if (importsInto(ia, ib) || importsInto(ib, ia)) return { kind: 'linked' }
    const untracked = [...a, ...b].filter(f => /\.[cm]?[jt]sx?$/.test(f) && !indexOf.has(f))
    return { kind: 'independent', untracked }
  }
}

/** Declared code/queue edges (`dependsOn`, `afterBranches`) whose two leases have no file or import in common. */
function zeroOverlapHints(
  nodes: readonly DagLintNode[],
  byId: ReadonlyMap<string, DagLintNode>,
  classify: OverlapClassifier,
): DagParallelismHint[] {
  const byStream = new Map(nodes.map(n => [n.job?.stream ?? n.id, n]))
  const hints: DagParallelismHint[] = []
  const unknown: { readonly jobs: readonly string[]; readonly text: string }[] = []
  for (const n of nodes) {
    const field = new Map<string, 'dependsOn' | 'afterBranches'>()
    for (const b of n.afterBranches ?? []) {
      const up = byStream.get(streamKeyOf(b))
      if (up === undefined)
        unknown.push({ jobs: [n.id], text: `${b} -> ${n.id} (${b} is outside this DAG)` })
      else if (up.id !== n.id) field.set(up.id, 'afterBranches')
    }
    for (const d of n.dependsOn) field.set(d, 'dependsOn')
    for (const [upId, via] of field) {
      const up = byId.get(upId)
      if (up === undefined) continue
      const overlap = classify(up, n)
      if (overlap.kind === 'linked') continue
      if (overlap.kind === 'unknown') {
        unknown.push({ jobs: [upId, n.id], text: `${upId} -> ${n.id} (${overlap.reason})` })
        continue
      }
      const unseen = overlap.untracked.length
        ? `; not in the import graph yet: ${overlap.untracked.join(', ')}`
        : ''
      hints.push({
        code: 'ZERO_OVERLAP_EDGE',
        jobs: [upId, n.id],
        hint: `${upId} -> ${n.id} leases share no file and no direct import${unseen}; drop ${upId} from ${n.id}'s ${via}, or state in ${n.id}'s brief what it needs from ${upId} (a type, a behaviour, a migration order)`,
      })
    }
  }
  if (unknown.length)
    hints.push({
      code: 'LEASE_OVERLAP_UNKNOWN',
      jobs: [...new Set(unknown.flatMap(u => u.jobs))],
      hint: `lease overlap unknown, not judged: ${unknown.map(u => u.text).join('; ')}`,
    })
  return hints
}

const dirOf = (file: string): string => file.slice(0, Math.max(0, file.lastIndexOf('/')))

/**
 * A small step that could be its upstream's PR: one upstream, at most one direct waiter (its one downstream-visible
 * purpose), and every leased file inside the upstream's lease or in a directory it leases from. An independent pair is
 * left to ZERO_OVERLAP_EDGE, and a fold that would itself be an oversized blocker is not suggested.
 */
function foldHints(
  nodes: readonly DagLintNode[],
  byId: ReadonlyMap<string, DagLintNode>,
  opts: DagLintCliOpts,
  chains: readonly DagParallelismHint[],
  classify: OverlapClassifier,
): DagParallelismHint[] {
  if (opts.targetBranch !== null) return []
  const foldable = (n: DagLintNode): boolean =>
    n.kind === 'job' && n.job?.mode === 'implement' && !n.targetBranch && Boolean(n.lease?.length)
  const byStream = new Map(nodes.map(n => [n.job?.stream ?? n.id, n.id]))
  const ups = new Map(nodes.map(n => [n.id, waitUpstreams(n, byStream)]))
  const waiters = new Map<string, number>()
  for (const u of [...ups.values()].flat()) waiters.set(u, (waiters.get(u) ?? 0) + 1)
  const hints: DagParallelismHint[] = []
  for (const n of nodes) {
    const [upId, ...rest] = ups.get(n.id)!
    const up = upId === undefined ? undefined : byId.get(upId)
    if (up === undefined || rest.length || !foldable(n) || !foldable(up)) continue
    if ((n.afterBranches ?? []).some(b => !byStream.has(streamKeyOf(b)))) continue // a second, external upstream
    if ((waiters.get(n.id) ?? 0) > 1 || n.lease!.some(isGlob)) continue
    if (chains.some(c => c.jobs.includes(up.id) && c.jobs.includes(n.id))) continue
    const files = normalized(n.lease!)
    const upLease = normalized(up.lease!)
    const upDirs = new Set(upLease.filter(f => !isGlob(f)).map(dirOf))
    if (!files.every(f => upDirs.has(dirOf(f)) || fileInLease(f, upLease))) continue
    if (productionFileCount([...upLease, ...files]) > MAX_BLOCKER_PRODUCTION_FILES) continue
    if (classify(up, n).kind === 'independent') continue
    hints.push({
      code: 'UNCOALESCED_CUTOVER_CHAIN',
      jobs: [up.id, n.id],
      hint: `${n.id} waits only on ${up.id} and its lease sits inside or next to ${up.id}'s; fold ${n.id} into ${up.id}'s branch agents/${up.job!.stream} as one PR to save a merge-train gate`,
    })
  }
  return hints
}

/** Advisory lint over a parsed `--dag` (never throws on a valid DAG, never blocks); its only I/O is the graph port. */
export function lintDagParallelism(
  dag: readonly DagLintNode[],
  cliOpts: DagLintCliOpts,
): DagParallelismHint[] {
  const byId = new Map(dag.map(n => [n.id, n]))
  const classify = overlapClassifier(cliOpts.loadImportGraph)
  const chains = cutoverChainHints(dag, cliOpts)
  return [
    ...sharedGlobHints(dag, byId),
    ...redundantDepHints(dag, byId),
    ...zeroOverlapHints(dag, byId, classify),
    ...chains,
    ...foldHints(dag, byId, cliOpts, chains, classify),
  ]
}

export const formatDagParallelismHint = (h: DagParallelismHint): string =>
  `[kovo-dispatch] DAG_PARALLELISM_HINT code=${h.code} jobs=${h.jobs.join(',')} hint=${JSON.stringify(h.hint)}`

/** Serial waves a DAG may chain before an interface-first Wave 0 split pays off (COUNCIL-WAVE-SPEED a). */
const MAX_SERIAL_HOPS = 3 // kovo-cap: render:lane=dag-parallelism-gate (fail-closed pre-launch; --allow-deep-dag overrides)
/** A blocker with this many transitive waiters is on the shared critical path. */
const MIN_BLOCKER_WAITERS = 2
/** Production files (src/ or scripts/ lease entries) a shared blocker may lease before it is advised to split. */
const MAX_BLOCKER_PRODUCTION_FILES = 5 // kovo-cap: render:lane=dag-parallelism-gate (fail-closed pre-launch; --allow-deep-dag overrides)
/** CLI-wide `--after-branch` count that gates every node on unrelated branches (COUNCIL-WAVE-SPEED b). */
const MIN_COARSE_AFTER_BRANCHES = 2

export interface DagCriticalPathJob {
  readonly id: string
  /** Serial waves up to and including this job (a root is 1). */
  readonly depth: number
  /** Jobs that transitively wait on this job (dependsOn, leaseWait or in-DAG afterBranches). */
  readonly downstreamWaiterCount: number
  /** Distinct lease entries under `src/` or `scripts/`. */
  readonly productionLeaseFiles: number
  readonly onCriticalPath: boolean
}

export interface DagCriticalPathAnalysis {
  /** Jobs on the longest wait chain (0 for an empty DAG); each job is one serial hop. */
  readonly criticalPathDepth: number
  /** That chain, root first (input order breaks ties). */
  readonly criticalPathIds: readonly string[]
  /** Most distinct direct waiters on any single job. */
  readonly maxFanOut: number
  readonly jobs: readonly DagCriticalPathJob[]
  readonly warnings: readonly DagParallelismHint[]
}

/** In-DAG upstream ids of `n` over every wait edge kind, deduplicated in declaration order. */
function waitUpstreams(n: DagLintNode, byStream: ReadonlyMap<string, string>): string[] {
  const viaBranch = (n.afterBranches ?? []).flatMap(b => {
    const id = byStream.get(streamKeyOf(b))
    return id === undefined ? [] : [id] // an external branch is a landing gate, not an in-DAG hop
  })
  return [...new Set([...n.dependsOn, ...(n.leaseWait ?? []), ...viaBranch])].filter(
    u => u !== n.id,
  )
}

/** Kahn order over the wait graph; a wait cycle is a guaranteed deadlock, so it fails fast. */
function topoOrder(
  dag: readonly DagLintNode[],
  ups: ReadonlyMap<string, readonly string[]>,
): string[] {
  const indeg = new Map(dag.map(n => [n.id, ups.get(n.id)!.length]))
  const downs = new Map<string, string[]>(dag.map(n => [n.id, []]))
  for (const n of dag) for (const u of ups.get(n.id)!) downs.get(u)!.push(n.id)
  const order: string[] = []
  const ready = dag.filter(n => indeg.get(n.id) === 0).map(n => n.id)
  while (ready.length) {
    const id = ready.shift()!
    order.push(id)
    for (const d of downs.get(id)!) {
      const left = indeg.get(d)! - 1
      indeg.set(d, left)
      if (left === 0) ready.push(d)
    }
  }
  if (order.length !== dag.length) {
    const stuck = dag.filter(n => !order.includes(n.id)).map(n => n.id)
    throw new Error(
      `DAG wait-edge cycle (dependsOn/leaseWait/afterBranches) among: ${stuck.join(', ')}`,
    )
  }
  return order
}

const productionFileCount = (lease: readonly string[] | undefined): number =>
  new Set((lease ?? []).filter(f => f.startsWith('src/') || f.startsWith('scripts/'))).size

/**
 * Pure, deterministic critical-path analysis over a parsed `--dag` (COUNCIL-WAVE-SPEED a + b): wait edges are
 * `dependsOn`, `leaseWait` and per-node `afterBranches` naming a DAG node's stream. Its structural warnings are
 * enforced pre-launch by `dagParallelismGate` (ENCODE-ANTI-SEQUENCING a).
 */
export function analyzeDagCriticalPath(
  dag: readonly DagLintNode[],
  cliAfterBranches: readonly string[] = [],
): DagCriticalPathAnalysis {
  const known = new Set(dag.map(n => n.id))
  const byStream = new Map<string, string>()
  for (const n of dag) byStream.set(n.job?.stream ?? n.id, n.id)
  const ups = new Map(dag.map(n => [n.id, waitUpstreams(n, byStream).filter(u => known.has(u))]))
  const order = topoOrder(dag, ups)
  const depth = new Map<string, number>()
  const via = new Map<string, string>()
  for (const id of order) {
    let best = 0
    for (const u of ups.get(id)!) {
      const d = depth.get(u)!
      if (d > best) {
        best = d
        via.set(id, u)
      }
    }
    depth.set(id, best + 1)
  }
  let tail: string | undefined
  for (const n of dag) if (tail === undefined || depth.get(n.id)! > depth.get(tail)!) tail = n.id
  const path: string[] = []
  for (let c = tail; c !== undefined; c = via.get(c)) path.unshift(c)
  const onPath = new Set(path)

  const downs = new Map<string, string[]>(dag.map(n => [n.id, []]))
  for (const n of dag) for (const u of ups.get(n.id)!) downs.get(u)!.push(n.id)
  const waiters = new Map<string, ReadonlySet<string>>()
  for (const id of [...order].reverse()) {
    const acc = new Set<string>()
    for (const d of downs.get(id)!) {
      acc.add(d)
      for (const w of waiters.get(d)!) acc.add(w)
    }
    waiters.set(id, acc)
  }
  const jobs = dag.map(n => ({
    id: n.id,
    depth: depth.get(n.id)!,
    downstreamWaiterCount: waiters.get(n.id)!.size,
    productionLeaseFiles: productionFileCount(n.lease),
    onCriticalPath: onPath.has(n.id),
  }))

  const warnings: DagParallelismHint[] = []
  if (path.length > MAX_SERIAL_HOPS)
    warnings.push({
      code: 'CRITICAL_PATH_TOO_DEEP',
      jobs: path,
      hint: `critical path ${path.join(' -> ')} is ${path.length} serial hops (> ${MAX_SERIAL_HOPS}); split an interface-first Wave 0 contract job (types/ports/fixtures) so Wave 1 consumers code in parallel against it`,
    })
  for (const j of jobs)
    if (
      j.downstreamWaiterCount >= MIN_BLOCKER_WAITERS &&
      j.productionLeaseFiles > MAX_BLOCKER_PRODUCTION_FILES
    )
      warnings.push({
        code: 'OVERSIZED_CRITICAL_BLOCKER',
        jobs: [j.id],
        hint: `${j.id} blocks ${j.downstreamWaiterCount} downstream jobs while leasing ${j.productionLeaseFiles} production files (> ${MAX_BLOCKER_PRODUCTION_FILES}); land a narrow contract slice first and move the rest beside its waiters`,
      })
  if (cliAfterBranches.length >= MIN_COARSE_AFTER_BRANCHES && dag.length >= 2)
    warnings.push({
      code: 'COARSE_AFTER_BRANCH_BARRIER',
      jobs: dag.map(n => n.id),
      hint: `CLI --after-branch ${cliAfterBranches.join(',')} gates all ${dag.length} DAG jobs; move each branch onto the nodes that need it as per-node "afterBranches" so the rest start now`,
    })
  return {
    criticalPathDepth: path.length,
    criticalPathIds: path,
    maxFanOut: Math.max(0, ...dag.map(n => downs.get(n.id)!.length)),
    jobs,
    warnings,
  }
}

/** Compact `--dry-run` table: one header line, then one row per job (critical-path jobs marked `*`). */
export function formatCriticalPathSummary(a: DagCriticalPathAnalysis): string {
  const head = `[kovo-dispatch] DAG_CRITICAL_PATH depth=${a.criticalPathDepth} max_fan_out=${a.maxFanOut} path=${a.criticalPathIds.join(' -> ') || '-'}`
  const w = Math.max(2, ...a.jobs.map(j => j.id.length))
  const row = (c: string, id: string, depth: string, waiters: string, prod: string) =>
    `[kovo-dispatch]   ${c} ${id.padEnd(w)}  ${depth.padStart(5)}  ${waiters.padStart(7)}  ${prod.padStart(10)}`
  return [
    head,
    row(' ', 'id', 'depth', 'waiters', 'prod_files'),
    ...a.jobs.map(j =>
      row(
        j.onCriticalPath ? '*' : ' ',
        j.id,
        String(j.depth),
        String(j.downstreamWaiterCount),
        String(j.productionLeaseFiles),
      ),
    ),
  ].join('\n')
}

/** Pre-launch rejection code (exit 2) for a DAG whose critical-path analysis carries a structural violation. */
export const DAG_PARALLELISM_VIOLATION = 'DAG_PARALLELISM_VIOLATION'
export const ALLOW_DEEP_DAG_FLAG = '--allow-deep-dag'
export const ALLOW_DEEP_DAG_REASON_KEY = 'allowDeepDagReason'
/** Audited-reason floor: a real reason, not a placeholder. */
export const ALLOW_DEEP_DAG_REASON_MIN_CHARS = 8

/** Structural sequencing codes that block a launch (the per-pair lint hints stay advisory). */
const BLOCKING_CODES: ReadonlySet<DagParallelismHintCode> = new Set([
  'CRITICAL_PATH_TOO_DEEP',
  'OVERSIZED_CRITICAL_BLOCKER',
  'COARSE_AFTER_BRANCH_BARRIER',
])

const REMEDIATION: Readonly<Record<string, string>> = {
  CRITICAL_PATH_TOO_DEEP:
    'drop dependsOn/afterBranches edges a job does not need (a disjoint lease needs no wait), or split an ' +
    'interface-first Wave 0 contract job so the chain is <= 3 hops',
  OVERSIZED_CRITICAL_BLOCKER:
    'split the blocker into a narrow contract slice (<= 5 src/scripts files) that its waiters depend on, and ' +
    'move the remaining files into a sibling job nobody waits on',
  COARSE_AFTER_BRANCH_BARRIER:
    'replace the CLI-wide --after-branch with per-node "afterBranches" on only the jobs whose lease overlaps ' +
    'that branch',
}

/**
 * Job ids `reason` names as whole words (`a` is not named by `a-2` or by `scan`). A manifest id may itself end in
 * `.` or `-`, so trailing punctuation is dropped only until the word is one of the DAG's `ids`: each word names at
 * most one job, the longest match (`a-` names job `a-` when it exists, else job `a`).
 */
function namedIds(reason: string, ids: ReadonlySet<string>): ReadonlySet<string> {
  const named = new Set<string>()
  for (const raw of reason.split(/[^\w.-]+/)) {
    let word = raw.replace(/^[.-]+/, '')
    while (!ids.has(word) && /[.-]$/.test(word)) word = word.slice(0, -1)
    if (ids.has(word)) named.add(word)
  }
  return named
}

const shellQuote = (s: string): string => `'${s.replaceAll("'", `'\\''`)}'`

export type DagParallelismGate =
  | { readonly kind: 'clean' }
  | { readonly kind: 'override'; readonly line: string }
  | { readonly kind: 'reject'; readonly message: string }

/**
 * Fail-closed pre-launch verdict over `analyzeDagCriticalPath` (ENCODE-ANTI-SEQUENCING a). `reason` is the
 * `--allow-deep-dag` / manifest `"allowDeepDagReason"` text; a present reason is judged even on a clean DAG so a
 * malformed override never lingers silently. An override must name every job id the violations flag, so a reason
 * written for one chain never covers another.
 */
export function dagParallelismGate(
  analysis: DagCriticalPathAnalysis,
  reason: string | undefined,
): DagParallelismGate {
  if (reason !== undefined && reason.trim().length < ALLOW_DEEP_DAG_REASON_MIN_CHARS) {
    return {
      kind: 'reject',
      message:
        `${DAG_PARALLELISM_VIOLATION}: ${ALLOW_DEEP_DAG_FLAG} / "${ALLOW_DEEP_DAG_REASON_KEY}" needs a reason of >= ` +
        `${ALLOW_DEEP_DAG_REASON_MIN_CHARS} chars (got ${JSON.stringify(reason.trim())})`,
    }
  }
  const violations = analysis.warnings.filter(w => BLOCKING_CODES.has(w.code))
  if (!violations.length) return { kind: 'clean' }
  const codes = [...new Set(violations.map(v => v.code))].join(',')
  const flagged = [...new Set(violations.flatMap(v => v.jobs))]
  if (reason !== undefined) {
    const named = namedIds(reason, new Set(analysis.jobs.map(j => j.id)))
    const missing = flagged.filter(id => !named.has(id))
    if (missing.length) {
      const fixed = `${reason.trim()} (also overrides: ${missing.join(', ')})`
      return {
        kind: 'reject',
        message:
          `${DAG_PARALLELISM_VIOLATION}: ${ALLOW_DEEP_DAG_FLAG} / "${ALLOW_DEEP_DAG_REASON_KEY}" must name every job it ` +
          `overrides; missing ${missing.join(', ')}\n` +
          violations.map(v => `  - ${v.code} [${v.jobs.join(', ')}]: ${v.hint}\n`).join('') +
          `    fix: if the reason holds for them too, pass ${ALLOW_DEEP_DAG_FLAG} ${shellQuote(fixed)} or set ` +
          `"${ALLOW_DEEP_DAG_REASON_KEY}": ${JSON.stringify(fixed)}`,
      }
    }
    return {
      kind: 'override',
      line: `[kovo-dispatch] DAG_PARALLELISM_OVERRIDE codes=${codes} reason=${JSON.stringify(reason.trim())}`,
    }
  }
  const lines = violations.map(
    v => `  - ${v.code} [${v.jobs.join(', ')}]: ${v.hint}\n    fix: ${REMEDIATION[v.code]}`,
  )
  return {
    kind: 'reject',
    message:
      `${DAG_PARALLELISM_VIOLATION}: the DAG serializes work the merge train could run in parallel ` +
      `(critical path ${analysis.criticalPathIds.join(' -> ')}, ${analysis.criticalPathDepth} hops)\n` +
      `${lines.join('\n')}\n  A genuinely unavoidable serial cutover: pass ${ALLOW_DEEP_DAG_FLAG} "${flagged.join(', ')}: <reason>" ` +
      `or set "${ALLOW_DEEP_DAG_REASON_KEY}" in the manifest object (>= ${ALLOW_DEEP_DAG_REASON_MIN_CHARS} chars, names ` +
      `every flagged job id, audited).`,
  }
}

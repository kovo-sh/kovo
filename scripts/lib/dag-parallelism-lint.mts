/**
 * ENCODE-DAG-SPEED-POLICY (a + b): advisory `--dag` critical-path lint + the non-kernel Claude implement effort default.
 *
 * `lintDagParallelism` is pure and purely advisory: kovo-dispatch prints each hint as one
 * `[kovo-dispatch] DAG_PARALLELISM_HINT ...` stderr line (and `--dag --dry-run --json` carries them as
 * `dagParallelismHints`); it never blocks a dispatch.
 */

import { streamKeyOf } from './merge-train-stream-key.mts'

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
}

export type DagParallelismHintCode =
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

export interface DagLintCliOpts {
  readonly targetBranch: string | null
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

/** Pure advisory lint over a parsed `--dag` (never throws on a valid DAG, never blocks). */
export function lintDagParallelism(
  dag: readonly DagLintNode[],
  cliOpts: DagLintCliOpts,
): DagParallelismHint[] {
  const byId = new Map(dag.map(n => [n.id, n]))
  return [
    ...sharedGlobHints(dag, byId),
    ...redundantDepHints(dag, byId),
    ...cutoverChainHints(dag, cliOpts),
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
/** Same audited-reason floor as `--sync-kernel-review-reason`. */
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

export type DagParallelismGate =
  | { readonly kind: 'clean' }
  | { readonly kind: 'override'; readonly line: string }
  | { readonly kind: 'reject'; readonly message: string }

/**
 * Fail-closed pre-launch verdict over `analyzeDagCriticalPath` (ENCODE-ANTI-SEQUENCING a). `reason` is the
 * `--allow-deep-dag` / manifest `"allowDeepDagReason"` text; a present reason is judged even on a clean DAG so a
 * malformed override never lingers silently.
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
  if (reason !== undefined) {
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
      `${lines.join('\n')}\n  A genuinely unavoidable serial cutover: pass ${ALLOW_DEEP_DAG_FLAG} "<reason>" or set ` +
      `"${ALLOW_DEEP_DAG_REASON_KEY}" in the manifest object (>= ${ALLOW_DEEP_DAG_REASON_MIN_CHARS} chars, audited).`,
  }
}

/** DAG non-kernel Claude implement jobs default to this effort when neither the job nor the CLI names one. */
export const DAG_NON_KERNEL_IMPLEMENT_EFFORT = 'medium'

export interface DagEffortInput {
  readonly inDag: boolean
  readonly mode: string
  readonly claude: boolean
  readonly jobEffort: string | undefined
  readonly cliEffort: string | undefined
  readonly allowKernel: boolean
  readonly kernelReview: boolean
}

/** The CLI-level effort a job plan sees: explicit job/CLI effort, kernel and codex/agy jobs keep the old resolution. */
export function dagDefaultEffort(i: DagEffortInput): string | undefined {
  if (i.cliEffort !== undefined || i.jobEffort !== undefined) return i.cliEffort
  if (!i.inDag || i.mode !== 'implement' || !i.claude || i.allowKernel || i.kernelReview)
    return i.cliEffort
  return DAG_NON_KERNEL_IMPLEMENT_EFFORT
}

/**
 * pool-placement-spread: rank-only placement spreading for scripts/pool-scheduler.mjs `selectNode` (every placement
 * path: `pick`, pool-daemon, run-batch / kovo-dispatch --dag, warm-farm placement).
 *
 * Burst stampede: the pool-leases transaction already folds every live lease into headroom, but SCHEDULER-TURBO bills
 * a Claude worker lease I/O-bound (0.5 core / 2 GiB, ~1.8% of a 32-core node). When one node starts more than
 * NEAR_TIE_RATIO ahead, a burst of N simultaneous Claude jobs piles onto it before its headroom ever drops into the
 * near-tie band. The rank penalty here lowers a node's RANKING by `leaseSpreadPenalty(fleet size)` per live lease on it
 * (at least one fleet share, so a 3-6 job burst round-robins across the fleet even when one node starts ~15% freer),
 * by its container occupancy (active ephemeral containers / registered ceiling) for EVERY job kind, and by
 * BENCHMARK_HEADROOM_PENALTY per active benchmark process (BENCHMARK_PROGRAMS) for BENCHMARK_AVERSE_KINDS, and by its
 * live CPU pressure (pool-cpu-pressure-rank `cpuPressureRankPenalty`: sustained `some` CPU stall share, run-queue
 * oversubscription) for every job kind.
 *
 * Admission is never changed: the unpenalized selection decides place vs wait, and the penalty only re-ranks the
 * nodes that fit unpenalized (a headless decision only among headless nodes): it is subtracted from each fitting
 * node's real headroom ratio, so it can never turn an admitted placement into a wait. The returned decision reports
 * the chosen node's real (unpenalized) headroom.
 *
 * Benchmark census: `countBenchmarkProcesses` (local `ps` text) and REMOTE_BENCH_PROC_AWK (remote probe) are kept in
 * parity. Both classify by the program operand after launchers (node/npx/tsx/env/shells). Inline payloads (`sh -c`,
 * `node -e`) are opaque, and the census is deduplicated by process group.
 */

import { cpuPressureRankPenalty } from './pool-cpu-pressure-rank.mts'

/** Probed node state (pool-scheduler probeLocal / probeRemote); only the fields read here are typed. */
export type PoolNode = {
  name: string
  benchmarkProcs?: number | null
  /** Phantom live leases of a soft placement affinity (codex-headroom-spill `withCodexSoftAffinity`). */
  softAffinityLeases?: number
  [field: string]: unknown
}
/**
 * In-flight fold of one node (pool-headroom leaseInflight). `gates` counts its live GATE_JOB_KINDS leases; folds
 * built without the lease ledger (pool-scheduler `inflightLoad`) carry none. `mergeGates` / `trainChecks`: its live
 * `merge-gate` / `merge-train-check` leases.
 */
export type Inflight = {
  cores: number
  ramGb: number
  jobs: number
  readonly gates?: number
  readonly mergeGates?: number
  readonly trainChecks?: number
  readonly cpuFloorJobs?: number
}
type Headroom = { effectiveFreeRatio: number }
type Decision = {
  action: 'place' | 'wait'
  node?: string
  rejected?: unknown[]
  [field: string]: unknown
}
type HeadroomLib = {
  NEAR_TIE_RATIO: number
  computeHeadroom: (node: PoolNode, inflight?: Inflight) => Headroom
  selectNodeForProfile: (
    nodes: PoolNode[],
    prof: object,
    inflightByNode: Record<string, Inflight>,
    opts: Record<string, unknown>,
  ) => Decision
}
// pool-headroom.mjs ships no typings (tsconfig has no allowJs): load it through a typed dynamic import.
const HEADROOM_LIB = new URL('./pool-headroom.mjs', import.meta.url).href
// pool-disk-quota.mjs (untyped, already in pool-headroom's import graph): the registered container ceiling per node.
// One await for both: an extra top-level await step reorders the pool-scheduler <-> kovo-dispatch import cycle.
const DISK_QUOTA_LIB = new URL('./pool-disk-quota.mjs', import.meta.url).href
const [{ NEAR_TIE_RATIO, computeHeadroom, selectNodeForProfile }, { maxActiveContainersFor }] =
  (await Promise.all([import(HEADROOM_LIB), import(DISK_QUOTA_LIB)])) as [
    HeadroomLib,
    { maxActiveContainersFor: (node: PoolNode) => number },
  ]

/** Benchmark harness programs (script basename, suffix stripped) that saturate a node for their whole run. */
export const BENCHMARK_PROGRAMS = Object.freeze([
  'arena-race',
  'experiment-smoke',
  'bench-proof-feasibility-gate',
  'proof-gt-org-bench',
])
/** Headroom-rank penalty per active benchmark process for BENCHMARK_AVERSE_KINDS. */
export const BENCHMARK_HEADROOM_PENALTY = 0.2
/** Job kinds that strongly prefer idle nodes over benchmark-heavy ones. */
export const BENCHMARK_AVERSE_KINDS = Object.freeze(['coding-worker', 'merge-gate', 'code-audit'])
/** Floor of the headroom-rank penalty per live placement lease on a node. */
export const LEASE_SPREAD_PENALTY = 0.1

/** Per-lease rank penalty for a fleet of `nodeCount` candidates: one fleet share, never below LEASE_SPREAD_PENALTY. */
export function leaseSpreadPenalty(nodeCount: number): number {
  return Math.max(LEASE_SPREAD_PENALTY, 1 / Math.max(2, Number(nodeCount) || 0))
}

/** Live gate-class leases (pool-headroom GATE_JOB_KINDS) in one node's in-flight fold (0 when unfolded). */
export function liveGateLeases(inflight: Inflight | undefined): number {
  const gates = Number(inflight?.gates)
  return Number.isInteger(gates) && gates > 0 ? gates : 0
}

const finiteNum = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null

/** Active ephemeral containers over the node's registered container ceiling (0 when unprobed), in [0, 1]. */
export function containerOccupancy(node: PoolNode): number {
  const active = finiteNum(node.activeEphemeralContainers) ?? finiteNum(node.activeContainers) ?? 0
  const ceiling = maxActiveContainersFor(node)
  return ceiling > 0 ? Math.min(1, Math.max(0, active / ceiling)) : 0
}

const LAUNCHER_RE = /^(?:node|nodejs|npx|tsx|env|bash|sh|dash|zsh)$/
const INLINE_FLAG_RE = /^(?:-[A-Za-z]*c[A-Za-z]*|-e|-p|--eval|--print)$/
const VALUE_FLAG_RE = /^(?:-r|--require|--import|--loader|--experimental-loader)$/
const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/
const STRUCTURED_LINE_RE = /^(\d+)\s+([A-Za-z<+]+)\s+(?:(\d+)\s+)?(\S.*)$/
const programName = (tok: string) =>
  String(tok)
    .replace(/.*\//, '')
    .replace(/\.(?:sh|mjs|cjs|js|ts)$/, '')

/** True when one whitespace-split `ps` args vector runs a BENCHMARK_PROGRAMS script (possibly via launchers). */
export function isBenchmarkArgs(tokens: string[]): boolean {
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.startsWith('-')) {
      if (INLINE_FLAG_RE.test(t)) return false
      if (VALUE_FLAG_RE.test(t)) i++
      continue
    }
    if (ENV_ASSIGN_RE.test(t)) continue
    const name = programName(t)
    if (BENCHMARK_PROGRAMS.includes(name)) return true
    if (!LAUNCHER_RE.test(name)) return false
  }
  return false
}

/** Benchmark process groups in `ps -eo pgid=,stat=,etimes=,args=` output (zombie/stopped and probe lines skipped). */
export function countBenchmarkProcesses(psText: string): number {
  const groups = new Set<string>()
  String(psText)
    .split('\n')
    .forEach((raw, idx) => {
      const line = raw.trim()
      if (!line || line.includes('KOVO_POOL_PROBE')) return
      const m = STRUCTURED_LINE_RE.exec(line)
      const group = m ? m[1] : `line:${idx}`
      if ((m && /^[ZT]/.test(m[2])) || groups.has(group)) return
      if (isBenchmarkArgs((m ? m[4] : line).split(/\s+/))) groups.add(group)
    })
  return groups.size
}

const awkStr = (v: string) => `"${v}"`
/** POSIX awk port of countBenchmarkProcesses (prints the group count). Exported for hermetic parity tests. */
export const REMOTE_BENCH_PROC_AWK = [
  `BEGIN{${BENCHMARK_PROGRAMS.map(p => `B[${awkStr(p)}]=1`).join(';')}}`,
  '/KOVO_POOL_PROBE/{next}',
  '{if($1~/^[0-9]+$/&&$2~/^[A-Za-z<+]+$/&&NF>2){g=$1;s=3;if($2~/^[ZT]/)next;if($3~/^[0-9]+$/&&NF>3)s=4}',
  'else{g="line:" NR;s=1}',
  'if(g in seen)next',
  'for(i=s;i<=NF;i++){t=$i',
  'if(t~/^-/){if(t~/^(-[A-Za-z]*c[A-Za-z]*|-e|-p|--eval|--print)$/)break',
  'if(t~/^(-r|--require|--import|--loader|--experimental-loader)$/)i++;continue}',
  'if(t~/^[A-Za-z_][A-Za-z0-9_]*=/)continue',
  'b=t;sub(/.*\\//,"",b);sub(/\\.(sh|mjs|cjs|js|ts)$/,"",b)',
  'if(b in B){seen[g]=1;n++;break}',
  'if(b!~/^(node|nodejs|npx|tsx|env|bash|sh|dash|zsh)$/)break}}',
  'END{print n+0}',
].join('\n')

/** Parse the remote benchmark-count field: a non-negative integer, else null (unknown: never penalized). */
export function parseBenchmarkField(value: number): number | null {
  return Number.isInteger(value) && value >= 0 ? value : null
}

/**
 * Rank penalty (headroom ratio) of `node` for `jobKind` given its live in-flight fold `{ jobs, gates }` among
 * `nodeCount` candidates: lease spread (live leases plus the node's soft-affinity `softAffinityLeases`, each live gate
 * lease counted a second time) + container occupancy (every kind) + benchmark aversion (BENCHMARK_AVERSE_KINDS) +
 * live CPU pressure (every kind, pool-cpu-pressure-rank).
 * A gate lease's billed CPU decays to 0 after LAUNCH_CPU_DECAY_MS while its shards keep the node busy for the gate's
 * whole life, so its extra fleet share keeps a gate-holding node ranked behind idle siblings after the decay.
 */
export function placementRankPenalty(
  node: PoolNode,
  jobKind: unknown,
  inflight: Inflight | undefined,
  nodeCount: number,
): number {
  const leases =
    (Number(inflight?.jobs) || 0) +
    liveGateLeases(inflight) +
    (finiteNum(node?.softAffinityLeases) ?? 0)
  const bench = BENCHMARK_AVERSE_KINDS.some(k => k === jobKind)
    ? Number(node?.benchmarkProcs) || 0
    : 0
  return (
    leases * leaseSpreadPenalty(nodeCount) +
    containerOccupancy(node) +
    bench * BENCHMARK_HEADROOM_PENALTY +
    cpuPressureRankPenalty(node)
  )
}

/** One node that fits unpenalized, scored for the rank pass (`score` = its real headroom less its rank penalty). */
type Scored = {
  node: PoolNode
  order: number
  score: number
  activeSlots: number
  inflightCores: number
  placedAt: number
  cpuFloorJobs: number
}

const finiteOr0 = (v: unknown) => finiteNum(v) ?? 0

/**
 * selectNodeForProfile plus the rank-only spread: admission (place vs wait, eligibility) is the unpenalized decision;
 * among the nodes that fit unpenalized, the highest `effectiveFreeRatio - placementRankPenalty` wins (scores within
 * NEAR_TIE_RATIO of the best tie-break like selectNodeForProfile: fewer active slots, least recently placed, fewer
 * in-flight cores, list order). The penalty only ranks, so it never turns an admitted placement into a wait and never
 * falls back to the unpenalized pick. `opts.evenly`: only the fitting nodes with the fewest live `cpuFloor` leases are
 * ranked, so many alike jobs spread by count, whatever else makes one node freer.
 */
export function selectWithPlacementSpread(
  nodes: PoolNode[],
  prof: object,
  jobKind: unknown,
  inflightByNode: Record<string, Inflight> = {},
  opts: Record<string, unknown> = {},
): Decision {
  const base = selectNodeForProfile(nodes, prof, inflightByNode, opts)
  if (base.action !== 'place') return base
  const penalty = new Map(
    nodes.map(n => [
      n.name,
      placementRankPenalty(n, jobKind, inflightByNode?.[n.name], nodes.length),
    ]),
  )
  if (![...penalty.values()].some(p => p > 0)) return base
  // Rank-only: a headless decision never spreads onto an interactive node (the coordinator desktop stays free).
  const headless = nodes.find(n => n.name === base.node)?.interactive !== true
  const lastPlacedAt = (opts.lastPlacedAt ?? {}) as Record<string, unknown>
  const scored: Scored[] = []
  nodes.forEach((n, order) => {
    if (headless && n.interactive === true) return
    // The single-node decision is the real (gate-core-reserve folded) headroom selectNodeForProfile ranks by.
    const single = selectNodeForProfile([n], prof, inflightByNode, opts)
    if (single.action !== 'place') return
    const h = (single.headroom ?? {}) as Record<string, unknown>
    scored.push({
      node: n,
      order,
      score: finiteOr0(single.effectiveFreeRatio) - (penalty.get(n.name) ?? 0),
      activeSlots: finiteOr0(h.activeSlots),
      inflightCores: finiteOr0(h.inflightCores),
      placedAt: finiteOr0(lastPlacedAt[n.name]),
      cpuFloorJobs: finiteOr0(inflightByNode?.[n.name]?.cpuFloorJobs),
    })
  })
  if (scored.length === 0) return base
  const fewest = Math.min(...scored.map(s => s.cpuFloorJobs))
  const ranked = opts.evenly === true ? scored.filter(s => s.cpuFloorJobs === fewest) : scored
  const top = Math.max(...ranked.map(s => s.score))
  const chosen = ranked
    .filter(s => top - s.score <= NEAR_TIE_RATIO + 1e-9)
    .sort(
      (a, b) =>
        a.activeSlots - b.activeSlots ||
        a.placedAt - b.placedAt ||
        a.inflightCores - b.inflightCores ||
        a.order - b.order,
    )[0].node
  if (chosen.name === base.node) return base
  const headroom = computeHeadroom(chosen, inflightByNode?.[chosen.name])
  return {
    action: 'place',
    node: chosen.name,
    local: !!chosen.local,
    ...(chosen.host ? { host: chosen.host } : {}),
    effectiveFreeRatio: headroom.effectiveFreeRatio,
    headroom,
    rejected: base.rejected,
  }
}

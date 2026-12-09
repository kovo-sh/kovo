/**
 * pool-placement-spread: rank-only placement spreading for scripts/pool-scheduler.mjs `selectNode` (every placement
 * path: `pick`, pool-daemon, run-batch / kovo-dispatch --dag, warm-farm placement).
 *
 * Burst stampede: the pool-leases transaction already folds every live lease into headroom, but SCHEDULER-TURBO bills
 * a Claude worker lease I/O-bound (0.5 core / 2 GiB, ~1.8% of a 32-core node). When one node starts more than
 * NEAR_TIE_RATIO ahead, a burst of N simultaneous Claude jobs piles onto it before its headroom ever drops into the
 * near-tie band. The rank penalty here lowers a node's RANKING by one near-tie band per live lease on it, and by
 * BENCHMARK_HEADROOM_PENALTY per active benchmark process (arena-race / experiment-smoke) for BENCHMARK_AVERSE_KINDS.
 *
 * Admission is never changed: the unpenalized selection decides place vs wait, and the penalty only re-ranks the
 * nodes that fit unpenalized. If no node fits after the penalty, the unpenalized decision stands. The returned
 * decision reports the chosen node's real (unpenalized) headroom.
 *
 * Benchmark census: `countBenchmarkProcesses` (local `ps` text) and REMOTE_BENCH_PROC_AWK (remote probe) are kept in
 * parity. Both classify by the program operand after launchers (node/npx/tsx/env/shells). Inline payloads (`sh -c`,
 * `node -e`) are opaque, and the census is deduplicated by process group.
 */

import { NEAR_TIE_RATIO, computeHeadroom, selectNodeForProfile } from './pool-headroom.mjs'

/** Benchmark harness programs (script basename, suffix stripped) that saturate a node for their whole run. */
export const BENCHMARK_PROGRAMS = Object.freeze(['arena-race', 'experiment-smoke'])
/** Headroom-rank penalty per active benchmark process for BENCHMARK_AVERSE_KINDS. */
export const BENCHMARK_HEADROOM_PENALTY = 0.2
/** Job kinds that strongly prefer idle nodes over benchmark-heavy ones. */
export const BENCHMARK_AVERSE_KINDS = Object.freeze(['coding-worker', 'merge-gate', 'code-audit'])
/** Headroom-rank penalty per live placement lease on a node (one near-tie band: bursts spread, never pile). */
export const LEASE_SPREAD_PENALTY = NEAR_TIE_RATIO

const LAUNCHER_RE = /^(?:node|nodejs|npx|tsx|env|bash|sh|dash|zsh)$/
const INLINE_FLAG_RE = /^(?:-[A-Za-z]*c[A-Za-z]*|-e|-p|--eval|--print)$/
const VALUE_FLAG_RE = /^(?:-r|--require|--import|--loader|--experimental-loader)$/
const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/
const STRUCTURED_LINE_RE = /^(\d+)\s+([A-Za-z<+]+)\s+(?:(\d+)\s+)?(\S.*)$/
const programName = tok =>
  String(tok)
    .replace(/.*\//, '')
    .replace(/\.(?:sh|mjs|cjs|js|ts)$/, '')

/** True when one whitespace-split `ps` args vector runs a BENCHMARK_PROGRAMS script (possibly via launchers). */
export function isBenchmarkArgs(tokens) {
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
export function countBenchmarkProcesses(psText) {
  const groups = new Set()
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

const awkStr = v => `"${v}"`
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
export function parseBenchmarkField(value) {
  return Number.isInteger(value) && value >= 0 ? value : null
}

/** Rank penalty (headroom ratio) of `node` for `jobKind` given its live in-flight fold `{ jobs }`. */
export function placementRankPenalty(node, jobKind, inflight) {
  const leases = Number(inflight?.jobs) || 0
  const bench = BENCHMARK_AVERSE_KINDS.includes(jobKind) ? Number(node?.benchmarkProcs) || 0 : 0
  return leases * LEASE_SPREAD_PENALTY + bench * BENCHMARK_HEADROOM_PENALTY
}

/** In-flight fold that lowers both CPU and RAM headroom ratios of `node` by `ratio` (rank pass only). */
function penalizedInflight(node, inflight, ratio) {
  const h = computeHeadroom(node, inflight)
  return {
    cores: (inflight?.cores ?? 0) + ratio * Math.max(0, h.usableCores),
    ramGb: (inflight?.ramGb ?? 0) + ratio * Math.max(0, h.usableRamGb),
    jobs: inflight?.jobs ?? 0,
  }
}

/**
 * selectNodeForProfile plus the rank-only spread: admission (place vs wait, eligibility) is the unpenalized decision;
 * among the nodes that fit unpenalized, the one with the best penalized headroom wins.
 */
export function selectWithPlacementSpread(nodes, prof, jobKind, inflightByNode = {}, opts = {}) {
  const base = selectNodeForProfile(nodes, prof, inflightByNode, opts)
  if (base.action !== 'place') return base
  const penalty = new Map(
    nodes.map(n => [n.name, placementRankPenalty(n, jobKind, inflightByNode?.[n.name])]),
  )
  if (![...penalty.values()].some(p => p > 0)) return base
  const fit = nodes.filter(
    n => selectNodeForProfile([n], prof, inflightByNode, opts).action === 'place',
  )
  const ranked = Object.fromEntries(
    fit.map(n => [n.name, penalizedInflight(n, inflightByNode?.[n.name], penalty.get(n.name))]),
  )
  const spread = selectNodeForProfile(fit, prof, ranked, { ...opts, minHeadroom: 0 })
  if (spread.action !== 'place' || spread.node === base.node) return base
  const chosen = fit.find(n => n.name === spread.node)
  const headroom = computeHeadroom(chosen, inflightByNode?.[chosen.name])
  return {
    ...spread,
    effectiveFreeRatio: headroom.effectiveFreeRatio,
    headroom,
    rejected: base.rejected,
  }
}

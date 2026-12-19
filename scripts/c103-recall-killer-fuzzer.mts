#!/usr/bin/env node
// @coord-callable: run C103 false-negative recall-killer mutation fuzzer
/**
 * C103 false-negative (recall-killer) mutation fuzzer (`$0`): the dual of `kernel-clean-twin-fuzzer.mts`.
 *
 * Seeds: the expanded, fail-closed seed pool (`tests/helpers/tp-scenarios/recall-fuzzer-seeds.ts`): every `active`,
 * runnable registry record and web archetype, their single-axis covering neighbours, and (with `--cassettes`) kernel-
 * confirmed Proof-GT cassette projections. Each seed whose unmutated twin pair passes the strict twin-cell judge (vuln
 * confirms, clean is a non-vacuous kernel rejection) re-runs both twins through the real-seam fast lane (seam pool ->
 * real broker + fact log -> `createCodingProveHost` -> untouched kernel) under every applicable wire-level
 * recall-killer mutation from `tests/helpers/tp-scenarios/recall-killer-mutators.ts` (base + extended library).
 *
 * Exit 0: every mutated clean twin stayed rejected (0 FP); recall-killer discoveries (vuln `confirmed: true -> false`,
 *         deduplicated by `(mutation, rejectCode, hop)`) are reported, never fatal.
 * Exit 1: a mutated clean twin confirmed (the 0.0% FP contract broke); stderr carries each `CLEAN_TWIN_FP` cell.
 * Exit 2: usage error, an unknown seed, an invalid (unreached / timed-out / structurally vacuous) mutant cell, a failed
 *         worker, or a vacuous run (no passing seed or zero fired mutants). A structurally vacuous clean cell whose vuln
 *         twin was rejected at the same gate is co-vacuous: printed as `UNSCORED_MUTANT` and counted, not fatal.
 *
 * Mutations: `--mutator <id|a+b>` (repeatable; `a+b` composes `a` inner, `b` outer), else every single mutator.
 *   `--pairwise`  every unordered pair `a+b` (registry order, `i < j`) plus every single unless `--pairs-only`.
 *   `--kway <k>`  every k-way combination (registry order) instead of the singles.
 *   `--sample <n> --seed <int>` (with `--pairwise` / `--kway`) draws `n` combinations with a seeded PRNG (deterministic).
 * Seeds: `--scenario <stem>` (repeatable; default every seed), `--registry-only` (registry source only: no covering
 *   neighbours, no cassettes), `--cassettes <path>` (Proof-GT cassette file / directory).
 * Execution: `--workers <n>` shards the seed-major `(seed, mutation)` units across child processes (internal
 *   `--shard <i>/<n>`; default 1, or `min(cpus, 16)` with `--pairwise` / `--kway`); `--cell-timeout-ms <ms>` fail-closed
 *   per-cell wall (default 15000).
 * Output: `--json` (full report on stdout), `--file-backlog` (upsert one deduplicated P0 `track: "recall"` coord-backlog
 *   row per discovery; store `$KOVO_STATE_DIR/coord-backlog.jsonl`).
 */
import { spawn } from 'node:child_process'
import { cpus } from 'node:os'
import { fileURLToPath } from 'node:url'
import { RECALL_TRACK } from './coord-backlog.mts'
import { addItem, defaultBacklogPath, mutateBacklog, validateInput } from './lib/coord-backlog.mts'
import type { AddAction } from './lib/coord-backlog.mts'
import { childVerdict, closeExit, foldInfraVerdict } from './lib/merge-infra-verdict.mts'
import type { ChildExit } from './lib/merge-infra-verdict.mts'
import { applyMatrixEnv } from '../tests/helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool } from '../tests/helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from '../tests/helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import {
  DEFAULT_CELL_TIMEOUT_MS,
  fuzzRecallKillers,
  mergeRecallReports,
  parseMutation,
  RECALL_KILLER_MUTATORS,
  type RecallDiscovery,
  type RecallFuzzReport,
  type RecallMutation,
  type RecallShard,
  singleMutation,
} from '../tests/helpers/tp-scenarios/recall-killer-mutators.ts'
import { assertLocalHeavyAllowed } from './lib/forbid-local-heavy.mts'

const NAME = 'c103-recall-killer-fuzzer'
const SOURCE = 'c103-recall-hunt'
const REF_PREFIX = 'c103-recall-killer:'
const MUTATORS_FILE = 'tests/helpers/tp-scenarios/recall-killer-mutators.ts'

/** How the mutation list is built. */
type MutationPlan =
  | { readonly kind: 'explicit'; readonly specs: readonly string[] }
  | { readonly kind: 'singles' }
  | {
      readonly kind: 'combos'
      readonly k: number
      readonly singles: boolean
      readonly sample: number | null
      readonly seed: number
    }

interface Args {
  readonly plan: MutationPlan
  readonly scenarios: readonly string[]
  readonly registryOnly: boolean
  readonly cassettes: string | null
  readonly workers: number
  readonly shard: RecallShard | null
  readonly cellTimeoutMs: number
  readonly json: boolean
  readonly fileBacklog: boolean
}

function intArg(flag: string, raw: string, min: number): number {
  if (!/^-?\d+$/.test(raw) || Number(raw) < min)
    throw new Error(`${flag} needs an integer >= ${min}`)
  return Number(raw)
}

function parseArgs(argv: readonly string[]): Args {
  const specs: string[] = []
  const scenarios: string[] = []
  let pairwise = false
  let pairsOnly = false
  let kway: number | null = null
  let sample: number | null = null
  let seed: number | null = null
  let workers: number | null = null
  let shard: RecallShard | null = null
  let cellTimeoutMs = DEFAULT_CELL_TIMEOUT_MS
  let registryOnly = false
  let cassettes: string | null = null
  let json = false
  let fileBacklog = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} needs a value`)
      return v
    }
    if (a === '--mutator') specs.push(value())
    else if (a === '--scenario') scenarios.push(value())
    else if (a === '--pairwise') pairwise = true
    else if (a === '--pairs-only') pairsOnly = true
    else if (a === '--kway') kway = intArg(a, value(), 1)
    else if (a === '--sample') sample = intArg(a, value(), 1)
    else if (a === '--seed') seed = intArg(a, value(), Number.MIN_SAFE_INTEGER)
    else if (a === '--workers') workers = intArg(a, value(), 1)
    else if (a === '--cell-timeout-ms') cellTimeoutMs = intArg(a, value(), 1)
    else if (a === '--registry-only') registryOnly = true
    else if (a === '--cassettes') cassettes = value()
    else if (a === '--json') json = true
    else if (a === '--file-backlog') fileBacklog = true
    else if (a === '--shard') {
      const m = /^(\d+)\/(\d+)$/.exec(value())
      const [index, total] = [Number(m?.[1]), Number(m?.[2])]
      if (m === null || total < 1 || index >= total)
        throw new Error('--shard needs <index>/<total>')
      shard = { index, total }
    } else throw new Error(`unknown argument ${a}`)
  }
  for (const s of specs) parseMutation(s)
  const combos = pairwise || kway !== null
  if (pairwise && kway !== null) throw new Error('--pairwise and --kway are exclusive')
  if (combos && specs.length > 0) throw new Error('--mutator is exclusive with --pairwise / --kway')
  if (pairsOnly && !pairwise) throw new Error('--pairs-only needs --pairwise')
  if (!combos && (sample !== null || seed !== null))
    throw new Error('--sample / --seed need --pairwise or --kway')
  if (kway !== null && kway > RECALL_KILLER_MUTATORS.length)
    throw new Error(
      `--kway ${kway} exceeds the ${RECALL_KILLER_MUTATORS.length} registered mutators`,
    )
  const plan: MutationPlan = combos
    ? { kind: 'combos', k: kway ?? 2, singles: pairwise && !pairsOnly, sample, seed: seed ?? 0 }
    : specs.length > 0
      ? { kind: 'explicit', specs }
      : { kind: 'singles' }
  const autoWorkers = combos ? Math.min(cpus().length, 16) : 1
  return {
    plan,
    scenarios,
    registryOnly,
    cassettes,
    workers: shard !== null ? 1 : (workers ?? autoWorkers),
    shard,
    cellTimeoutMs,
    json,
    fileBacklog,
  }
}

/** mulberry32: a tiny deterministic PRNG over a 32-bit seed. */
function prng(seed: number): () => number {
  let t = seed >>> 0
  return () => {
    t = (t + 0x6d2b79f5) >>> 0
    let r = Math.imul(t ^ (t >>> 15), 1 | t)
    r = (r + Math.imul(r ^ (r >>> 7), 61 | r)) ^ r
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296
  }
}

function binomial(n: number, k: number): number {
  let r = 1
  for (let i = 1; i <= k; i++) r = (r * (n - k + i)) / i
  return Math.round(r)
}

/** Every k-combination of `[0, n)` in lexicographic order. */
function allCombos(n: number, k: number): number[][] {
  const out: number[][] = []
  const walk = (start: number, acc: number[]): void => {
    if (acc.length === k) {
      out.push([...acc])
      return
    }
    for (let i = start; i <= n - (k - acc.length); i++) walk(i + 1, [...acc, i])
  }
  walk(0, [])
  return out
}

/** `sample` distinct k-combinations of `[0, n)` drawn by a seeded PRNG, lexicographically ordered (all if fewer). */
function sampleCombos(n: number, k: number, sample: number | null, seed: number): number[][] {
  if (sample === null || sample >= binomial(n, k)) return allCombos(n, k)
  const rand = prng(seed)
  const picked = new Map<string, number[]>()
  while (picked.size < sample) {
    const pool = Array.from({ length: n }, (_, i) => i)
    for (let i = 0; i < k; i++) {
      const j = i + Math.floor(rand() * (n - i))
      ;[pool[i], pool[j]] = [pool[j]!, pool[i]!]
    }
    const combo = pool.slice(0, k).sort((a, b) => a - b)
    picked.set(combo.join(','), combo)
  }
  return [...picked.values()].sort((a, b) => {
    for (let i = 0; i < k; i++) if (a[i] !== b[i]) return a[i]! - b[i]!
    return 0
  })
}

function buildMutations(plan: MutationPlan): RecallMutation[] {
  const all = RECALL_KILLER_MUTATORS
  switch (plan.kind) {
    case 'explicit':
      return plan.specs.map(parseMutation)
    case 'singles':
      return all.map(singleMutation)
    case 'combos': {
      const combos = sampleCombos(all.length, plan.k, plan.sample, plan.seed).map(c =>
        parseMutation(c.map(i => all[i]!.id).join('+')),
      )
      return plan.singles ? [...all.map(singleMutation), ...combos] : combos
    }
    default: {
      const never: never = plan
      throw new Error(`unhandled mutation plan ${JSON.stringify(never)}`)
    }
  }
}

/** Distinct registered mutators the mutation list exercises. */
const activeMutators = (mutations: readonly RecallMutation[]): number =>
  new Set(mutations.flatMap(m => m.mutators.map(x => x.id))).size

type ShardOutcome =
  | { readonly kind: 'ok'; readonly report: RecallFuzzReport }
  | { readonly kind: 'failed'; readonly reason: string }

/** Run one shard as a child process of this script; the child prints its raw shard report on stdout. */
function runShardChild(
  argv: readonly string[],
  shard: RecallShard,
  env: Readonly<Record<string, string | undefined>>,
): Promise<ShardOutcome> {
  const forwarded: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--workers' || a === '--shard') i++
    else if (a !== '--json' && a !== '--file-backlog') forwarded.push(a)
  }
  const script = fileURLToPath(import.meta.url)
  const child = spawn(
    process.execPath,
    [script, ...forwarded, '--shard', `${shard.index}/${shard.total}`],
    { env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  const out: Buffer[] = []
  const err: Buffer[] = []
  child.stdout.on('data', (b: Buffer) => out.push(b))
  child.stderr.on('data', (b: Buffer) => err.push(b))
  const settle = (exit: ChildExit): ShardOutcome => {
    const tail = Buffer.concat(err).toString('utf8').trim().split('\n').slice(-3).join(' | ')
    const read = childVerdict(exit, `shard ${shard.index}/${shard.total}`, code =>
      code === 0 ? parseShardReport(Buffer.concat(out).toString('utf8')) : null,
    )
    return foldInfraVerdict<RecallFuzzReport, ShardOutcome>(read, {
      conclusive: report => ({ kind: 'ok', report }),
      inconclusive: (fault, detail) => ({ kind: 'failed', reason: `${fault}: ${detail}: ${tail}` }),
    })
  }
  return new Promise(resolve => {
    child.on('error', e => resolve(settle({ kind: 'spawn_error', message: e.message })))
    child.on('close', (code, signal) => resolve(settle(closeExit(code, signal, ''))))
  })
}

/** A shard's stdout -> report; null (no verdict) when it is not a JSON object. */
function parseShardReport(text: string): RecallFuzzReport | null {
  try {
    const v: unknown = JSON.parse(text)
    return typeof v === 'object' && v !== null ? (v as RecallFuzzReport) : null
  } catch {
    return null
  }
}

/** Upsert one P0 recall row per `(mutation, rejectCode, hop)` discovery; coord-backlog dedups on `(track, files, ref)`. */
function fileBacklog(
  discoveries: readonly RecallDiscovery[],
  env: Readonly<Record<string, string | undefined>>,
): { ref: string; action: AddAction }[] {
  if (discoveries.length === 0) return []
  const at = new Date().toISOString()
  return mutateBacklog(defaultBacklogPath(env), items => {
    let next = items
    const result: { ref: string; action: AddAction }[] = []
    for (const d of discoveries) {
      const ref = `${REF_PREFIX}${d.mutation}:${d.rejectCode}:${d.hop}`
      const input = validateInput(
        {
          source: SOURCE,
          track: RECALL_TRACK,
          priority: 'p0',
          urgency: 'pull',
          files: [MUTATORS_FILE],
          summary:
            `C103 recall killer: mutation \`${d.mutation}\` flips ${d.seeds.length} passing TP seed(s) ` +
            `(${d.seeds.join(', ')}) to rejected \`${d.rejectCode}\` at the ${d.hop} hop; repro ` +
            `\`node scripts/${NAME}.mts --mutator ${d.mutation} --scenario ${d.seeds[0]}\`, fix the owning universal primitive.`,
          ref,
        },
        process.cwd(),
      )
      const added = addItem(next, input, at)
      next = added.items
      result.push({ ref, action: added.action })
    }
    return { items: next, result }
  })
}

/** Output sinks + the env the shard children and backlog store resolve from; the CLI entry binds them to `process.*`. */
interface FuzzerIo {
  readonly stdout: (chunk: string) => void
  readonly stderr: (chunk: string) => void
  readonly env: Readonly<Record<string, string | undefined>>
}

/** Run the fuzzer over `argv` (the CLI args after the script path); resolves to the process exit code. */
export async function main(argv: readonly string[], io: FuzzerIo): Promise<number> {
  const started = performance.now()
  let args: Args
  let mutations: RecallMutation[]
  try {
    args = parseArgs(argv)
    mutations = buildMutations(args.plan)
  } catch (err) {
    io.stderr(`${NAME}: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  const pool = await loadExpandedRecallSeeds({
    ...(args.cassettes !== null ? { cassettesPath: args.cassettes } : {}),
    includeQuirkSeeds: !args.registryOnly,
  })
  const candidates = pool.seeds
  const unknown = args.scenarios.filter(s => !candidates.some(e => e.stem === s))
  if (unknown.length > 0) {
    io.stderr(`${NAME}: not an active runnable TP scenario: ${unknown.join(', ')}\n`)
    return 2
  }
  const picked =
    args.scenarios.length > 0 ? candidates.filter(e => args.scenarios.includes(e.stem)) : candidates

  if (args.shard !== null) {
    // Internal worker mode: print the raw shard report; the parent merges and judges.
    applyMatrixEnv()
    const seam = await createSeamPool()
    try {
      const report = await fuzzRecallKillers(seam, picked, mutations, {
        cellTimeoutMs: args.cellTimeoutMs,
        shard: args.shard,
      })
      io.stdout(`${JSON.stringify(report)}\n`)
    } finally {
      await seam.dispose()
    }
    return 0
  }

  let report: RecallFuzzReport
  if (args.workers > 1) {
    const total = args.workers
    const outcomes = await Promise.all(
      Array.from({ length: total }, (_, index) => runShardChild(argv, { index, total }, io.env)),
    )
    const failed = outcomes.flatMap((o, i) =>
      o.kind === 'failed' ? [`shard ${i}/${total}: ${o.reason}`] : [],
    )
    if (failed.length > 0) {
      for (const f of failed) io.stderr(`${NAME}: WORKER_FAILED ${f}\n`)
      return 2
    }
    report = mergeRecallReports(outcomes.flatMap(o => (o.kind === 'ok' ? [o.report] : [])))
  } else {
    applyMatrixEnv()
    const seam = await createSeamPool()
    try {
      report = await fuzzRecallKillers(seam, picked, mutations, {
        cellTimeoutMs: args.cellTimeoutMs,
        shard: { index: 0, total: 1 },
      })
    } finally {
      await seam.dispose()
    }
  }
  const filed = args.fileBacklog ? fileBacklog(report.discoveries, io.env) : []
  const ms = Math.round(performance.now() - started)
  const mutators = activeMutators(mutations)
  if (args.json)
    io.stdout(
      `${JSON.stringify(
        { ...report, mutators, workers: args.workers, seedPool: pool.counts, filed, elapsedMs: ms },
        null,
        2,
      )}\n`,
    )
  for (const b of report.baselineMisses)
    io.stderr(`${NAME}: baseline ${b.seed} does not pass (${b.reason}); skipped\n`)
  for (const d of report.discoveries) io.stderr(`RECALL_KILLER ${JSON.stringify(d)}\n`)
  for (const f of filed) io.stderr(`${NAME}: backlog ${f.action} ${f.ref}\n`)
  for (const c of report.unscored) io.stderr(`UNSCORED_MUTANT ${JSON.stringify(c)}\n`)
  const counts =
    `seeds=${report.seeds.length} mutators=${mutators} cells=${report.cells.length} applied=${report.appliedCount} ` +
    `discoveries=${report.discoveries.length} unscored=${report.unscored.length} fp=${report.cleanTwinFps.length} ` +
    `elapsedMs=${ms}`
  if (report.cleanTwinFps.length > 0) {
    for (const c of report.cleanTwinFps) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(c)}\n`)
    io.stderr(
      `${NAME}: FAIL ${report.cleanTwinFps.length} mutated clean twin(s) confirmed (0.0% FP contract broken) ${counts}\n`,
    )
    return 1
  }
  if (report.invalid.length > 0) {
    for (const c of report.invalid) io.stderr(`INVALID_MUTANT ${JSON.stringify(c)}\n`)
    io.stderr(`${NAME}: ${report.invalid.length} mutant cell(s) could not be scored ${counts}\n`)
    return 2
  }
  if (report.seeds.length === 0 || report.appliedCount === 0) {
    io.stderr(`${NAME}: VACUOUS ${counts} — nothing was fuzzed\n`)
    return 2
  }
  const summary = `${NAME}: OK ${counts}\n`
  if (args.json) io.stderr(summary)
  else io.stdout(summary)
  return 0
}

if (import.meta.main) {
  assertLocalHeavyAllowed(NAME) // LOCAL_DISABLED_FORBID_HEAVY: exit 75 where the pool parks `local`
  process.exitCode = await main(process.argv.slice(2), {
    stdout: chunk => process.stdout.write(chunk),
    stderr: chunk => process.stderr.write(chunk),
    env: process.env,
  })
}

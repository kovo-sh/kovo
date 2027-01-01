#!/usr/bin/env node
// @coord-callable: run the TP-invariance + mirror-decoy kernel fuzzer and print the FN death-map
/**
 * TP-invariance + mirror-decoy fuzzer (`$0`, deterministic): the opposite direction of
 * `scripts/kernel-clean-twin-fuzzer.mts`.
 *
 * Every replayable confirmed TP of `tests/parity/corpus/*.json` and every rejecting clean twin sharing its archetype
 * (auto-discovered) replays through the untouched kernel under ~40 semantic-preserving wire / framework transforms over
 * 6 axes (`scripts/lib/tp-invariance-transforms.mts`) + the 26 empirical real-world transforms `T01`-`T26`
 * (`scripts/lib/tp-invariance-transforms-empirical.mts`), a deterministic 400-pair cross-axis matrix and the top-10
 * empirical multi-transform stacks (`scripts/lib/tp-invariance-stacks.mts`). Every transformed case keeps host order and
 * gets its rewritten bodies' `Content-Length` recomputed (`scripts/lib/tp-invariance-conservation.mts`).
 *   - Mirror-decoy FP: any transformed clean twin that confirms fails the run immediately (strict 0.0% FP).
 *   - FP identity miss: an untransformed clean twin (corpus or cassette) that confirms fails the run the same way.
 *   - Benign-noise lane: every `must_preserve` mutator (`scripts/lib/clean-twin-mutators-noise-*.mts`) over the corpus's causal
 *     capsules must keep each verdict; its cells join the same baseline and decoy gate, and a mutant the kernel reaches no
 *     verdict on (`INCOMPLETE`) or a mutator no capsule realizes exits 2.
 *   - FN death-map: every TP drop ranked by transform, oracle family and reject reason.
 *   - Shrink-only baseline (`scripts/tp-invariance-baseline.json`): a TP cell the baseline records as surviving that now
 *     drops, or whose fixture no longer confirms untransformed (a rejection or no verdict at all), fails closed; recorded
 *     FNs never block. `--update-baseline` records the noise lane exhaustively (~30s more), so the clean-twin fuzzer's
 *     `--soak` and redrawn seeds tell a recorded drop from a new one. It leaves the file untouched when the gate draw or
 *     the exhaustive run regresses or loses a TP cell, confirms a clean twin (whatever `--fail-on-fp` says; exit 1), or
 *     has an `INCOMPLETE` mutant or an idle noise mutator (exit 2).
 *   - Clean twins are never baselined: `--fail-on-fp=false` only downgrades a confirming decoy (transformed or not) to a report.
 *   - `--exhaustive`: every single transform on every applicable fixture (off the merge train; never writes a baseline).
 *   - `--cassettes <path>`: fuzz real recorded Proof-GT cassettes (confirmed TPs + clean-twin decoys) instead of the
 *     corpus (`scripts/lib/tp-invariance-cassettes.mts`), same strict mirror-decoy gate; local data, never baselined. A case
 *     id names its recorded app, so stderr prints a hashed alias (`--json` keeps the ids).
 *   - `--seed <n>`: redraw the sampled fixtures (decimal or `0x` hex; default: the baseline's own draw).
 *
 *   node scripts/kernel-tp-invariance-fuzzer.mts [--json <path>] [--death-map <md>] [--no-combos]
 *       [--baseline <path>] [--update-baseline] [--fail-on-fp[=true|false]] [--exhaustive] [--cassettes <path>] [--seed <n>]
 * The corpus replays on the kernel fuzzers' worker pool (`scripts/lib/clean-twin-worker-pool.mts`), one job per side and per
 * noise family. A job that throws or a worker that dies is an uncaught throw: exit 1 with no counterexample line, no
 * baseline written.
 * Exit 0 ok, 1 mirror-decoy FP, FP identity miss or baseline regression, 2 usage / unreadable baseline or cassettes / vacuous run.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { readProofGtCassettes } from './lib/proof-gt-cassette.mts'
import { NOISE_PRESERVE_MUTATORS } from './lib/clean-twin-mutator.mts'
import { observeCapsule } from './lib/clean-twin-obligation.mts'
import type { CorpusPin } from './lib/clean-twin-corpus-seeds.mts'
import { runNoiseShards } from './lib/clean-twin-fuzz-shards.mts'
import { type NoiseLane, runNoiseLane } from './lib/clean-twin-noise-lane.mts'
import { type CleanTwinPool, createCleanTwinPool } from './lib/clean-twin-worker-pool.mts'
import { cassetteAlias, cassetteFixtures } from './lib/tp-invariance-cassettes.mts'
import {
  type BaselineDiff,
  type CellResult,
  diffBaseline,
  GATE_SEED,
  type IdentityMiss,
  nextBaseline,
  parseBaseline,
  type TpInvarianceBaseline,
} from './lib/tp-invariance-baseline.mts'
import {
  discoverFixtures,
  runFuzz,
  runFuzzOnPool,
  type FuzzOptions,
  type FuzzRun,
} from './lib/tp-invariance-engine.mts'
import {
  buildReport,
  renderDeathMap,
  type TpInvarianceReport,
} from './lib/tp-invariance-report.mts'
import { loadCorpus } from './lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_BASELINE = resolve(ROOT, 'scripts/tp-invariance-baseline.json')
const DEATH_MAP_TOP = 15
const TAG = 'kernel-tp-invariance-fuzzer'

interface Args {
  readonly json: string | null
  readonly deathMap: string | null
  readonly combos: boolean
  readonly baseline: string
  readonly updateBaseline: boolean
  readonly failOnFp: boolean
  readonly exhaustive: boolean
  readonly cassettes: string | null
  readonly seed: number
}

class UsageError extends Error {}

/** A uint32 sampler seed, decimal or `0x` hex (`0` is a seed like any other). */
function parseSeed(text: string): number {
  const n = /^(?:0x[0-9a-f]+|[0-9]+)$/i.test(text) ? Number(text) : Number.NaN
  if (!Number.isInteger(n) || n > 0xffff_ffff)
    throw new UsageError(`--seed needs a uint32 (decimal or 0x hex), got ${text}`)
  return n
}

function parseArgs(argv: readonly string[]): Args {
  let json: string | null = null
  let deathMap: string | null = null
  let combos = true
  let baseline = DEFAULT_BASELINE
  let updateBaseline = false
  let failOnFp = true
  let exhaustive = false
  let cassettes: string | null = null
  let seed = GATE_SEED
  const value = (i: number, flag: string): string => {
    const v = argv[i]
    if (v === undefined || v.startsWith('--')) throw new UsageError(`${flag} needs a value`)
    return v
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--json') json = resolve(value(++i, a))
    else if (a === '--death-map') deathMap = resolve(value(++i, a))
    else if (a === '--no-combos') combos = false
    else if (a === '--baseline') baseline = resolve(value(++i, a))
    else if (a === '--update-baseline') updateBaseline = true
    else if (a === '--fail-on-fp' || a === '--fail-on-fp=true') failOnFp = true
    else if (a === '--fail-on-fp=false') failOnFp = false
    else if (a === '--exhaustive') exhaustive = true
    else if (a === '--cassettes') cassettes = resolve(value(++i, a))
    else if (a === '--seed') seed = parseSeed(value(++i, a))
    else throw new UsageError(`unknown argument ${a}`)
  }
  if (exhaustive && updateBaseline)
    throw new UsageError('--exhaustive never writes the baseline (it is keyed to the gate sampler)')
  if (cassettes !== null && updateBaseline)
    throw new UsageError(
      '--cassettes never writes the baseline (cassettes are local, unversioned data)',
    )
  if (seed !== GATE_SEED && updateBaseline)
    throw new UsageError('--seed never writes the baseline (it is keyed to the gate draw)')
  return {
    json,
    deathMap,
    combos,
    baseline,
    updateBaseline,
    failOnFp,
    exhaustive,
    cassettes,
    seed,
  }
}

function writeOut(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

function readBaseline(path: string): TpInvarianceBaseline | null {
  if (!existsSync(path)) return null
  return parseBaseline(JSON.parse(readFileSync(path, 'utf8')) as unknown)
}

function summaryLine(
  r: TpInvarianceReport,
  noise: NoiseLane,
  source: FixtureSource,
  seed: number,
  ms: number,
): string {
  return (
    `${TAG}: fixtures tp=${r.fixtures.tp} fp=${r.fixtures.fp} transforms=${r.transforms} combos=${r.comboPairs} ` +
    `stacks=${r.stacks} single_survival=${r.single.tpSurvived}/${r.single.tpEvaluated} ` +
    `combo_survival=${r.combo.tpSurvived}/${r.combo.tpEvaluated} stack_survival=${r.stack.tpSurvived}/${r.stack.tpEvaluated} ` +
    `noise_survival=${r.noise.tpSurvived}/${r.noise.tpEvaluated} ` +
    `decoys=${r.single.fpEvaluated + r.combo.fpEvaluated + r.stack.fpEvaluated + r.noise.fpEvaluated} mirrorDecoyFp=${r.mirrorDecoyFp} ` +
    `regressions=${r.baseline.regressions.length} healed=${r.baseline.healed.length} ` +
    `unbaselined=${r.baseline.unbaselined.length} fpIdentityMisses=${r.fpIdentityMisses} ` +
    `lost=${r.baseline.lost.length} noise_unjudged=${noise.unjudged.length} noise_unreadable=${noise.unreadable.length} ` +
    `causal_cassettes_evaluated=${source.causalCassettes} seed=0x${seed.toString(16)} elapsedMs=${ms}`
  )
}

type NoiseOptions = Pick<FuzzOptions, 'exhaustive' | 'seed'>

interface FixtureSource {
  /** The wire fixtures under every transform, pair and stack. */
  readonly fuzz: (opts: FuzzOptions) => Promise<FuzzRun>
  /** The benign-noise lane over the source's causal capsules. */
  readonly noise: (opts: NoiseOptions) => Promise<NoiseLane>
  readonly skipped: readonly IdentityMiss[]
  /** Causal capsules fuzzed from `--cassettes` (0 on the corpus). */
  readonly causalCassettes: number
  /** A fixture's name on stderr. */
  readonly nameOf: (fixtureId: string) => string
}

/**
 * Corpus fixtures (the gate), replayed on `pool`, or, with `--cassettes`, recorded Proof-GT cassettes, replayed here (their
 * evaluator closes over the loaded snapshots, which no worker holds); throws on unreadable cassettes.
 */
function fixtureSource(args: Args, pool: CleanTwinPool): FixtureSource {
  if (args.cassettes !== null) {
    const { causal, skipped, fixtures, evaluate, noiseSeeds } = cassetteFixtures(
      readProofGtCassettes(args.cassettes),
    )
    return {
      fuzz: async opts => runFuzz(fixtures, evaluate, opts),
      noise: async opts => runNoiseLane(noiseSeeds, NOISE_PRESERVE_MUTATORS, observeCapsule, opts),
      skipped,
      causalCassettes: causal,
      nameOf: cassetteAlias,
    }
  }
  const cases = loadCorpus(ROOT)
  const fixtures = discoverFixtures(cases)
  const pins = cases.flatMap(c =>
    (c.causalSealerPins ?? []).map((pin): CorpusPin => ({
      fixture: `${c.id}#${pin.id}`,
      caseId: c.id,
      pin,
    })),
  )
  return {
    fuzz: opts => runFuzzOnPool(pool, fixtures, opts),
    noise: ({ exhaustive, seed }) =>
      runNoiseShards(pool, pins, { exhaustive, seed, observer: 'in_memory' }),
    skipped: [],
    causalCassettes: 0,
    nameOf: id => id,
  }
}

/** The noise lane a baseline records: every noise mutator on every capsule instead of the gate's draw. */
const recordedNoise = (source: FixtureSource): Promise<NoiseLane> =>
  source.noise({ exhaustive: true, seed: GATE_SEED })

/** Why a run may not become the baseline: `broken` (exit 1) or `incomplete` (no full verdict, exit 2). */
interface Refusal {
  readonly kind: 'broken' | 'incomplete'
  readonly why: string
}

/** The refusal of one run (gate draw or exhaustive), or `null` when it may be recorded. */
function refusalOf(r: TpInvarianceReport, d: BaselineDiff, noise: NoiseLane): Refusal | null {
  const reasons = (rows: readonly (readonly [number, string])[]): string =>
    rows.flatMap(([n, what]) => (n > 0 ? [`${n} ${what}`] : [])).join(', ')
  const broken = reasons([
    [d.regressions.length + d.lost.length, 'TP regression(s) into the shrink-only baseline'],
    [r.fpIdentityMisses, 'confirming untransformed clean twin(s)'],
    [r.mirrorDecoyFp, 'mirror-decoy FP(s)'],
  ])
  if (broken !== '') return { kind: 'broken', why: `refusing to record ${broken}` }
  const incomplete = reasons([
    [noise.unjudged.length, 'noise mutant(s) without a verdict'],
    [noise.idle.length, 'noise mutator(s) that realized no capsule'],
  ])
  return incomplete === '' ? null : { kind: 'incomplete', why: `incomplete run: ${incomplete}` }
}

const withNoise = (fuzzed: FuzzRun, source: FixtureSource, noise: NoiseLane): FuzzRun => ({
  ...fuzzed,
  cells: [...fuzzed.cells, ...noise.cells],
  identityMisses: [...source.skipped, ...fuzzed.identityMisses, ...noise.identityMisses],
  unreadable: noise.unreadable,
})

/** The CLI on `argv`, its corpus replays on `pool` (the caller closes it); returns the exit code. */
export async function main(argv: readonly string[], pool: CleanTwinPool): Promise<number> {
  const started = performance.now()
  let args: Args
  let baseline: TpInvarianceBaseline | null
  let source: FixtureSource
  try {
    args = parseArgs(argv)
    baseline = args.cassettes === null ? readBaseline(args.baseline) : null
    if (baseline === null && !args.updateBaseline && args.cassettes === null)
      throw new UsageError(
        `baseline ${args.baseline} is missing (generate it with --update-baseline)`,
      )
    source = fixtureSource(args, pool)
  } catch (err) {
    process.stderr.write(`${TAG}: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  const opts: FuzzOptions = { combos: args.combos, exhaustive: args.exhaustive, seed: args.seed }
  const [fuzzed, noise] = await Promise.all([source.fuzz(opts), source.noise(opts)])
  const run = withNoise(fuzzed, source, noise)
  const diff = diffBaseline(run, baseline)
  const report = buildReport(run, diff)
  const ms = Math.round(performance.now() - started)
  // Whole-process CPU since start: the replay runs on the pool's threads, which this thread's own clock never sees.
  const cpu = process.cpuUsage()
  const cpuMs = Math.round((cpu.user + cpu.system) / 1000)
  if (args.json)
    writeOut(args.json, `${JSON.stringify({ ...report, elapsedMs: ms, cpuMs }, null, 2)}\n`)
  const deathMap = renderDeathMap(report, DEATH_MAP_TOP)
  if (args.deathMap) writeOut(args.deathMap, deathMap)
  process.stdout.write(`${deathMap}\n`)
  for (const m of run.identityMisses)
    process.stderr.write(
      `${TAG}: identity miss ${m.side} ${source.nameOf(m.id)} (${m.reason}); not fuzzed\n`,
    )
  for (const u of run.unreadable)
    process.stderr.write(
      `${TAG}: no verdict ${u.side} ${source.nameOf(u.id)} (${u.why}); not fuzzed\n`,
    )
  /** A cell as stderr prints it. */
  const named = (c: CellResult): CellResult => {
    const fixtureId = source.nameOf(c.fixtureId)
    return { ...c, fixtureId, cell: `${c.transformKey}::${fixtureId}` }
  }
  const reportRegressions = (d: BaselineDiff): void => {
    for (const c of d.regressions)
      process.stderr.write(`TP_INVARIANCE_REGRESSION ${JSON.stringify(c)}\n`)
  }
  const reportLost = (d: BaselineDiff): void => {
    for (const cell of d.lost)
      process.stderr.write(
        `TP_INVARIANCE_REGRESSION ${JSON.stringify({ cell, reason: 'fixture_identity_lost' })}\n`,
      )
  }
  const reportFps = (r: TpInvarianceReport): void => {
    for (const m of r.identityMisses)
      if (m.side === 'fp' && m.confirmed)
        process.stderr.write(
          `FP_IDENTITY_MISS ${JSON.stringify({ ...m, id: source.nameOf(m.id) })}\n`,
        )
    for (const c of r.mirrorDecoyCounterexamples)
      process.stderr.write(`MIRROR_DECOY_FP ${JSON.stringify(named(c))}\n`)
  }
  // A corpus mutator nothing realized is a dead lane; recorded cassettes need not reach every one.
  const idleOf = (lane: NoiseLane): readonly string[] => (args.cassettes === null ? lane.idle : [])
  const reportIncomplete = (lane: NoiseLane): void => {
    for (const u of lane.unjudged) {
      const [key, id] = [
        u.cell.slice(0, u.cell.indexOf('::')),
        u.cell.slice(u.cell.indexOf('::') + 2),
      ]
      process.stderr.write(
        `INCOMPLETE ${JSON.stringify({ cell: `${key}::${source.nameOf(id)}`, why: u.why })}\n`,
      )
    }
    const idle = idleOf(lane)
    if (idle.length > 0)
      process.stderr.write(
        `${TAG}: VACUOUS noise mutator(s) [${idle.join(',')}] realized no capsule\n`,
      )
  }
  let failed = false
  reportFps(report)
  if (report.fpIdentityMisses > 0) {
    process.stderr.write(
      `${TAG}: FAIL ${report.fpIdentityMisses} untransformed clean twin(s) confirmed (0.0% FP contract broken)\n`,
    )
    failed = args.failOnFp
  }
  if (report.fixtures.tp === 0 || report.fixtures.fp === 0 || run.cells.length === 0) {
    process.stderr.write(
      `${TAG}: VACUOUS run (tp=${report.fixtures.tp} fp=${report.fixtures.fp} cells=${run.cells.length})\n`,
    )
    return failed ? 1 : 2
  }
  if (report.mirrorDecoyFp > 0) {
    process.stderr.write(
      `${TAG}: FAIL ${report.mirrorDecoyFp} transformed clean twin(s) confirmed (0.0% FP contract broken)\n`,
    )
    failed ||= args.failOnFp
  }
  if (diff.regressions.length > 0) {
    reportRegressions(diff)
    process.stderr.write(
      `${TAG}: FAIL ${diff.regressions.length} TP cell(s) the baseline records as surviving now drop\n`,
    )
    failed = true
  }
  if (diff.lost.length > 0) {
    reportLost(diff)
    process.stderr.write(
      `${TAG}: FAIL ${diff.lost.length} surviving TP cell(s) lost: their untransformed fixture no longer confirms\n`,
    )
    failed = true
  }
  reportIncomplete(noise)
  let incomplete = noise.unjudged.length > 0 || idleOf(noise).length > 0
  // `--update-baseline` never runs with `--cassettes`, so every idle mutator counts in a refusal.
  if (args.updateBaseline) {
    // A gate draw that may not be recorded is refused as it stands, before the exhaustive lane runs.
    let refusal = refusalOf(report, diff, noise)
    if (refusal === null) {
      const lane = await recordedNoise(source)
      const recorded = withNoise(fuzzed, source, lane)
      const change = diffBaseline(recorded, baseline)
      const recordedReport = buildReport(recorded, change)
      refusal = refusalOf(recordedReport, change, lane)
      if (refusal === null) {
        writeOut(args.baseline, `${JSON.stringify(nextBaseline(recorded, change), null, 2)}\n`)
        process.stderr.write(`${TAG}: wrote ${args.baseline}\n`)
      } else {
        reportRegressions(change)
        reportLost(change)
        reportFps(recordedReport)
        reportIncomplete(lane)
      }
    }
    if (refusal !== null) {
      process.stderr.write(`${TAG}: baseline not written: ${refusal.why}\n`)
      if (refusal.kind === 'broken') failed = true
      else incomplete = true
    }
  }
  process.stderr.write(`${summaryLine(report, noise, source, args.seed, ms)}\n`)
  if (failed) return 1
  return incomplete ? 2 : 0
}

/** One worker per side of the wire fixtures and two for the noise families: more would wait on the longer side anyway. */
const POOL_WORKERS = 4

if (import.meta.main) {
  const pool = createCleanTwinPool(POOL_WORKERS)
  try {
    process.exitCode = await main(process.argv.slice(2), pool)
  } finally {
    await pool.close()
  }
}

#!/usr/bin/env node
// @coord-callable: run the TP-invariance + mirror-decoy kernel fuzzer and print the FN death-map
/**
 * TP-invariance + mirror-decoy fuzzer (`<5s`, `$0`, deterministic): the opposite direction of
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
 *   - FN death-map: every TP drop ranked by transform, oracle family and reject reason.
 *   - Shrink-only baseline (`scripts/tp-invariance-baseline.json`): a TP cell the baseline records as surviving that now
 *     drops fails closed; recorded FNs never block; `--update-baseline` refuses to record a regression.
 *   - Clean twins are never baselined: `--fail-on-fp=false` only downgrades a confirming decoy (transformed or not) to a report.
 *   - `--exhaustive`: every single transform on every applicable fixture (off the merge train; never writes a baseline).
 *   - `--cassettes <path>`: fuzz real recorded Proof-GT cassettes (confirmed TPs + clean-twin decoys) instead of the
 *     corpus (`scripts/lib/tp-invariance-cassettes.mts`), same strict mirror-decoy gate; local data, never baselined.
 *
 *   node scripts/kernel-tp-invariance-fuzzer.mts [--json <path>] [--death-map <md>] [--no-combos]
 *       [--baseline <path>] [--update-baseline] [--fail-on-fp[=true|false]] [--exhaustive] [--cassettes <path>]
 * Exit 0 ok, 1 mirror-decoy FP, FP identity miss or baseline regression, 2 usage / unreadable baseline or cassettes / vacuous run.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { readProofGtCassettes } from './lib/proof-gt-cassette.mts'
import { cassetteFixtures } from './lib/tp-invariance-cassettes.mts'
import {
  diffBaseline,
  discoverFixtures,
  kernelEvaluate,
  nextBaseline,
  parseBaseline,
  runFuzz,
  type Evaluate,
  type Fixture,
  type IdentityMiss,
  type TpInvarianceBaseline,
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
}

class UsageError extends Error {}

function parseArgs(argv: readonly string[]): Args {
  let json: string | null = null
  let deathMap: string | null = null
  let combos = true
  let baseline = DEFAULT_BASELINE
  let updateBaseline = false
  let failOnFp = true
  let exhaustive = false
  let cassettes: string | null = null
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
    else throw new UsageError(`unknown argument ${a}`)
  }
  if (exhaustive && updateBaseline)
    throw new UsageError('--exhaustive never writes the baseline (it is keyed to the gate sampler)')
  if (cassettes !== null && updateBaseline)
    throw new UsageError(
      '--cassettes never writes the baseline (cassettes are local, unversioned data)',
    )
  return { json, deathMap, combos, baseline, updateBaseline, failOnFp, exhaustive, cassettes }
}

function writeOut(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

function readBaseline(path: string): TpInvarianceBaseline | null {
  if (!existsSync(path)) return null
  return parseBaseline(JSON.parse(readFileSync(path, 'utf8')) as unknown)
}

function summaryLine(r: TpInvarianceReport, ms: number): string {
  return (
    `${TAG}: fixtures tp=${r.fixtures.tp} fp=${r.fixtures.fp} transforms=${r.transforms} combos=${r.comboPairs} ` +
    `stacks=${r.stacks} single_survival=${r.single.tpSurvived}/${r.single.tpEvaluated} ` +
    `combo_survival=${r.combo.tpSurvived}/${r.combo.tpEvaluated} stack_survival=${r.stack.tpSurvived}/${r.stack.tpEvaluated} ` +
    `decoys=${r.single.fpEvaluated + r.combo.fpEvaluated + r.stack.fpEvaluated} mirrorDecoyFp=${r.mirrorDecoyFp} ` +
    `fpIdentityMisses=${r.fpIdentityMisses} ` +
    `regressions=${r.baseline.regressions.length} healed=${r.baseline.healed.length} ` +
    `unbaselined=${r.baseline.unbaselined.length} elapsedMs=${ms}`
  )
}

interface FixtureSource {
  readonly fixtures: readonly Fixture[]
  readonly evaluate: Evaluate
  readonly skipped: readonly IdentityMiss[]
}

/** Corpus fixtures (the gate) or, with `--cassettes`, recorded Proof-GT cassettes; throws on unreadable cassettes. */
function fixtureSource(args: Args): FixtureSource {
  if (args.cassettes !== null) return cassetteFixtures(readProofGtCassettes(args.cassettes))
  return { fixtures: discoverFixtures(loadCorpus(ROOT)), evaluate: kernelEvaluate, skipped: [] }
}

function main(): number {
  const started = performance.now()
  let args: Args
  let baseline: TpInvarianceBaseline | null
  let source: FixtureSource
  try {
    args = parseArgs(process.argv.slice(2))
    baseline = args.cassettes === null ? readBaseline(args.baseline) : null
    if (baseline === null && !args.updateBaseline && args.cassettes === null)
      throw new UsageError(
        `baseline ${args.baseline} is missing (generate it with --update-baseline)`,
      )
    source = fixtureSource(args)
  } catch (err) {
    process.stderr.write(`${TAG}: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  const fuzzed = runFuzz(source.fixtures, source.evaluate, {
    combos: args.combos,
    exhaustive: args.exhaustive,
  })
  const run = { ...fuzzed, identityMisses: [...source.skipped, ...fuzzed.identityMisses] }
  const diff = diffBaseline(run, baseline)
  const report = buildReport(run, diff)
  const ms = Math.round(performance.now() - started)
  // Main-thread CPU since start (module load + replay; GC / JIT helper threads excluded): the contention-independent
  // `<5s` compute budget the gate test pins.
  const cpu = process.threadCpuUsage()
  const cpuMs = Math.round((cpu.user + cpu.system) / 1000)
  if (args.json)
    writeOut(args.json, `${JSON.stringify({ ...report, elapsedMs: ms, cpuMs }, null, 2)}\n`)
  const deathMap = renderDeathMap(report, DEATH_MAP_TOP)
  if (args.deathMap) writeOut(args.deathMap, deathMap)
  process.stdout.write(`${deathMap}\n`)
  for (const m of run.identityMisses)
    process.stderr.write(`${TAG}: identity miss ${m.side} ${m.id} (${m.reason}); not fuzzed\n`)
  let failed = false
  if (report.fpIdentityMisses > 0) {
    for (const m of report.identityMisses)
      if (m.side === 'fp' && m.confirmed)
        process.stderr.write(`FP_IDENTITY_MISS ${JSON.stringify(m)}\n`)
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
    for (const c of report.mirrorDecoyCounterexamples)
      process.stderr.write(`MIRROR_DECOY_FP ${JSON.stringify(c)}\n`)
    process.stderr.write(
      `${TAG}: FAIL ${report.mirrorDecoyFp} transformed clean twin(s) confirmed (0.0% FP contract broken)\n`,
    )
    failed ||= args.failOnFp
  }
  if (diff.regressions.length > 0) {
    for (const c of diff.regressions)
      process.stderr.write(`TP_INVARIANCE_REGRESSION ${JSON.stringify(c)}\n`)
    process.stderr.write(
      `${TAG}: FAIL ${diff.regressions.length} TP cell(s) the baseline records as surviving now drop\n`,
    )
    failed = true
  }
  if (args.updateBaseline) {
    try {
      writeOut(args.baseline, `${JSON.stringify(nextBaseline(run, diff), null, 2)}\n`)
      process.stderr.write(`${TAG}: wrote ${args.baseline}\n`)
    } catch (err) {
      process.stderr.write(
        `${TAG}: baseline not written: ${err instanceof Error ? err.message : String(err)}\n`,
      )
      failed = true
    }
  }
  process.stderr.write(`${summaryLine(report, ms)}\n`)
  return failed ? 1 : 0
}

process.exitCode = main()

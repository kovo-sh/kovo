#!/usr/bin/env node
// @coord-callable: run pre-R3-05 adversarial clean-twin mutation fuzzer
/**
 * Pre-R3-05 counterexample clean-twin mutation fuzzer (`<5s`, `$0`).
 *
 * Seeds: every persisted `KernelInputSnapshotV1` or oracle-input case passed via `--input <path>` (repeatable), the fast
 * lane's corpus seeds below, and on a full run (`scripts/kernel-clean-twin-scenario-fuzzer.mts`, the same CLI plus the
 * twin-cell scenario lane) the confirmed Kernel-Input Snapshots of every `active` C103 TP scenario vuln twin. Every
 * applicable counterexample mutator from `scripts/lib/clean-twin-mutator.mts` is applied and each mutant replays through
 * the untouched kernel (`evaluateSnapshot()` for KIS snapshots, `createKernel()` for direct oracle inputs). This entry
 * runs `--fast` / `--no-scenarios` only (a default run exits 2 naming the full entry), so its module graph is the
 * fuzzer, its mutators, the corpus seeds and the kernel: never the seam pool or the app it loads.
 *
 * Fast lane (`clean-twin-corpus-seeds.mts`, both modes): every recorded relational true-positive causal sealer pin of
 * `tests/parity/corpus/` the kernel still confirms is a further seed (replayed through BOTH `kernel.evaluateCausalProof`
 * and `evaluateSnapshot`; either confirming a mutant is an FP). The Auth-Lifecycle, anonymous-read and host DB row bracket
 * seeds, which only some mutators or a re-sealing evaluator can judge, are fuzzed apart and merged into the same report
 * (`fuzzScopedSeeds`). `--fast` runs only this lane (no seam pool, `<5s`); the full run adds the twin-cell scenario seeds.
 *
 * Both modes also run the constructive bounded model checker (`clean-twin-bmc.mts`, one pool job per family
 * `clean-twin-bmc-registry.mts` discovers): whole multi-exchange rounds built from scratch, never from a corpus seed. A
 * confirming clean twin prints its shrunk witness (`CLEAN_TWIN_FP {"bmc": ...}`) and the ready-to-drop corpus pin files
 * (`BMC_PIN`); one a family pins as known live prints a `KNOWN_LIVE_P0` line instead. The Tier-B kernel axioms
 * (`clean-twin-tierb-axioms.mts`) are checked over one corpus seed per proof class.
 *
 * Persisted replay (`clean-twin-persisted-lane.mts`): every confirming causal baseline, and a hash-sampled share of the
 * all-mutator shards' mutants and of the recorded sealer pins, is sanitized, stored and read back by the production codec
 * and judged again. The scoped lanes' mutants are judged in memory only.
 *
 * `--polarity both` adds the benign-noise lane (`clean-twin-noise-lane.mts`): a true positive that stops confirming under
 * noise is a false negative, unless the shrink-only baseline (`tp-invariance-baseline.json`) already records its cell. The
 * baseline records every cell of the lane, so a drop it lacks fails at any seed and under `--soak` as well.
 *
 * Exit 0: every applied mutant, every BMC clean twin and every axiom edit rejected (0 FP), at least one mutator applied.
 * Exit 1: a mutant, a stored clean twin or a noisy clean twin confirmed; stderr carries each exact `{ fixture, mutator, variant, confirmed: true }`
 * counterexample, and each confirming BMC cell / axiom edit as its `{ bmc | tierB: witness }` JSON (all on `CLEAN_TWIN_FP`
 * lines).
 * Exit 2: usage / fixture-load / unscoreable twin-cell error, or a vacuous run: zero applied mutants overall, on the
 * twin-cell scenario seeds or on a scoped seed lane, a Tier-B axiom no seed realized, an unexpected Tier-B recall flip
 * (`unexpectedRecallFlips`), a true positive lost once stored (`PERSISTED_DRIFT`; the open ones of
 * `KNOWN_PERSISTED_DRIFT` are only reported) or under noise (`NOISE_RECALL_REGRESSION`), a capsule or mutant without a
 * verdict (`INCOMPLETE`), or a BMC family that checked or
 * declared nothing, left a cell unrealized, lost a true positive (`BMC_RECALL_REGRESSION`) or a declared reject guard,
 * was rejected by another
 * guard than its facts name or by a harness-misuse code, or holds a stale known-live pin (tolerated
 * under `--allow-sealed-known-live`); see `settleFuzzerRun`.
 * Exit 75 (`POOL_FAULT_EXIT`, = INFRA_FAULT_EXIT): a pool worker crashed or exited without a report — no verdict,
 * never a blame (a job that threw inside a worker is a deterministic fault instead: exit 2).
 *
 * Pool (`clean-twin-worker-pool.mts`): the Tier-B check, the BMC families, the persisted and noise lanes and the
 * single-mutator fuzz shards all queue
 * on one `worker_threads` pool whose workers start as jobs queue; this thread fuzzes the scoped seeds while the workers
 * load and run, then merges every lane in order and drains the pool (`close`).
 *
 * Flags: `--input <path>` (KIS snapshot or `{ oracle, vulnerable: { input } }` case JSON), `--no-scenarios` (only
 * `--input` subjects: no scenario, corpus, BMC or Tier-B lane), `--fast` (every lane but the twin cells), `--deep` (the
 * BMC families' full product instead of their fast tier), `--soak` (store every pin and mutant, and run every noise
 * mutator on every capsule, instead of the sampled draw), `--seed <uint32>` (the draw; decimal or `0x` hex, default the
 * gate's), `--polarity <reject|both>` (default `reject`), `--json` (full report on stdout),
 * `--allow-sealed-known-live` (a BMC known-live pin the kernel under test seals prints `KNOWN_LIVE_SEALED` instead of
 * failing as stale; only the base-pinned grader `clean-twin-fuzz-grader.mts` passes it: base's pins cannot know the seal).
 */
import { readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { FuzzFixture, FuzzReport, FuzzSubject } from './lib/clean-twin-mutator.mts'
import { type CorpusPin, loadAllCorpusSeeds, modelSeedsOf } from './lib/clean-twin-corpus-seeds.mts'
import {
  type AnyBmcFamily,
  bmcSuiteReportOf,
  type BmcCounterexample,
  type BmcFamilyReport,
  type BmcSuiteReport,
  type BmcTier,
} from './lib/clean-twin-bmc.mts'
import { bmcOuterSignatureOf, formatBmcCorpusPin } from './lib/clean-twin-bmc-pin.mts'
import { loadBmcFamilies } from './lib/clean-twin-bmc-registry.mts'
import { unexpectedRecallFlips } from './lib/clean-twin-obligation.mts'
import {
  fuzzScopedSeeds,
  mergeFuzzReports,
  runFuzzShards,
  runNoiseShards,
  runPersistedPins,
} from './lib/clean-twin-fuzz-shards.mts'
import type { NoiseLane } from './lib/clean-twin-noise-lane.mts'
import {
  isKnownPersistedDrift,
  mergePersistedReports,
  type PersistedPlan,
  type PersistedReport,
} from './lib/clean-twin-persisted-lane.mts'
import { formatPrngSeed, parsePrngSeed } from './lib/seeded-rng.mts'
import {
  type BaselineDiff,
  diffBaseline,
  GATE_SEED,
  parseBaseline,
} from './lib/tp-invariance-baseline.mts'
import { runTierBShards, type TierBReport } from './lib/clean-twin-tierb-axioms.mts'
import {
  type CleanTwinPool,
  createCleanTwinPool,
  PoolJobThrew,
} from './lib/clean-twin-worker-pool.mts'

/**
 * EX_TEMPFAIL (`merge-infra-verdict.mts` INFRA_FAULT_EXIT; pinned equal in `tests/clean-twin-worker-pool.test.ts`): a
 * pool worker crashed or never reported. A local constant so this entry never loads the merge-infra module graph (its
 * computed `import()` would make every suite spawning the fuzzer an untraceable, always-selected one).
 */
const POOL_FAULT_EXIT = 75

/** The shrink-only recall baseline the TP-invariance fuzzer writes; the noise lane reads its `noise.*` cells. */
const NOISE_BASELINE = fileURLToPath(new URL('./tp-invariance-baseline.json', import.meta.url))

/**
 * `reject`: every clean-twin mutant must be rejected (false positives). `both`: benign noise over a true positive must
 * also keep it confirmed (false negatives), and over a clean twin keep it rejected.
 */
type Polarity = 'reject' | 'both'

interface Args {
  readonly inputs: readonly string[]
  readonly scenarios: boolean
  readonly fast: boolean
  readonly json: boolean
  readonly bmcTier: BmcTier
  readonly allowSealedKnownLive: boolean
  readonly polarity: Polarity
  readonly soak: boolean
  readonly seed: number
}

function parseArgs(argv: readonly string[]): Args {
  const inputs: string[] = []
  let scenarios = true
  let json = false
  let fast = false
  let bmcTier: BmcTier = 'fast'
  let allowSealedKnownLive = false
  let polarity: Polarity = 'reject'
  let soak = false
  let seed: number = GATE_SEED
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--input') {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} needs a value`)
      inputs.push(resolve(v))
    } else if (a === '--no-scenarios') scenarios = false
    else if (a === '--json') json = true
    else if (a === '--fast') fast = true
    else if (a === '--deep') bmcTier = 'deep'
    else if (a === '--allow-sealed-known-live') allowSealedKnownLive = true
    else if (a === '--soak') soak = true
    else if (a === '--seed') seed = parsePrngSeed(argv[++i] ?? '')
    else if (a === '--polarity') {
      const v = argv[++i]
      if (v !== 'reject' && v !== 'both') throw new Error(`${a} is reject or both`)
      polarity = v
    } else throw new Error(`unknown argument ${a}`)
  }
  if (bmcTier === 'deep' && !scenarios) throw new Error('--deep and --no-scenarios are exclusive')
  if (allowSealedKnownLive && !scenarios)
    throw new Error('--allow-sealed-known-live and --no-scenarios are exclusive')
  if ((soak || polarity === 'both') && !scenarios)
    throw new Error('--soak / --polarity both and --no-scenarios are exclusive')
  if (fast && !scenarios) throw new Error('--fast and --no-scenarios are exclusive')
  return {
    inputs,
    scenarios,
    fast,
    json,
    bmcTier,
    allowSealedKnownLive,
    polarity,
    soak,
    seed,
  }
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** An oracle-input case (`{ oracle, vulnerable: { input } }`) or a persisted KIS snapshot (`{ facts, claims }`). */
function subjectOf(path: string, raw: unknown): FuzzSubject {
  if (
    isRec(raw) &&
    typeof raw.oracle === 'string' &&
    isRec(raw.vulnerable) &&
    'input' in raw.vulnerable
  )
    return { kind: 'oracle_input', oracle: raw.oracle, input: raw.vulnerable.input }
  if (isRec(raw) && Array.isArray(raw.facts) && isRec(raw.claims))
    return { kind: 'kis', snapshot: raw }
  throw new Error(
    `${path}: neither an oracle-input case nor a KernelInputSnapshotV1 (facts + claims)`,
  )
}

/** A seed whose vuln twin stopped confirming: reported like a non-confirming baseline (never fuzzed). */
export interface SeedMiss {
  readonly fixture: string
  readonly rejectedBy: string | null
  /** Always `false`: a seed miss is a live verdict breach, never a KIS arm-identity replay gap. */
  readonly armIdentityInterim: false
}

/** The twin-cell scenario lane's seeds: the confirmed KIS fixtures plus the vuln twins that stopped confirming. */
export interface ScenarioSeeds {
  readonly fixtures: FuzzFixture[]
  readonly misses: SeedMiss[]
}

/**
 * Where a default (not `--fast`, not `--no-scenarios`) run gets its twin-cell scenario seeds. This entry runs without
 * them (`absent`: such a run exits 2 naming the full entry), so its module graph never holds the seam pool, the
 * scenario catalog or the app they load; `kernel-clean-twin-scenario-fuzzer.mts` supplies `twin_cells`.
 */
export type ScenarioLane =
  | { readonly kind: 'absent' }
  | { readonly kind: 'twin_cells'; readonly load: () => Promise<ScenarioSeeds> }

function inputFixtures(args: Args): FuzzFixture[] {
  return args.inputs.map(p => {
    const raw: unknown = JSON.parse(readFileSync(p, 'utf8'))
    return { fixture: relative(process.cwd(), p) || p, subject: subjectOf(p, raw) }
  })
}

/** Output sinks; the CLI entry binds them to `process.stdout` / `process.stderr`. */
export interface FuzzerIo {
  readonly stdout: (chunk: string) => void
  readonly stderr: (chunk: string) => void
}

/**
 * Run the fuzzer over `argv` (the CLI args after the script path) with the twin-cell seeds of `lane`; resolves to the
 * process exit code.
 */
export async function main(
  argv: readonly string[],
  io: FuzzerIo,
  lane: ScenarioLane,
): Promise<number> {
  const started = performance.now()
  let args: Args
  try {
    args = parseArgs(argv)
  } catch (err) {
    io.stderr(`kernel-clean-twin-fuzzer: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  if (args.scenarios && !args.fast && lane.kind === 'absent') {
    io.stderr(
      // Prose, never a path literal: the test selector would trace one as an edge into the scenario lane's graph.
      'kernel-clean-twin-fuzzer: this entry runs --fast or --no-scenarios; the full run (twin-cell scenario seeds) ' +
        'is: node scripts/kernel-clean-twin-scenario-fuzzer.mts\n',
    )
    return 2
  }
  // Every CPU lane (Tier-B check, BMC families, single-mutator fuzz) queues on this one pool; a worker starts when a
  // queued job finds none idle, so a lone `--input` case loads the kernel graph on one thread, not on every core.
  const pool = createCleanTwinPool()
  try {
    return await runLanes(args, argv, lane, pool, io, started)
  } finally {
    await pool.close()
  }
}

/** Every one of `families` on `pool`, one job each, merged in registry order. */
async function runBmcLane(
  pool: CleanTwinPool,
  families: readonly AnyBmcFamily[],
  tier: BmcTier,
): Promise<BmcSuiteReport> {
  const shards = await Promise.all(
    families.map(f => pool.submit({ kind: 'bmc', family: f.id, tier })),
  )
  return bmcSuiteReportOf(shards.flatMap(s => s.families))
}

/** What `--polarity both` measured: the noise lane and its cells against the shared shrink-only baseline. */
export interface NoiseRun {
  readonly lane: NoiseLane
  readonly diff: BaselineDiff
}

async function runNoiseRun(
  pool: CleanTwinPool,
  pins: readonly CorpusPin[],
  args: Args,
): Promise<NoiseRun> {
  const baseline = parseBaseline(JSON.parse(readFileSync(NOISE_BASELINE, 'utf8')) as unknown)
  const lane = await runNoiseShards(pool, pins, {
    seed: args.seed,
    exhaustive: args.soak,
    observer: 'with_persisted',
  })
  return { lane, diff: diffBaseline(lane, baseline) }
}

/** The lanes of one run on `pool`, settled in a fixed order; resolves to the process exit code. */
async function runLanes(
  args: Args,
  argv: readonly string[],
  lane: ScenarioLane,
  pool: CleanTwinPool,
  io: FuzzerIo,
  started: number,
): Promise<number> {
  let fixtures: FuzzFixture[]
  let misses: SeedMiss[] = []
  let scopedFuzz: FuzzReport | null = null
  let tierBRun: Promise<TierBReport> | null = null
  let bmcRun: Promise<BmcSuiteReport> | null = null
  let pinsRun: Promise<PersistedReport> | null = null
  let noiseRun: Promise<NoiseRun> | null = null
  // An explicit `--input` run is a repro: it stores everything it is given.
  const plan: PersistedPlan =
    args.soak || !args.scenarios ? { kind: 'full' } : { kind: 'sampled', seed: args.seed }
  let scenarioSeeds: readonly string[] | null = null
  try {
    fixtures = inputFixtures(args)
    if (args.scenarios) {
      // First, so a malformed registry (exit 2) never leaves a queued job behind.
      const bmcFamilies = await loadBmcFamilies()
      const corpus = loadAllCorpusSeeds()
      tierBRun = runTierBShards(pool, modelSeedsOf(corpus.causal), plan.kind)
      bmcRun = runBmcLane(pool, bmcFamilies, args.bmcTier)
      pinsRun = runPersistedPins(pool, corpus.sealerPins, plan)
      if (args.polarity === 'both') noiseRun = runNoiseRun(pool, corpus.sealerPins, args)
      // All awaited below; marked handled so an exit-2 throw first never also reports them unhandled.
      for (const run of [tierBRun, bmcRun, pinsRun, noiseRun]) run?.catch(() => undefined)
      // On this thread, while the workers start up.
      scopedFuzz = fuzzScopedSeeds(corpus)
      fixtures = [
        ...corpus.causal,
        ...corpus.prerequisite,
        ...corpus.cswsh,
        ...corpus.browserExecMessage,
        ...fixtures,
      ]
    }
    if (args.scenarios && !args.fast && lane.kind === 'twin_cells') {
      const seeded = await lane.load()
      fixtures = [...seeded.fixtures, ...fixtures]
      misses = seeded.misses
      scenarioSeeds = seeded.fixtures.map(f => f.fixture)
    }
  } catch (err) {
    io.stderr(`kernel-clean-twin-fuzzer: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  const [fuzzEnd, tierBEnd, bmcEnd, pinsEnd, noiseEnd] = await Promise.allSettled([
    runFuzzShards(pool, fixtures, plan),
    tierBRun,
    bmcRun,
    pinsRun,
    noiseRun,
  ])
  if (
    fuzzEnd.status === 'rejected' ||
    tierBEnd.status === 'rejected' ||
    bmcEnd.status === 'rejected' ||
    pinsEnd.status === 'rejected' ||
    noiseEnd.status === 'rejected'
  ) {
    const failures = [
      { lane: 'fuzz', end: fuzzEnd },
      { lane: 'tier-b axioms', end: tierBEnd },
      { lane: 'bmc', end: bmcEnd },
      { lane: 'persisted', end: pinsEnd },
      { lane: 'noise', end: noiseEnd },
    ].flatMap(({ lane, end }) => (end.status === 'rejected' ? [{ lane, err: end.reason }] : []))
    // A job that threw is a deterministic harness / fixture fault (exit 2), exactly as when the lane ran on this
    // thread; a dead pool worker (one that cannot start or exits without a report) is an infra fault that names no
    // verdict (every kernel call inside a worker is guarded and an unloadable `src` already failed above) -> 75.
    const threw = failures.find(f => f.err instanceof PoolJobThrew)
    const { lane, err } = threw ?? failures.at(-1)!
    io.stderr(
      `kernel-clean-twin-fuzzer: ${lane}: ${err instanceof Error ? err.message : String(err)}\n`,
    )
    return threw === undefined ? POOL_FAULT_EXIT : 2
  }
  const fuzzed = mergeFuzzReports([
    fuzzEnd.value.fuzz,
    ...(scopedFuzz === null ? [] : [scopedFuzz]),
  ])
  const report = { ...fuzzed, skippedBaselines: [...misses, ...fuzzed.skippedBaselines] }
  const elapsedMs = Math.round(performance.now() - started)
  return settleFuzzerRun(
    {
      report,
      tierB: tierBEnd.value,
      bmc: bmcEnd.value,
      persisted: mergePersistedReports(
        pinsEnd.value === null
          ? [fuzzEnd.value.persisted]
          : [fuzzEnd.value.persisted, pinsEnd.value],
      ),
      noise: noiseEnd.value,
      repro: [...argv, ...(argv.includes('--seed') ? [] : ['--seed', formatPrngSeed(args.seed)])],
      allowSealedKnownLive: args.allowSealedKnownLive,
      scenarioSeeds,
      elapsedMs,
      json: args.json,
    },
    io,
  )
}

/** Everything one fuzzer run measured; `null` sub-reports are lanes the flags turned off. */
export interface FuzzerRun {
  readonly report: FuzzReport
  /** Tier-B kernel-axiom check over the corpus seeds' refused one-axis cells (`clean-twin-tierb-axioms.mts`). */
  readonly tierB: TierBReport | null
  /** The constructive bounded model checker (`null`: `--no-scenarios`). */
  readonly bmc: BmcSuiteReport | null
  /** What the stored copies of the fuzzed capsules and of the drawn sealer pins said. */
  readonly persisted: PersistedReport
  /** The benign-noise lane (`null` under `--polarity reject`). */
  readonly noise: NoiseRun | null
  /** The arguments that reproduce this run, its seed spelled out. */
  readonly repro: readonly string[]
  /** Report the BMC's stale known-live pins as sealed instead of failing on them (every other BMC gap still fails). */
  readonly allowSealedKnownLive: boolean
  /** The confirmed twin-cell scenario seeds (full run only; `null` under `--fast` / `--no-scenarios`). */
  readonly scenarioSeeds: readonly string[] | null
  readonly elapsedMs: number
  readonly json: boolean
}

/**
 * Why a BMC run proves nothing (`null`: every family is exercised, paired, guard-exact and free of stale pins).
 * `allowSealed` skips the stale-pin check alone. It is the last check, so a tolerated pin's clean twins were all
 * rejected by guards their own facts name, and the pin's guard fired: the pin is sealed, never merely unreached.
 */
function bmcVacuity(bmc: BmcSuiteReport, allowSealed: boolean): string | null {
  const familiesWhere = (gap: (f: BmcFamilyReport) => boolean): string =>
    bmc.families
      .filter(gap)
      .map(f => f.family)
      .join(',')
  const idle = familiesWhere(f => f.checked === 0)
  if (bmc.checked === 0 || idle !== '') return `0 checked clean twins [${idle}]`
  const unpaired = familiesWhere(f => f.positiveWitnessesExpected === 0)
  if (unpaired !== '') return `0 paired positive witnesses declared [${unpaired}]`
  const unguarded = familiesWhere(f => f.expectedRejectGuards.length === 0)
  if (unguarded !== '') return `0 expected reject guards declared [${unguarded}]`
  if (bmc.unrealizedCells.length > 0) return `unrealized cell(s) [${bmc.unrealizedCells.join(',')}]`
  if (bmc.positiveWitnessesConfirmed < bmc.positiveWitnessesExpected)
    return `${bmc.positiveWitnessesConfirmed} of ${bmc.positiveWitnessesExpected} paired positive witness(es) confirmed`
  if (bmc.enumeratedTpRejected.length > 0)
    return `enumerated true positive(s) rejected [${bmc.enumeratedTpRejected.join(',')}]`
  if (bmc.vacuousRejects > 0)
    return `${bmc.vacuousRejects} clean twin(s) rejected before any guard judged them`
  if (bmc.guardMismatches.length > 0)
    return `clean twin(s) rejected by another guard than their facts name [${bmc.guardMismatches.join(',')}]`
  if (bmc.missingRejectGuards.length > 0)
    return `uncovered reject guard(s) [${bmc.missingRejectGuards.join(',')}]`
  return bmc.staleKnownLivePins.length > 0 && !allowSealed
    ? `STALE known-live pin(s) [${bmc.staleKnownLivePins.join(',')}] no longer reproduce: delete them (shrink-only)`
    : null
}

/**
 * Name each family whose true positives the kernel rejected on its own breach line, whatever other gap the run has: the
 * `VACUOUS` line reports only the first gap, and a lost true positive is a recall regression, never a run without a verdict.
 */
function reportBmcLosses(bmc: BmcSuiteReport, io: FuzzerIo): void {
  for (const f of bmc.families) {
    const witnessesLost = f.positiveWitnessesExpected - f.positiveWitnessesConfirmed
    const cellsLost = f.enumeratedTpRejected.length
    if (witnessesLost === 0 && cellsLost === 0) continue
    const loss = {
      family: f.family,
      witnessesLost,
      cellsLost,
      firstCell: f.enumeratedTpRejected[0],
    }
    io.stderr(`BMC_RECALL_REGRESSION ${JSON.stringify(loss)}\n`)
  }
}

/** The corpus pin of one counterexample: a fixed kernel rejects the witness by the guard its own facts name. */
function bmcPinFiles({ shrunk, positiveTwin }: BmcCounterexample) {
  const { family, expectedCleanTwin: expected } = shrunk
  return formatBmcCorpusPin({
    witness: shrunk,
    fixedVerdict: { confirmed: false, family, rejectCode: expected.guard, detail: expected.why },
    positiveTwin,
    outerSignature: bmcOuterSignatureOf(family),
  })
}

/**
 * The run's exit code (0 OK, 1 FP / stale pin, 2 vacuous) plus its report lines. A lane that ran but exercised
 * nothing is vacuous, never OK: a BMC run with a gap (`bmcVacuity`), a Tier-B check with 0 checked edits or an axiom no
 * seed realized, a full run whose twin-cell scenario lane applied 0 mutants (corpus seeds alone never stand in for it),
 * and a fuzz with 0 applied mutants. Every skipped baseline of every lane is reported.
 */
export function settleFuzzerRun(run: FuzzerRun, io: FuzzerIo): number {
  const status = settleLanes(run, io)
  if (status !== 0)
    io.stderr(`kernel-clean-twin-fuzzer: repro: rerun this entry with ${run.repro.join(' ')}\n`)
  return status
}

/** Cells and seeds of the noise lane where a clean twin confirmed. */
const noiseFalsePositives = ({ lane }: NoiseRun): { noise: string; confirmed: true }[] =>
  [
    ...lane.identityMisses.filter(m => m.side === 'fp' && m.confirmed).map(m => m.id),
    ...lane.cells.filter(c => c.side === 'fp' && c.confirmed).map(c => c.cell),
  ].map(noise => ({ noise, confirmed: true }))

/** Report every true positive the store or benign noise lost, and every case without a verdict; how many there were. */
function reportLosses(persisted: PersistedReport, noise: NoiseRun | null, io: FuzzerIo): number {
  const lost = persisted.drift.filter(
    d => d.breach === 'lost_confirmation' && !isKnownPersistedDrift(d),
  )
  for (const d of lost) io.stderr(`PERSISTED_DRIFT ${JSON.stringify(d)}\n`)
  if (noise === null) return lost.length
  const { lane, diff } = noise
  for (const c of diff.regressions) io.stderr(`NOISE_RECALL_REGRESSION ${JSON.stringify(c)}\n`)
  for (const c of diff.unbaselined)
    io.stderr(`NOISE_RECALL_REGRESSION ${JSON.stringify({ ...c, unbaselined: true })}\n`)
  for (const cell of diff.lost)
    io.stderr(
      `NOISE_RECALL_REGRESSION ${JSON.stringify({ cell, reason: 'fixture_identity_lost' })}\n`,
    )
  const split = lane.unreadable.filter(u => u.cause === 'split')
  for (const u of [...split, ...lane.unjudged]) io.stderr(`INCOMPLETE ${JSON.stringify(u)}\n`)
  return (
    lost.length +
    diff.regressions.length +
    diff.unbaselined.length +
    diff.lost.length +
    split.length +
    lane.unjudged.length
  )
}

/** The lane of a run without losses (`reportLosses`): `noise_known_fn` counts its drops, all recorded by the baseline. */
function noiseSummary({ lane }: NoiseRun): string {
  const tp = lane.cells.filter(c => c.side === 'tp')
  const dropped = tp.filter(c => !c.confirmed).length
  return (
    ` noise_tp=${tp.length - dropped}/${tp.length} noise_decoys=${lane.cells.length - tp.length} noise_fp=0 ` +
    `noise_regressions=0 noise_known_fn=${dropped} noise_unbaselined=0 ` +
    `noise_unreadable=${lane.unreadable.length}`
  )
}

function settleLanes(run: FuzzerRun, io: FuzzerIo): number {
  const { report, tierB, bmc, persisted, noise, elapsedMs: ms } = run
  if (run.json)
    io.stdout(
      `${JSON.stringify({ ...report, tierB, bmc, persisted, noise, elapsedMs: ms }, null, 2)}\n`,
    )
  const knownDrift = persisted.drift.filter(isKnownPersistedDrift)
  for (const d of knownDrift) io.stderr(`KNOWN_PERSISTED_DRIFT ${JSON.stringify(d)}\n`)
  for (const b of report.skippedBaselines)
    io.stderr(
      `kernel-clean-twin-fuzzer: baseline ${b.fixture} does not confirm (${String(b.rejectedBy)}); skipped` +
        `${b.armIdentityInterim ? ' (arm-identity interim)' : ''}\n`,
    )
  for (const b of tierB?.skippedBaselines ?? [])
    io.stderr(
      `kernel-clean-twin-fuzzer: tier-b seed ${b.seed} does not confirm on ${b.evaluator} ` +
        `(${String(b.rejectedBy)}); skipped\n`,
    )
  for (const k of bmc?.knownLive ?? [])
    io.stderr(`KNOWN_LIVE_P0 ${JSON.stringify({ ...k.pin, cells: k.cells, bmc: k.witness })}\n`)
  const witnesses = [
    ...(tierB?.counterexamples ?? []).map(w => ({ tierB: w })),
    ...(bmc?.counterexamples ?? []).map(w => ({ bmc: w })),
    ...persisted.counterexamples,
    ...persisted.drift.filter(d => d.breach === 'false_positive' && !isKnownPersistedDrift(d)),
    ...(noise === null ? [] : noiseFalsePositives(noise)),
  ]
  if (report.counterexamples.length > 0 || witnesses.length > 0) {
    for (const c of report.counterexamples) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(c)}\n`)
    for (const w of witnesses) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(w)}\n`)
    for (const c of bmc?.counterexamples ?? [])
      for (const file of bmcPinFiles(c)) io.stderr(`BMC_PIN ${JSON.stringify(file)}\n`)
    io.stderr(
      `kernel-clean-twin-fuzzer: FAIL ${report.counterexamples.length} adversarial clean-twin mutant(s) and ` +
        `${witnesses.length} BMC cell(s) / axiom edit(s) / stored or noisy clean twin(s) confirmed (0.0% FP contract broken) — fix the kernel ` +
        `before R3-05 review\n`,
    )
    return 1
  }
  if (bmc !== null) reportBmcLosses(bmc, io)
  const bmcGap = bmc === null ? null : bmcVacuity(bmc, run.allowSealedKnownLive)
  if (bmcGap !== null) {
    io.stderr(`kernel-clean-twin-fuzzer: VACUOUS bmc check: ${bmcGap}\n`)
    return 2
  }
  // Past the BMC gate only `allowSealedKnownLive` leaves a stale pin.
  if (bmc !== null && bmc.staleKnownLivePins.length > 0)
    io.stderr(
      `kernel-clean-twin-fuzzer: KNOWN_LIVE_SEALED pin(s) [${bmc.staleKnownLivePins.join(',')}] no longer reproduce: ` +
        `stale-pin check skipped (--allow-sealed-known-live); the merged tree must delete them (shrink-only)\n`,
    )
  if (tierB !== null && (tierB.checked === 0 || tierB.unrealizedAxioms.length > 0)) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS tier-b check: ${tierB.seeds} seed(s), ${tierB.checked} checked, ` +
        `unrealized axiom(s) [${tierB.unrealizedAxioms.join(',')}]\n`,
    )
    return 2
  }
  const flips = unexpectedRecallFlips(tierB?.recallFlips ?? [])
  if (flips.length > 0) {
    for (const f of flips) io.stderr(`TIERB_RECALL_FLIP ${JSON.stringify(f)}\n`)
    io.stderr(
      `kernel-clean-twin-fuzzer: FAIL ${flips.length} true positive(s) refused under a principal renaming, or under a ` +
        `reordered / duplicated ledger by a guard other than causal_spec_malformed\n`,
    )
    return 2
  }
  const losses = reportLosses(persisted, noise, io)
  if (losses > 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: FAIL ${losses} true positive(s) lost, or case(s) without a verdict, once stored or ` +
        `under benign noise\n`,
    )
    return 2
  }
  // The corpus lanes ran exactly when the BMC did: they always store a capsule and a mutant, and realize every mutator.
  if (bmc !== null && (persisted.capsules === 0 || persisted.mutants === 0)) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS persisted replay: ${persisted.capsules} capsule(s), ` +
        `${persisted.mutants} mutant(s) stored\n`,
    )
    return 2
  }
  if (noise !== null && (noise.lane.cells.length === 0 || noise.lane.idle.length > 0)) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS noise lane: ${noise.lane.cells.length} cell(s), idle mutator(s) ` +
        `[${noise.lane.idle.join(',')}]\n`,
    )
    return 2
  }
  if (run.scenarioSeeds !== null) {
    const seeds = new Set(run.scenarioSeeds)
    if (!report.applied.some(a => seeds.has(a.fixture))) {
      io.stderr(
        `kernel-clean-twin-fuzzer: VACUOUS scenario lane: ${seeds.size} confirmed twin-cell seed(s), 0 applied ` +
          `mutants on them\n`,
      )
      return 2
    }
  }
  if (report.appliedCount === 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS ${report.fixtures} fixture(s), 0 applied mutants — nothing was fuzzed\n`,
    )
    return 2
  }
  const summary =
    `kernel-clean-twin-fuzzer: OK fixtures=${report.fixtures} applied=${report.appliedCount} ` +
    `skipped=${report.skipped.length} fp=0` +
    (tierB === null
      ? ''
      : ` tierb_anchors=${tierB.anchors} tierb_checked=${tierB.checked} ` +
        `tierb_recall_flips=${tierB.recallFlips.length}`) +
    (bmc === null
      ? ''
      : ` bmc_families=${bmc.families.length} bmc_checked=${bmc.checked} ` +
        `bmc_unrealized=${bmc.unrealizedCells.length} bmc_tp=${bmc.positiveWitnessesConfirmed} ` +
        `bmc_missing_guards=${bmc.missingRejectGuards.length} ` +
        `bmc_tp_cells=${bmc.enumeratedTpConfirmed} bmc_indeterminate=${bmc.indeterminateCells} ` +
        `bmc_known_live=${bmc.knownLive.length}`) +
    ` persisted_capsules=${persisted.capsules} persisted_mutants=${persisted.mutants} persisted_fp=0 persisted_fn=0 ` +
    `persisted_known_drift=${knownDrift.length}` +
    (noise === null ? '' : noiseSummary(noise)) +
    ` elapsedMs=${ms}\n`
  if (run.json) io.stderr(summary)
  else io.stdout(summary)
  return 0
}

if (import.meta.main) {
  // Pure in-process replay (no seam pool): never LOCAL_DISABLED_FORBID_HEAVY (the scenario entry is the heavy run).
  process.exitCode = await main(
    process.argv.slice(2),
    {
      stdout: chunk => process.stdout.write(chunk),
      stderr: chunk => process.stderr.write(chunk),
    },
    { kind: 'absent' },
  )
}

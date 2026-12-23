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
 * `tests/parity/corpus/` the kernel still confirms is a further seed (replayed through BOTH `kernel.evaluateCausalProof` and
 * `evaluateSnapshot`; either confirming a mutant is an FP), and the exhaustive relational model checker (`clean-twin-model-checker.mts`: 1,024 cells of
 * tenant x role x owner x grant x wire x host order) runs over one seed per proof class. `--fast` runs only this lane
 * (no seam pool, `<5s`); the full run adds the twin-cell scenario seeds. The same lane runs the 48-cell
 * DB-Ownership & Frame-Stability sub-cube over the host DB row bracket seeds (each live red-team finding pinned in the
 * shrink-only `KNOWN_LIVE_DB_FRAME` prints a `KNOWN_LIVE_P0` line instead of failing; a stale pin fails) and the
 * Auth-Lifecycle invariant (`403_revocation`) over the corpus. Every DB-plane owner-create TP of the corpus (a
 * `tenancyPin` sealing a `db_create_span`) seeds the DB-create sub-cube (`clean-twin-model-dbcreate.mts`): every variant
 * of the 12 Family M arms (`clean-twin-mutators-dbrow.mts`) alone and stacked in pairs, each one realized.
 *
 * Both modes also run the constructive bounded model checker (`clean-twin-bmc.mts`, one pool job per family
 * `clean-twin-bmc-registry.mts` discovers): whole multi-exchange rounds built from scratch, never from a corpus seed. A
 * confirming clean twin prints its shrunk witness (`CLEAN_TWIN_FP {"bmc": ...}`) and the ready-to-drop corpus pin files
 * (`BMC_PIN`); one a family pins as known live prints a `KNOWN_LIVE_P0` line instead.
 *
 * Exit 0: every applied mutant and every realized must-reject model cell rejected (0 FP), at least one mutator applied.
 * Exit 1: a mutant confirmed; stderr carries each exact `{ fixture, mutator, variant, confirmed: true }`
 * counterexample, and each confirming model cell as its auto-shrunk minimal `{ model: witness }` JSON (both on `CLEAN_TWIN_FP` lines).
 * Exit 2: usage / fixture-load / unscoreable twin-cell error, or a vacuous run: zero applied mutants overall or on
 * the twin-cell scenario seeds, or a model / DB-frame / lifecycle lane that realized nothing (or left an axis value
 * or invariant unrealized where one is required), or a BMC family that checked or declared nothing, left a cell unrealized,
 * lost a true positive or a declared reject guard, was rejected by another guard than its facts name or by a
 * harness-misuse code, or holds a stale known-live pin (tolerated under `--allow-sealed-known-live`); see
 * `settleFuzzerRun`.
 * Exit 75 (`POOL_FAULT_EXIT`, = INFRA_FAULT_EXIT): a pool worker crashed or exited without a report — no verdict,
 * never a blame (a job that threw inside a worker is a deterministic fault instead: exit 2).
 *
 * Pool (`clean-twin-worker-pool.mts`): the model check, the property world chunks and the single-mutator fuzz shards
 * all queue on one `worker_threads` pool whose workers start as jobs queue (the model check first, right after the
 * corpus walk); this thread computes the world tables once (`worldTables`) and runs the DB frame and lifecycle lanes
 * while the workers load and run, then merges every lane in order and drains the pool (`close`).
 *
 * Flags: `--input <path>` (KIS snapshot or `{ oracle, vulnerable: { input } }` case JSON), `--no-scenarios` (only
 * `--input` subjects: no scenario, corpus or model seeds), `--fast` (corpus seeds + model checker, no twin cells),
 * `--deep` (the BMC families' full product instead of their fast tier), `--json` (full report on stdout),
 * `--allow-sealed-known-live` (a BMC known-live pin the kernel under test seals prints `KNOWN_LIVE_SEALED` instead of
 * failing as stale; only the base-pinned grader `clean-twin-fuzz-grader.mts` passes it: base's pins cannot know the seal),
 * `--worlds <N>` (seeded property worlds over the corpus seeds, default 10000, 0 = off;
 * `clean-twin-property-fuzzer.mts`: 1–3 stacked mutators per world on a `worker_threads` pool, each confirming world a `CLEAN_TWIN_FP {"property": ...}` line with its greedy-shrunk chain), `--seed <uint32>` (the worlds' stream).
 */
import { readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'

import type { FuzzFixture, FuzzReport, FuzzSubject } from './lib/clean-twin-mutator.mts'
import {
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  loadAllCorpusSeeds,
  modelSeedsOf,
} from './lib/clean-twin-corpus-seeds.mts'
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
import { evaluateFuzzSubject, runFuzzShards } from './lib/clean-twin-fuzz-shards.mts'
import { modelCheckDbCreate, type DbCreateCubeReport } from './lib/clean-twin-model-dbcreate.mts'
import { runModelShards } from './lib/clean-twin-model-shards.mts'
import { runPropertyWorlds, type PropertyReport } from './lib/clean-twin-property-fuzzer.mts'
import {
  type CleanTwinPool,
  createCleanTwinPool,
  PoolJobThrew,
} from './lib/clean-twin-worker-pool.mts'
import {
  checkLifecycleInvariants,
  KNOWN_LIVE_DB_FRAME,
  modelCheckDbFrame,
  runTierBShards,
  type DbFrameReport,
  type LifecycleReport,
  type ModelReport,
  type TierBReport,
} from './lib/clean-twin-model-checker.mts'

/**
 * EX_TEMPFAIL (`merge-infra-verdict.mts` INFRA_FAULT_EXIT; pinned equal in `tests/clean-twin-worker-pool.test.ts`): a
 * pool worker crashed or never reported. A local constant so this entry never loads the merge-infra module graph (its
 * computed `import()` would make every suite spawning the fuzzer an untraceable, always-selected one).
 */
const POOL_FAULT_EXIT = 75

interface Args {
  readonly inputs: readonly string[]
  readonly scenarios: boolean
  readonly fast: boolean
  readonly json: boolean
  readonly bmcTier: BmcTier
  readonly allowSealedKnownLive: boolean
  /** Seeded property worlds over the corpus seeds (0 = lane off). */
  readonly worlds: number
  readonly seed: number
}

/** `--worlds` / `--seed` default: the pre-enqueue gate's 10k-world lane under one fixed, reproducible stream. */
const PRE_ENQUEUE_WORLDS = 10_000
const WORLD_STREAM_SEED = 0x6b6f766f

/** A decimal integer flag value in `[0, max]`. */
function intFlag(flag: string, v: string | undefined, max: number): number {
  const n = Number(v)
  if (v === undefined || !Number.isSafeInteger(n) || String(n) !== v || n < 0 || n > max)
    throw new Error(`${flag} needs an integer in [0, ${max}], got ${JSON.stringify(v)}`)
  return n
}

function parseArgs(argv: readonly string[]): Args {
  const inputs: string[] = []
  let scenarios = true
  let json = false
  let fast = false
  let bmcTier: BmcTier = 'fast'
  let allowSealedKnownLive = false
  let worlds = PRE_ENQUEUE_WORLDS
  let seed = WORLD_STREAM_SEED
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
    else if (a === '--worlds') worlds = intFlag(a, argv[++i], Number.MAX_SAFE_INTEGER)
    else if (a === '--seed') seed = intFlag(a, argv[++i], 0xffffffff)
    else throw new Error(`unknown argument ${a}`)
  }
  if (bmcTier === 'deep' && !scenarios) throw new Error('--deep and --no-scenarios are exclusive')
  if (allowSealedKnownLive && !scenarios)
    throw new Error('--allow-sealed-known-live and --no-scenarios are exclusive')
  if (fast && !scenarios) throw new Error('--fast and --no-scenarios are exclusive')
  return { inputs, scenarios, fast, json, bmcTier, allowSealedKnownLive, worlds, seed }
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
  // Every CPU lane (model check, property worlds, single-mutator fuzz) queues on this one pool; a worker starts when a
  // queued job finds none idle, so a lone `--input` case loads the kernel graph on one thread, not on every core.
  const pool = createCleanTwinPool()
  try {
    return await runLanes(args, lane, pool, io, started)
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

/** The lanes of one run on `pool`, settled in a fixed order; resolves to the process exit code. */
async function runLanes(
  args: Args,
  lane: ScenarioLane,
  pool: CleanTwinPool,
  io: FuzzerIo,
  started: number,
): Promise<number> {
  let fixtures: FuzzFixture[]
  let misses: SeedMiss[] = []
  let dbFrame: DbFrameReport | null = null
  let lifecycle: LifecycleReport | null = null
  let dbCreate: DbCreateCubeReport | null = null
  let modelRun: Promise<ModelReport> | null = null
  let tierBRun: Promise<TierBReport> | null = null
  let worlds: Promise<PropertyReport> | null = null
  let bmcRun: Promise<BmcSuiteReport> | null = null
  let scenarioSeeds: readonly string[] | null = null
  try {
    fixtures = inputFixtures(args)
    if (args.scenarios) {
      // First, so a malformed registry (exit 2) never leaves a queued job behind.
      const bmcFamilies = await loadBmcFamilies()
      const corpus = loadAllCorpusSeeds()
      // The model check goes first, one job per seed, so its shards spread over the workers ahead of the world chunks.
      modelRun = runModelShards(pool, modelSeedsOf(corpus.causal))
      tierBRun = runTierBShards(pool, modelSeedsOf(corpus.causal))
      bmcRun = runBmcLane(pool, bmcFamilies, args.bmcTier)
      // The world tables are computed here, on this thread, while the model check's workers start up.
      worlds =
        args.worlds > 0
          ? runPropertyWorlds(pool, corpus.causal, { worlds: args.worlds, seed: args.seed })
          : null
      // All awaited below; marked handled so an exit-2 throw first never also reports them unhandled.
      modelRun.catch(() => undefined)
      tierBRun.catch(() => undefined)
      worlds?.catch(() => undefined)
      bmcRun.catch(() => undefined)
      dbFrame = modelCheckDbFrame(dbFrameSeeds(), DB_FRAME_EVALUATORS)
      lifecycle = checkLifecycleInvariants(corpus.lifecycle)
      dbCreate = modelCheckDbCreate(corpus.dbCreate, evaluateFuzzSubject)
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
  const [fuzzEnd, modelEnd, worldsEnd, tierBEnd, bmcEnd] = await Promise.allSettled([
    runFuzzShards(pool, fixtures),
    modelRun,
    worlds,
    tierBRun,
    bmcRun,
  ])
  if (
    fuzzEnd.status === 'rejected' ||
    modelEnd.status === 'rejected' ||
    worldsEnd.status === 'rejected' ||
    tierBEnd.status === 'rejected' ||
    bmcEnd.status === 'rejected'
  ) {
    const failures = [
      { lane: 'fuzz', end: fuzzEnd },
      { lane: 'model check', end: modelEnd },
      { lane: 'tier-b axioms', end: tierBEnd },
      { lane: 'property worlds', end: worldsEnd },
      { lane: 'bmc', end: bmcEnd },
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
  const report = {
    ...fuzzEnd.value,
    skippedBaselines: [...misses, ...fuzzEnd.value.skippedBaselines],
  }
  const elapsedMs = Math.round(performance.now() - started)
  return settleFuzzerRun(
    {
      report,
      model: modelEnd.value,
      tierB: tierBEnd.value,
      bmc: bmcEnd.value,
      allowSealedKnownLive: args.allowSealedKnownLive,
      dbFrame,
      lifecycle,
      dbCreate,
      property: worldsEnd.value,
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
  readonly model: ModelReport | null
  /** Tier-B kernel-axiom check over the model seeds' refused one-axis cells (`clean-twin-tierb-axioms.mts`). */
  readonly tierB: TierBReport | null
  /** The constructive bounded model checker (`null`: `--no-scenarios`). */
  readonly bmc: BmcSuiteReport | null
  /** Report the BMC's stale known-live pins as sealed instead of failing on them (every other BMC gap still fails). */
  readonly allowSealedKnownLive: boolean
  readonly dbFrame: DbFrameReport | null
  readonly lifecycle: LifecycleReport | null
  /** The DB-create sub-cube over the corpus DB-plane owner-create seeds (`null`: `--no-scenarios`). */
  readonly dbCreate: DbCreateCubeReport | null
  /** The seeded property worlds (`null`: `--no-scenarios` or `--worlds 0`). */
  readonly property: PropertyReport | null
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
 * nothing is vacuous, never OK: the model check with 0 realized must-reject cells, the DB frame sub-cube with 0
 * realized cells or an axis value no seed realized, the lifecycle lane with 0 checked invariants or an invariant no
 * seed realized, a BMC run with a gap (`bmcVacuity`), the DB-create sub-cube with 0 seeds, 0 realized cells or a Family M variant no seed realized alone, a
 * full run whose
 * twin-cell scenario lane applied 0 mutants (corpus seeds alone never stand in for it), and a fuzz with 0 applied
 * mutants. Every skipped baseline of every lane is reported.
 */
export function settleFuzzerRun(run: FuzzerRun, io: FuzzerIo): number {
  const { report, model, tierB, bmc, dbFrame, lifecycle, dbCreate, property, elapsedMs: ms } = run
  if (run.json)
    io.stdout(
      `${JSON.stringify({ ...report, modelCheck: model, tierB, bmc, dbFrame, lifecycle, dbCreate, property, elapsedMs: ms }, null, 2)}\n`,
    )
  for (const b of report.skippedBaselines)
    io.stderr(
      `kernel-clean-twin-fuzzer: baseline ${b.fixture} does not confirm (${String(b.rejectedBy)}); skipped\n`,
    )
  for (const lane of [
    { name: 'model', skipped: model?.skippedBaselines ?? [] },
    { name: 'tier-b', skipped: tierB?.skippedBaselines ?? [] },
    { name: 'db-frame', skipped: dbFrame?.skippedBaselines ?? [] },
    { name: 'lifecycle', skipped: lifecycle?.skippedBaselines ?? [] },
    { name: 'db-create', skipped: dbCreate?.skippedBaselines ?? [] },
  ])
    for (const b of lane.skipped)
      io.stderr(
        `kernel-clean-twin-fuzzer: ${lane.name} seed ${b.seed} does not confirm` +
          `${'evaluator' in b ? ` on ${b.evaluator}` : ''} (${String(b.rejectedBy)}); skipped\n`,
      )
  for (const w of dbFrame?.knownLive ?? []) {
    const pin = KNOWN_LIVE_DB_FRAME.find(k => k.id === w.knownLive)
    io.stderr(
      `KNOWN_LIVE_P0 ${JSON.stringify({ id: w.knownLive, gatedOn: pin?.gatedOn, site: pin?.site, dbFrame: w })}\n`,
    )
  }
  for (const k of bmc?.knownLive ?? [])
    io.stderr(`KNOWN_LIVE_P0 ${JSON.stringify({ ...k.pin, cells: k.cells, bmc: k.witness })}\n`)
  const witnesses = [
    ...(model?.counterexamples ?? []).map(w => ({ model: w })),
    ...(tierB?.counterexamples ?? []).map(w => ({ tierB: w })),
    ...(bmc?.counterexamples ?? []).map(w => ({ bmc: w })),
    ...(dbFrame?.counterexamples ?? []).map(w => ({ dbFrame: w })),
    ...(lifecycle?.counterexamples ?? []).map(w => ({ lifecycle: w })),
    ...(dbCreate?.counterexamples ?? []).map(w => ({ dbCreate: w })),
    ...(property === null
      ? []
      : property.counterexamples.map(w => ({ property: { ...w, seed: property.seed } }))),
  ]
  if (report.counterexamples.length > 0 || witnesses.length > 0) {
    for (const c of report.counterexamples) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(c)}\n`)
    for (const w of witnesses) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(w)}\n`)
    for (const c of bmc?.counterexamples ?? [])
      for (const file of bmcPinFiles(c)) io.stderr(`BMC_PIN ${JSON.stringify(file)}\n`)
    io.stderr(
      `kernel-clean-twin-fuzzer: FAIL ${report.counterexamples.length} adversarial clean-twin mutant(s) and ` +
        `${witnesses.length} model cell(s) / invariant(s) confirmed (0.0% FP contract broken) — fix the kernel ` +
        `before R3-05 review\n`,
    )
    return 1
  }
  if ((dbFrame?.staleKnownLive.length ?? 0) > 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: STALE known-live pin(s) ${dbFrame?.staleKnownLive.join(',')} no longer ` +
        `reproduce: delete them from KNOWN_LIVE_DB_FRAME (shrink-only)\n`,
    )
    return 1
  }
  if (model !== null && model.checked === 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS model check: ${model.seeds} seed(s), 0 realized must-reject cells\n`,
    )
    return 2
  }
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
  if (dbFrame !== null && (dbFrame.realized === 0 || dbFrame.unrealizedValues.length > 0)) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS db-frame check: ${dbFrame.seeds} seed(s), ${dbFrame.realized} realized ` +
        `cell(s), unrealized axis value(s) [${dbFrame.unrealizedValues.join(',')}]\n`,
    )
    return 2
  }
  if (
    lifecycle !== null &&
    (lifecycle.checked === 0 || lifecycle.unrealizedInvariants.length > 0)
  ) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS lifecycle check: ${lifecycle.seeds} seed(s), ${lifecycle.checked} ` +
        `checked, unrealized invariant(s) [${lifecycle.unrealizedInvariants.join(',')}]\n`,
    )
    return 2
  }
  if (
    dbCreate !== null &&
    (dbCreate.seeds === 0 || dbCreate.realized === 0 || dbCreate.unrealizedPoints.length > 0)
  ) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS db-create check: ${dbCreate.seeds} seed(s), ${dbCreate.realized} realized ` +
        `cell(s), unrealized point(s) [${dbCreate.unrealizedPoints.join(',')}]\n`,
    )
    return 2
  }
  if (property !== null && property.applied === 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS property lane: ${property.worlds} world(s), 0 replayed a stacked mutant\n`,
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
    (model === null
      ? ''
      : ` model_seeds=${model.seeds} model_cells=${model.cells} model_checked=${model.checked} ` +
        `model_unrealized=${model.unrealized}`) +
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
    (dbFrame === null
      ? ''
      : ` db_frame_cells=${dbFrame.cells} db_frame_realized=${dbFrame.realized} ` +
        `known_live_p0=${dbFrame.knownLive.length}`) +
    (dbCreate === null
      ? ''
      : ` db_create_seeds=${dbCreate.seeds} db_create_arms=${dbCreate.arms} ` +
        `db_create_points=${dbCreate.points} db_create_cells=${dbCreate.cells} ` +
        `db_create_realized=${dbCreate.realized}`) +
    (lifecycle === null ? '' : ` lifecycle_checked=${lifecycle.checked}`) +
    (property === null ? '' : ` property_worlds=${property.worlds}`) +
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

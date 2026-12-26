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
 * and `evaluateSnapshot`; either confirming a mutant is an FP). The Auth-Lifecycle, DB-create and host DB row bracket
 * seeds, which only some mutators or a re-sealing evaluator can judge, are fuzzed apart and merged into the same report
 * (`fuzzScopedSeeds`). `--fast` runs only this lane (no seam pool, `<5s`); the full run adds the twin-cell scenario seeds.
 *
 * Both modes also run the constructive bounded model checker (`clean-twin-bmc.mts`, one pool job per family
 * `clean-twin-bmc-registry.mts` discovers): whole multi-exchange rounds built from scratch, never from a corpus seed. A
 * confirming clean twin prints its shrunk witness (`CLEAN_TWIN_FP {"bmc": ...}`) and the ready-to-drop corpus pin files
 * (`BMC_PIN`); one a family pins as known live prints a `KNOWN_LIVE_P0` line instead. The Tier-B kernel axioms
 * (`clean-twin-tierb-axioms.mts`) are checked over one corpus seed per proof class.
 *
 * Exit 0: every applied mutant, every BMC clean twin and every axiom edit rejected (0 FP), at least one mutator applied.
 * Exit 1: a mutant confirmed; stderr carries each exact `{ fixture, mutator, variant, confirmed: true }`
 * counterexample, and each confirming BMC cell / axiom edit as its `{ bmc | tierB: witness }` JSON (all on `CLEAN_TWIN_FP`
 * lines).
 * Exit 2: usage / fixture-load / unscoreable twin-cell error, or a vacuous run: zero applied mutants overall, on the
 * twin-cell scenario seeds or on a scoped seed lane, a Tier-B axiom no seed realized, an unexpected Tier-B recall flip
 * (`unexpectedRecallFlips`), or a BMC family that checked or
 * declared nothing, left a cell unrealized, lost a true positive or a declared reject guard, was rejected by another
 * guard than its facts name or by a harness-misuse code, or holds a stale known-live pin (tolerated
 * under `--allow-sealed-known-live`); see `settleFuzzerRun`.
 * Exit 75 (`POOL_FAULT_EXIT`, = INFRA_FAULT_EXIT): a pool worker crashed or exited without a report — no verdict,
 * never a blame (a job that threw inside a worker is a deterministic fault instead: exit 2).
 *
 * Pool (`clean-twin-worker-pool.mts`): the Tier-B check, the BMC families and the single-mutator fuzz shards all queue
 * on one `worker_threads` pool whose workers start as jobs queue; this thread fuzzes the scoped seeds while the workers
 * load and run, then merges every lane in order and drains the pool (`close`).
 *
 * Flags: `--input <path>` (KIS snapshot or `{ oracle, vulnerable: { input } }` case JSON), `--no-scenarios` (only
 * `--input` subjects: no scenario, corpus, BMC or Tier-B lane), `--fast` (every lane but the twin cells), `--deep` (the
 * BMC families' full product instead of their fast tier), `--json` (full report on stdout),
 * `--allow-sealed-known-live` (a BMC known-live pin the kernel under test seals prints `KNOWN_LIVE_SEALED` instead of
 * failing as stale; only the base-pinned grader `clean-twin-fuzz-grader.mts` passes it: base's pins cannot know the seal).
 */
import { readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'

import type { FuzzFixture, FuzzReport, FuzzSubject } from './lib/clean-twin-mutator.mts'
import { loadAllCorpusSeeds, modelSeedsOf } from './lib/clean-twin-corpus-seeds.mts'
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
import { fuzzScopedSeeds, mergeFuzzReports, runFuzzShards } from './lib/clean-twin-fuzz-shards.mts'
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

interface Args {
  readonly inputs: readonly string[]
  readonly scenarios: boolean
  readonly fast: boolean
  readonly json: boolean
  readonly bmcTier: BmcTier
  readonly allowSealedKnownLive: boolean
}

function parseArgs(argv: readonly string[]): Args {
  const inputs: string[] = []
  let scenarios = true
  let json = false
  let fast = false
  let bmcTier: BmcTier = 'fast'
  let allowSealedKnownLive = false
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
    else throw new Error(`unknown argument ${a}`)
  }
  if (bmcTier === 'deep' && !scenarios) throw new Error('--deep and --no-scenarios are exclusive')
  if (allowSealedKnownLive && !scenarios)
    throw new Error('--allow-sealed-known-live and --no-scenarios are exclusive')
  if (fast && !scenarios) throw new Error('--fast and --no-scenarios are exclusive')
  return { inputs, scenarios, fast, json, bmcTier, allowSealedKnownLive }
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
  let scopedFuzz: FuzzReport | null = null
  let tierBRun: Promise<TierBReport> | null = null
  let bmcRun: Promise<BmcSuiteReport> | null = null
  let scenarioSeeds: readonly string[] | null = null
  try {
    fixtures = inputFixtures(args)
    if (args.scenarios) {
      // First, so a malformed registry (exit 2) never leaves a queued job behind.
      const bmcFamilies = await loadBmcFamilies()
      const corpus = loadAllCorpusSeeds()
      tierBRun = runTierBShards(pool, modelSeedsOf(corpus.causal))
      bmcRun = runBmcLane(pool, bmcFamilies, args.bmcTier)
      // Both awaited below; marked handled so an exit-2 throw first never also reports them unhandled.
      tierBRun.catch(() => undefined)
      bmcRun.catch(() => undefined)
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
  const [fuzzEnd, tierBEnd, bmcEnd] = await Promise.allSettled([
    runFuzzShards(pool, fixtures),
    tierBRun,
    bmcRun,
  ])
  if (
    fuzzEnd.status === 'rejected' ||
    tierBEnd.status === 'rejected' ||
    bmcEnd.status === 'rejected'
  ) {
    const failures = [
      { lane: 'fuzz', end: fuzzEnd },
      { lane: 'tier-b axioms', end: tierBEnd },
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
  const fuzzed = mergeFuzzReports([fuzzEnd.value, ...(scopedFuzz === null ? [] : [scopedFuzz])])
  const report = { ...fuzzed, skippedBaselines: [...misses, ...fuzzed.skippedBaselines] }
  const elapsedMs = Math.round(performance.now() - started)
  return settleFuzzerRun(
    {
      report,
      tierB: tierBEnd.value,
      bmc: bmcEnd.value,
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
  const { report, tierB, bmc, elapsedMs: ms } = run
  if (run.json) io.stdout(`${JSON.stringify({ ...report, tierB, bmc, elapsedMs: ms }, null, 2)}\n`)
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
  ]
  if (report.counterexamples.length > 0 || witnesses.length > 0) {
    for (const c of report.counterexamples) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(c)}\n`)
    for (const w of witnesses) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(w)}\n`)
    for (const c of bmc?.counterexamples ?? [])
      for (const file of bmcPinFiles(c)) io.stderr(`BMC_PIN ${JSON.stringify(file)}\n`)
    io.stderr(
      `kernel-clean-twin-fuzzer: FAIL ${report.counterexamples.length} adversarial clean-twin mutant(s) and ` +
        `${witnesses.length} BMC cell(s) / axiom edit(s) confirmed (0.0% FP contract broken) — fix the kernel ` +
        `before R3-05 review\n`,
    )
    return 1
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
  const flips = unexpectedRecallFlips(tierB?.recallFlips ?? [])
  if (flips.length > 0) {
    for (const f of flips) io.stderr(`TIERB_RECALL_FLIP ${JSON.stringify(f)}\n`)
    io.stderr(
      `kernel-clean-twin-fuzzer: FAIL ${flips.length} true positive(s) refused under a principal renaming, or under a ` +
        `reordered / duplicated ledger by a guard other than causal_spec_malformed\n`,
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

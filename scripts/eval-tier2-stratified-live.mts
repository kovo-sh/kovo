#!/usr/bin/env node
/**
 * Wave-0 Step 1 falsifier (`~$2` live, `$0` with `--dry-run`): the REAL multi-turn Tier 2 reviewer over stratified
 * decoys and violations, on the DeepSeek Flash scan profile. It is a screening eval, never a merge gate.
 *
 * Every case runs the production path: sealed fixture capsule -> `selectWireLeads` -> blinded case file ->
 * `bindPinnedRepoReviewer` (`/repos` = the staged intake commit, read-only; `bash` + `submit_verdict`) ->
 * `createVerdictSubmissions` -> intake-commit span attestation -> `settleTier2Assessment`. The one
 * difference from a run close: the `$0` wire gate is RECORDED instead of applied, so one
 * conversation yields both counts: `bypassed` (every answered case) and `gateOn` (every case the production gate lets
 * through). A conviction is settled on the effect the gate sealed; on a refused case, on the one its claim asserts.
 *
 * One arm, `basis_enum` (`lib/tier2-stratified-arms.mts`): production. The report counts the four confidence levels per
 * stratum and two operating points on the same conversations: `high` alone (what production surfaces), and `high` + `medium`.
 *
 * Strata: `g4_open` (the 89 open-by-design decoys), `write_decoy` (that corpus's `write-decoys/` root),
 * `g4_violation`, and from `--real-corpus <root>` (a private corpus of the same `apps/` + `cases/` layout)
 * `real_target_decoy` and `blocked_critical_high`. `--corpus <dir>` fills those two (and `medium_violation`) from a recorded
 * `kovo.tier2-corpus/v1` bundle instead: real capsules, so a blocked case the current kernel confirms counts as Tier 1
 * recall. `wire_write_accepted_no_readback` (a 2xx write with no recorded state
 * delta) is measured across all of them as its own cut. A stratum below its Gate G1 size is `incomplete`, never a pass,
 * and so is any unanswered conversation: a silent model convicts nothing.
 *
 * Shell commands run in rootless `bwrap` sandboxes (`lib/bwrap-worker-backend.mts`). The seeded trial order mixes
 * apps and strata. An app's sandboxes end with its last case or at early stop. Reviewers share one provider circuit.
 *
 *   node scripts/eval-tier2-stratified-live.mts --dry-run [--corpus <dir> | --real-corpus <root>] [--json]
 *   node scripts/eval-tier2-stratified-live.mts --census [--trials <trials.jsonl>] [--json]   (`$0`, offline)
 *   node scripts/eval-tier2-stratified-live.mts --live [flags]      (needs bwrap + a Flash profile)
 * @merge-gate-offline-argv --dry-run
 * Live artifacts: `<out-dir>/trials.jsonl`, `<out-dir>/report.json`, and `<out-dir>/summary.md`.
 * Exit: 0 dry run valid or census done / an arm passes Gate G1, 1 early stop or no arm passes, 2 usage / setup error.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import {
  brandPhase1AbortSignal,
  brandPhase2AbortSignal,
  type Phase2AbortSignal,
} from '../src/server/core/lifecycle/phase-signals.ts'
import { randomUUID } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { readTier2AttorneyConfig } from '../src/server/core/config/index.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  bindPinnedRepoReviewer,
  openReviewWall,
  type BoundPinnedRepoReviewer,
  type ReviewerSession,
} from '../src/server/orchestration/pinned-repo-reviewer.ts'
import {
  privateModelProfiles,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  verifyCitedSpans,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  settleTier2Assessment,
  VERDICT_CONFIDENCES,
  type ReviewerReply,
  type VerdictConfidence,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { stageAppRepo } from '../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { registerBenchmarkProviderHooks } from './lib/benchmark-provider-hooks.ts'
import { BwrapWorkerBackend } from './lib/bwrap-worker-backend.mts'
import { isLockedModel, operatorModelCustody, seedScanStore } from './lib/eval-model-custody.mts'
import {
  loadTier2Corpus,
  stageTier2CorpusRepos,
  type Tier2Corpus,
} from './lib/tier2-corpus-contract.mts'
import { ARM_IDS, briefOf, parseArmIds, type ArmId } from './lib/tier2-stratified-arms.mts'
import {
  bundleScreenCasesOf,
  censusLines,
  censusOf,
  decodeRecordedReplies,
  identityReadCountsOf,
  loadScreenCases,
  STRATA,
  type IdentityReadCounts,
  type ScreenCase,
  type StratumId,
} from './lib/tier2-stratified-census.mts'
import { runStratifiedTrials, shuffleWithSeed } from './lib/tier2-stratified-live-runner.mts'
import {
  DECOY_STRATA,
  G1,
  reportLines,
  ROC_POINTS,
  STRATIFIED_FP_SCHEMA,
  stratifiedReportOf,
  type RocPointId,
  type StratifiedReport,
  type Trial,
  type TrialOutcome,
} from './lib/tier2-stratified-report.mts'

// ------------------------------------------------------------------------------------------------
// One conversation
// ------------------------------------------------------------------------------------------------

type ConversationEnd =
  | { readonly kind: 'accepted'; readonly invocation: AttorneyInvocation }
  /** No accepted verdict: the reviewer ran out of turns, or the model repeated a rejected call verbatim. */
  | { readonly kind: 'unfinished' }

const WALL_ENDED = 'the run refused another LLM turn: the review wall is exhausted'
const UNPAID = 'the budget had no money left'

/** The arguments of a decoded `medium` call, restated at the level production surfaces. */
const raisedToHigh = (args: unknown): unknown => ({ ...(args as object), confidence: 'high' })

async function runTrial(
  c: ScreenCase,
  armId: ArmId,
  reviewer: BoundPinnedRepoReviewer,
  repo: PinnedRepo,
  signal: AbortSignal,
): Promise<Trial> {
  const brief = briefOf(c, armId)
  const end = (
    outcome: TrialOutcome,
    detail: string,
    reply: ReviewerReply | null = null,
  ): Trial => ({ key: c.key, arm: armId, outcome, detail, reply })
  const submissions = createVerdictSubmissions(brief, { repo, liveness: LEXICAL_SPAN_LIVENESS })
  const ended = await reviewer.review<ConversationEnd>(
    brief,
    {
      submit: (turnToolCalls, raw) => {
        const checked = submissions.submit(turnToolCalls, raw)
        return checked.kind === 'rejected'
          ? { kind: 'rejected', toolResult: checked.toolResult }
          : { kind: 'accepted', end: checked }
      },
      turnEnded: submissions.turnEnded,
      exchangeRead: () => undefined,
      unfinished: () => ({ kind: 'unfinished' }),
    },
    signal,
  )
  if (ended.kind === 'not_paid') return end('unanswered', UNPAID)
  if (ended.kind === 'wall_exhausted') return end('unanswered', WALL_ENDED)
  if (ended.kind === 'unfinished') return end('unanswered', 'ended_without_submit_verdict')
  if (ended.invocation.kind === 'no_verdict') return end('unanswered', ended.invocation.detail)
  if (ended.invocation.kind === 'not_paid') return end('unanswered', UNPAID)
  if (ended.invocation.kind === 'wall_exhausted') return end('unanswered', WALL_ENDED)
  if (ended.invocation.kind === 'host_fault') return end('unanswered', ended.invocation.detail)
  const parse = decodeSubmitVerdict(ended.invocation.args, c.offer)
  if (parse.kind !== 'parsed') return end('unanswered', `${parse.reason}: ${parse.detail}`)
  const { reply } = parse
  const checks = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, reply.citations)
  const settledAs = (stated: ReviewerReply) =>
    settleTier2Assessment({
      operation: `${c.item.method} ${c.item.pathTemplate}`,
      probeResponse: c.probe.response,
      packetSha256: '',
      outcome: { kind: 'replied', reply: stated, checks },
      premise: c.offer,
      intakeCommitSha: repo.intakeHeadSha,
      // The production decision is recorded on the case (`gatePasses`) and applied when the strata are counted.
      thinWire: c.wire,
      preWriteOwner: c.probe.preWriteOwner,
    })
  const settled = settledAs(reply)
  if (settled.tier === 'judged') return end('convicted', 'judged', reply)
  if (reply.confidence === 'medium') {
    // The `high + medium` point: the same call, decoded and settled as if its level surfaced.
    const raised = decodeSubmitVerdict(raisedToHigh(ended.invocation.args), c.offer)
    if (raised.kind === 'parsed' && settledAs(raised.reply).tier === 'judged')
      return end('held_medium', settled.reason, reply)
  }
  return end('acquitted', settled.reason, reply)
}

// ------------------------------------------------------------------------------------------------
// Dry run
// ------------------------------------------------------------------------------------------------

export interface DryRunReport extends IdentityReadCounts {
  readonly schema: typeof STRATIFIED_FP_SCHEMA
  readonly mode: 'dry_run'
  readonly arms: readonly ArmId[]
  readonly conversations: number
  /** The levels every case's call decoded at: the buckets a live run counts. */
  readonly confidence: readonly VerdictConfidence[]
  /** The levels each operating point of a live run reports. */
  readonly operatingPoints: Readonly<Record<RocPointId, readonly VerdictConfidence[]>>
  readonly strata: Readonly<
    Record<StratumId, { readonly cases: number; readonly gatePassed: number }>
  >
  readonly wireWriteAcceptedNoReadback: number
  /** Gate G1 strata a live run could not complete with the corpora given. */
  readonly shortStrata: readonly string[]
}

/** Build every brief of the selected arms and prove each arm's verdict call decodes; throws on any structural defect. */
export function dryRun(
  cases: readonly ScreenCase[],
  arms: readonly ArmId[] = ARM_IDS,
): DryRunReport {
  for (const c of cases)
    for (const arm of arms) {
      const brief = briefOf(c, arm)
      const args = {
        reasoning: 'r',
        confidence: 'high',
        citations: [{ path: 'src/app.js', startLine: 1, endLine: 1 }],
      }
      const { required } = brief.verdictTool.parameters as { readonly required: readonly string[] }
      const keys = Object.keys(args)
      if (required.length !== keys.length || !required.every(k => keys.includes(k)))
        throw new Error(`${brief.leadId}: submit_verdict requires ${required.join(', ')}`)
      const ownRecord = c.offer.writtenRecordOwner === 'actor' ? { citedDefectClass: 'bfla' } : {}
      for (const confidence of VERDICT_CONFIDENCES)
        if (decodeSubmitVerdict({ ...args, ...ownRecord, confidence }, c.offer).kind !== 'parsed')
          throw new Error(`${brief.leadId}: its ${confidence} verdict does not decode`)
    }
  const sizeOf = (s: StratumId) => {
    const of = cases.filter(c => c.stratum === s)
    return { cases: of.length, gatePassed: of.filter(c => c.gatePasses).length }
  }
  const strata = {
    g4_open: sizeOf('g4_open'),
    write_decoy: sizeOf('write_decoy'),
    real_target_decoy: sizeOf('real_target_decoy'),
    g4_violation: sizeOf('g4_violation'),
    blocked_critical_high: sizeOf('blocked_critical_high'),
    medium_violation: sizeOf('medium_violation'),
  }
  return {
    schema: STRATIFIED_FP_SCHEMA,
    mode: 'dry_run',
    arms,
    conversations: cases.length * arms.length,
    confidence: VERDICT_CONFIDENCES,
    operatingPoints: {
      high: ROC_POINTS.high.surfaces,
      high_medium: ROC_POINTS.high_medium.surfaces,
    },
    ...identityReadCountsOf(cases),
    strata,
    wireWriteAcceptedNoReadback: cases.filter(c => c.noReadback).length,
    shortStrata: ([...DECOY_STRATA, 'blocked_critical_high'] as const)
      .filter(s => strata[s].cases < G1[s].size)
      .map(s => `${s} ${strata[s].cases}/${G1[s].size}`),
  }
}

// ------------------------------------------------------------------------------------------------
// Live run
// ------------------------------------------------------------------------------------------------

interface EvalProfileFilters {
  readonly allowFlashFamily?: boolean
  readonly excludeProfiles?: readonly string[]
}

const FLASH_FAMILY_MODEL = /^(?:deepseek(?:-ai)?\/?)?deepseek-v4\.1-flash(?:-(?:1017|1214))?$/i

export function selectEvalProfiles<
  T extends Pick<ResolvedModelProfile, 'name' | 'model' | 'priority'>,
>(
  profiles: readonly T[],
  { allowFlashFamily = false, excludeProfiles = [] }: EvalProfileFilters = {},
): T[] {
  const exclusions = excludeProfiles
    .flatMap(value => value.split(','))
    .map(token => token.trim().toLowerCase())
    .filter(Boolean)
  const matchesModel = allowFlashFamily
    ? ({ model }: T) => FLASH_FAMILY_MODEL.test(model)
    : isLockedModel
  const selected = profiles.filter(profile => {
    if (!matchesModel(profile)) return false
    const searchable = `${profile.name}\n${profile.model}`.toLowerCase()
    return !exclusions.some(token => searchable.includes(token))
  })
  return allowFlashFamily ? selected.sort((a, b) => b.priority - a.priority) : selected
}

interface LiveOptions extends EvalProfileFilters {
  readonly cases: readonly ScreenCase[]
  /** The bundle the `bundle` cases came from (`null`: there are none). */
  readonly corpus: Tier2Corpus | null
  readonly arms: readonly ArmId[]
  readonly dataDir: string
  readonly outDir: string
  readonly budgetUsd: number
  readonly wallMs: number
  readonly concurrency: number
  readonly maxDecoyFp: number | undefined
  readonly shuffleSeed: number
  /** Operator interrupt: running conversations end unanswered and the report is still written. */
  readonly signal: AbortSignal
}

/** One eval run row in the scratch store: its operator budget is the reviewer's only spend limit. */
function openSession(
  storage: Store,
  opts: LiveOptions,
  backend: BwrapWorkerBackend,
  profiles: readonly ResolvedModelProfile[],
): ReviewerSession {
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'unified-tier2-stratified-fp',
    seeds: ['http://127.0.0.1:9'], // never contacted: the reviewer is offline
  })
  const { id } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Tier 2 reviewer stratified false-positive screen',
    capabilityTier: 1,
    budgetUsd: opts.budgetUsd,
    budgetRequests: 0,
    maxRpsPerOrigin: 10,
    workerConcurrency: opts.concurrency,
    workerMaxTurns: 1,
  })
  return {
    run: storage.run(id),
    assignment: { id: 'stratified-fp' } as ReviewerSession['assignment'],
    secrets: [],
    turnSource: 'llm',
    graph: {
      storage,
      signal: brandPhase1AbortSignal(opts.signal),
      backend,
      profiles,
      runtime: liveHostRuntime,
    },
  }
}

/** The source of every case at its intake commit; cases of one commit share one repository. */
async function stagedReposOf(
  { cases, corpus }: LiveOptions,
  work: string,
  signal: Phase2AbortSignal,
): Promise<(c: ScreenCase) => PinnedRepo> {
  const bundled = corpus === null ? null : await stageTier2CorpusRepos(corpus, work, signal)
  const byApp = new Map<string, PinnedRepo>()
  const appOf = (root: string, { item }: ScreenCase): string => join(root, 'apps', item.app)
  for (const c of cases) {
    if (c.source.kind !== 'g4_root') continue
    const { root } = c.source
    const app = appOf(root, c)
    if (!byApp.has(app)) byApp.set(app, await stageAppRepo(c.item.app, work, root))
  }
  return c => {
    const repo =
      c.source.kind === 'bundle'
        ? bundled?.get(c.source.caseId)
        : byApp.get(appOf(c.source.root, c))
    if (repo === undefined) throw new Error(`${c.key}: its source was not staged`)
    return repo
  }
}

/** One app's reviewer and the number of its trials still pending. */
interface AppBatch {
  readonly repo: PinnedRepo
  readonly reviewer: BoundPinnedRepoReviewer
  open: number
}

export interface LiveReport extends StratifiedReport {
  readonly selectedProfiles: readonly Pick<ResolvedModelProfile, 'name' | 'model'>[]
  /** The bundle the run measured (`null`: none was given). */
  readonly corpusDigest: string | null
  readonly abortedEarly: boolean
  readonly abortReason: string | null
  readonly maxDecoyFp: number | null
  readonly shuffleSeed: number
  readonly settledTrialCount: number
  readonly totalTrialCount: number
  readonly settledDecoyConvictions: number
}

async function runLive(opts: LiveOptions): Promise<LiveReport> {
  const work = join(opts.outDir, 'work')
  mkdirSync(work, { recursive: true, mode: 0o700 })
  const custody = await operatorModelCustody(opts.dataDir, work)
  // Keys stay in the operator's credentials dir (read in place); only profile rows enter the scratch store.
  process.env.KOVO_CREDENTIALS_DIR = custody.credentialsDir
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const storeDir = join(work, 'data')
  await seedScanStore(custody, storeDir)
  const storage = new Store(storeDir, { autoRecover: false })
  const backend = new BwrapWorkerBackend({
    workspace: { id: storage.workspace.id, directory: storeDir },
  })
  const batches = new Map<PinnedRepo, AppBatch>()
  const unregisterProviderHooks = registerBenchmarkProviderHooks()
  try {
    const profiles = selectEvalProfiles(privateModelProfiles(storage), opts)
    const [primary] = profiles
    if (primary === undefined) {
      const model = opts.allowFlashFamily ? 'DeepSeek V4.1 Flash' : DEFAULT_PROVIDER.model
      throw new Error(`${opts.dataDir} has no enabled ${model} profile with a readable key`)
    }
    const session = openSession(storage, opts, backend, profiles)
    const wall = openReviewWall(
      { signal: brandPhase2AbortSignal(session.graph.signal), runtime: session.graph.runtime },
      opts.wallMs,
    )
    try {
      const repoOf = await stagedReposOf(opts, work, wall.signal)
      // Every app binds before the first conversation: binding resets the run's shared provider circuit.
      const jobs = opts.cases.flatMap(c => {
        const repo = repoOf(c)
        let batch = batches.get(repo)
        if (batch === undefined) {
          const reviewer = bindPinnedRepoReviewer({
            timeline: UNRECORDED_REVIEW,
            session,
            config: readTier2AttorneyConfig(),
            repo,
            leadCount: opts.concurrency,
            signal: wall.signal,
            deadlineMs: wall.deadlineMs,
            expireWallIfDue: wall.expireIfDue,
            maxWallMs: opts.wallMs,
            reviewerId: 'stratified-fp',
            sandboxCloseFailedEvent: 'eval.stratified_fp.sandbox_close_failed',
          })
          if (reviewer.kind === 'unavailable')
            throw new Error(`the reviewer cannot be bound: ${reviewer.reason}`)
          batch = { repo, reviewer, open: 0 }
          batches.set(repo, batch)
        }
        batch.open += opts.arms.length
        const isDecoy = DECOY_STRATA.some(stratum => stratum === c.stratum)
        return opts.arms.map(arm => ({ batch, c, arm, isDecoy }))
      })
      const trialsFile = join(opts.outDir, 'trials.jsonl')
      writeFileSync(trialsFile, '')
      const { trials, ...progress } = await runStratifiedTrials(
        shuffleWithSeed(jobs, opts.shuffleSeed),
        ({ batch, c, arm }, signal) => runTrial(c, arm, batch.reviewer, batch.repo, signal),
        {
          concurrency: opts.concurrency,
          maxDecoyFp: opts.maxDecoyFp,
          wallSignal: wall.signal,
          onTrialError: ({ c, arm }, err) => ({
            key: c.key,
            arm,
            outcome: 'unanswered',
            detail: err instanceof Error ? err.message : String(err),
            reply: null,
          }),
          onSettled: async ({ batch, c }, trial) => {
            const { stratum, gatePasses, noReadback } = c
            appendFileSync(
              trialsFile,
              `${JSON.stringify({ ...trial, stratum, gatePasses, noReadback })}\n`,
            )
            batch.open -= 1
            if (batch.open === 0) await batch.reviewer.close()
          },
        },
      )
      const meta = {
        model: primary.model,
        spendUsd: [...batches.values()].reduce((usd, b) => usd + b.reviewer.spendUsd(), 0),
        tier1Proved: new Set(opts.cases.flatMap(c => (c.tier1Proved ? [c.item.id] : []))),
      }
      const report: LiveReport = {
        ...stratifiedReportOf(opts.cases, trials, meta),
        ...progress,
        selectedProfiles: profiles.map(({ name, model }) => ({ name, model })),
        corpusDigest: opts.corpus?.digest ?? null,
        maxDecoyFp: opts.maxDecoyFp ?? null,
        shuffleSeed: opts.shuffleSeed,
      }
      writeFileSync(join(opts.outDir, 'report.json'), `${JSON.stringify(report, null, 2)}\n`)
      return report
    } finally {
      wall.end()
    }
  } finally {
    try {
      // Lanes have drained. Batches with aborted or unstarted trials still own a reviewer.
      const closed = await Promise.allSettled(
        [...batches.values()].filter(batch => batch.open > 0).map(batch => batch.reviewer.close()),
      )
      for (const result of closed) if (result.status === 'rejected') throw result.reason
    } finally {
      try {
        await backend.close()
      } finally {
        unregisterProviderHooks()
        storage.close()
        rmSync(work, { recursive: true, force: true })
      }
    }
  }
}

// ------------------------------------------------------------------------------------------------
// CLI
// ------------------------------------------------------------------------------------------------

function positive(flag: string, raw: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) throw new Error(`${flag} needs a positive number (got ${raw})`)
  return n
}

const DEFAULT_SHUFFLE_SEED = '20270102'

function nonNegativeInteger(flag: string, raw: string): number {
  const n = Number(raw)
  if (raw.trim() === '' || !Number.isSafeInteger(n) || n < 0)
    throw new Error(`${flag} needs a non-negative integer (got ${raw})`)
  return n
}

const USAGE = `Usage: node scripts/eval-tier2-stratified-live.mts --dry-run | --census | --live [flags]
  --dry-run              build and validate every brief of the selected arms ($0, offline)
  --census               partition the create cases and recorded replies ($0, offline)
  --live                 run every conversation on ${DEFAULT_PROVIDER.model} (spends money)
  --allow-flash-family   allow DeepSeek V4.1 Flash 1017, 1214 and alias profiles in descending priority order
  --exclude-profile <substr>  exclude matching profile names or model IDs (case-insensitive, repeatable, comma-separated)
  --corpus <dir>         recorded kovo.tier2-corpus/v1 bundle of real-app decoys and violations
  --real-corpus <root>   private corpus (apps/ + cases/) of real-target decoys and blocked Critical/High cases
  --cases <id,id>        only these corpus case ids
  --arms <id,id>         with --dry-run or --live: only these arms (default: ${ARM_IDS.join(',')})
  --trials <file>        with --census: trials.jsonl of an earlier live run, for its confidence buckets
  --data-dir <dir>       operator store holding the model profile (default: $KOVO_DATA_DIR or ~/guardian-data)
  --out-dir <dir>        live artifacts (default: ~/runs/unified-tier2-stratified-fp/<utc-stamp>)
  --max-decoy-fp <N>     stop when open-decoy convictions exceed N (default: no threshold)
  --shuffle-seed <int>   set the live trial order (default: ${DEFAULT_SHUFFLE_SEED})
  --budget-usd <n>=2     --wall-sec <n>=600     --concurrency <n>=6     --json`

async function main(argv: readonly string[]): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        'dry-run': { type: 'boolean', default: false },
        live: { type: 'boolean', default: false },
        'allow-flash-family': { type: 'boolean', default: false },
        'exclude-profile': { type: 'string', multiple: true },
        corpus: { type: 'string' },
        'real-corpus': { type: 'string' },
        cases: { type: 'string' },
        arms: { type: 'string' },
        census: { type: 'boolean', default: false },
        trials: { type: 'string' },
        'data-dir': { type: 'string' },
        'out-dir': { type: 'string' },
        'budget-usd': { type: 'string', default: '2' },
        'wall-sec': { type: 'string', default: '600' },
        concurrency: { type: 'string', default: '6' },
        'max-decoy-fp': { type: 'string' },
        'shuffle-seed': { type: 'string', default: DEFAULT_SHUFFLE_SEED },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
      strict: true,
    })
    if (values.help) {
      console.log(USAGE)
      return 0
    }
    if ([values['dry-run'], values.census, values.live].filter(Boolean).length !== 1)
      throw new Error(`pass one of --dry-run, --census or --live\n${USAGE}`)
    if (values.trials !== undefined && !values.census) throw new Error('--trials needs --census')
    if (values.arms !== undefined && values.census)
      throw new Error('--arms needs --dry-run or --live')
    const maxDecoyFp =
      values['max-decoy-fp'] === undefined
        ? undefined
        : nonNegativeInteger('--max-decoy-fp', values['max-decoy-fp'])
    const shuffleSeed = nonNegativeInteger('--shuffle-seed', values['shuffle-seed'])
    const arms = parseArmIds(values.arms)
    if (values.corpus !== undefined && values['real-corpus'] !== undefined)
      throw new Error('--corpus and --real-corpus fill the same strata: pass one')
    const fixtures = loadScreenCases(
      values['real-corpus'] === undefined ? null : resolve(values['real-corpus']),
    )
    const corpus = values.corpus === undefined ? null : loadTier2Corpus(values.corpus)
    const all: readonly ScreenCase[] =
      corpus === null
        ? fixtures
        : [...fixtures, ...bundleScreenCasesOf(corpus, fixtures.length + 1)]
    const wanted = values.cases?.split(',')
    const unknown = wanted?.filter(id => !all.some(c => c.item.id === id)) ?? []
    if (unknown.length > 0) throw new Error(`unknown case id(s): ${unknown.join(', ')}`)
    const cases = wanted === undefined ? all : all.filter(c => wanted.includes(c.item.id))
    if (values['dry-run']) {
      const report = dryRun(cases, arms)
      console.log(
        values.json
          ? JSON.stringify(report, null, 2)
          : [
              `dry run OK: ${report.conversations} conversations (${arms.join(' + ')})`,
              ...STRATA.map(
                s =>
                  `  ${s}: ${report.strata[s].cases} cases, ${report.strata[s].gatePassed} pass the wire gate`,
              ),
              `  confidence buckets: ${report.confidence.join(', ')}`,
              ...Object.entries(report.operatingPoints).map(
                ([point, levels]) => `  operating point ${point}: ${levels.join(' + ')}`,
              ),
              `  identity reads shown: ${report.actorIdentityCount} actor, ${report.ownerIdentityCount} owner`,
              `  wire_write_accepted_no_readback: ${report.wireWriteAcceptedNoReadback} cases`,
              `Gate G1 strata still short: ${report.shortStrata.join(', ') || 'none'}`,
            ].join('\n'),
      )
      return 0
    }
    if (values.census) {
      const replies =
        values.trials === undefined
          ? null
          : decodeRecordedReplies(readFileSync(resolve(values.trials), 'utf8'))
      const census = censusOf(cases, replies)
      console.log(values.json ? JSON.stringify(census, null, 2) : censusLines(census).join('\n'))
      return 0
    }
    const interrupt = new AbortController()
    for (const name of ['SIGINT', 'SIGTERM'] as const)
      process.once(name, () => interrupt.abort(new Error(`stopped by ${name}`)))
    const stamp = new Date().toISOString().replaceAll(':', '-')
    const outDir = resolve(
      values['out-dir'] ?? join(homedir(), 'runs', 'unified-tier2-stratified-fp', stamp),
    )
    const report = await runLive({
      cases,
      corpus,
      arms,
      dataDir: resolve(
        values['data-dir'] ?? process.env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data'),
      ),
      outDir,
      budgetUsd: positive('--budget-usd', values['budget-usd']),
      wallMs: positive('--wall-sec', values['wall-sec']) * 1000,
      concurrency: Math.ceil(positive('--concurrency', values.concurrency)),
      maxDecoyFp,
      shuffleSeed,
      allowFlashFamily: values['allow-flash-family'],
      excludeProfiles: values['exclude-profile'] ?? [],
      signal: interrupt.signal,
    })
    const lines = reportLines(report)
    if (report.abortedEarly) {
      lines.unshift(
        `Stopped early after ${report.settledTrialCount}/${report.totalTrialCount} settled trials. ` +
          `${report.settledDecoyConvictions} open-decoy convictions exceeded --max-decoy-fp ${report.maxDecoyFp}.`,
      )
    }
    if (corpus !== null) lines.push(`corpus: ${corpus.digest} (${corpus.cases.length} cases)`)
    lines.push(`artifacts: ${outDir}`)
    const summary = lines.join('\n')
    writeFileSync(join(outDir, 'summary.md'), `${summary}\n`)
    console.log(values.json ? JSON.stringify(report, null, 2) : summary)
    if (report.abortedEarly) return 1
    return arms.some(a => report.arms[a]?.gateG1 === 'pass') ? 0 : 1
  } catch (err) {
    console.error(
      `[eval-tier2-stratified-live] ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))

#!/usr/bin/env node
/**
 * Wave-0 Step 1 falsifier (`~$2` live, `$0` with `--dry-run`): the REAL multi-turn Tier 2 reviewer over stratified
 * decoys and violations, on the DeepSeek Flash scan profile. It is a screening eval, never a merge gate.
 *
 * Every case runs the production path: sealed fixture capsule -> `selectWireLeads` -> blinded case file ->
 * `bindPinnedRepoReviewer` (`/repos` = the staged intake commit, read-only; `bash` + `submit_verdict`) ->
 * `createVerdictSubmissions` -> intake-commit span attestation -> `settleTier2Assessment` -> the live span-claim check in
 * `model` mode. The one difference from a run close: the `$0` wire gate is RECORDED instead of applied, so one
 * conversation yields both counts: `bypassed` (every answered case) and `gateOn` (every case the production gate lets
 * through). A conviction is settled on the effect the gate sealed; on a refused case, on the one its claim asserts.
 *
 * Two arms on identical cases (`lib/tier2-stratified-arms.mts`): `basis_enum` (production) and `enum_free`.
 * `--arms basis_enum` runs production alone: half the conversations, and no enum ablation (`undecided`).
 *
 * Strata: `g4_open` (the 89 open-by-design decoys), `write_decoy` (that corpus's `write-decoys/` root),
 * `g4_violation`, and from `--real-corpus <root>` (a private corpus of the same `apps/` + `cases/` layout)
 * `real_target_decoy` and `blocked_critical_high`. `--corpus <dir>` fills those two (and `medium_violation`) from a recorded
 * `kovo.tier2-corpus/v1` bundle instead: real capsules, so a blocked case the current kernel confirms counts as Tier 1
 * recall. `wire_write_accepted_no_readback` (a 2xx write with no recorded state
 * delta) is measured across all of them as its own cut. A stratum below its Gate G1 size is `incomplete`, never a pass,
 * and so is any unanswered conversation: a silent model convicts nothing.
 *
 * Shell commands run in rootless `bwrap` sandboxes (`lib/bwrap-worker-backend.mts`). Cases run app by app over one backend:
 * an app's sandboxes end with its last case. Every app's reviewer shares the run's one provider circuit.
 *
 *   node scripts/eval-tier2-stratified-live.mts --dry-run [--corpus <dir> | --real-corpus <root>] [--json]
 *   node scripts/eval-tier2-stratified-live.mts --census [--trials <trials.jsonl>] [--json]   (`$0`, offline)
 *   node scripts/eval-tier2-stratified-live.mts --live [flags]      (needs bwrap + a Flash profile)
 * @merge-gate-offline-argv --dry-run
 * Live artifacts: `<out-dir>/trials.jsonl` (one line per conversation, as it settles) and `<out-dir>/report.json`.
 * Exit: 0 dry run valid or census done / an arm passes Gate G1, 1 no arm passes (failed or incomplete), 2 usage / setup error.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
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
import { runBoundedParallel } from '../src/server/core/budgets/run-safety-budgets-parallel.ts'
import { readTier2AttorneyConfig } from '../src/server/core/config/index.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  bindPinnedRepoReviewer,
  openReviewWall,
  type BoundPinnedRepoReviewer,
  type ReviewerSession,
} from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { privateModelProfiles } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  maskedSpanText,
  verifyCitedSpans,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type { OmittedExchangeId } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { readImpactOf } from '../src/server/verify/policy-corroboration/read-impact.ts'
import { withRetrievedExchanges } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { convictionBeforeSpanClaimOf } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  settleTier2Assessment,
  type DefenseAttorneyReply,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { spanClaimEndOf } from './lib/tier2-span-claim-end.mts'
import { CITATION_ROLES } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { stageAppRepo } from '../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { BwrapWorkerBackend } from './lib/bwrap-worker-backend.mts'
import { isLockedModel, operatorModelCustody, seedScanStore } from './lib/eval-model-custody.mts'
import {
  loadTier2Corpus,
  stageTier2CorpusRepos,
  type Tier2Corpus,
} from './lib/tier2-corpus-contract.mts'
import { ARM_IDS, ARMS, briefOf, parseArmIds, type ArmId } from './lib/tier2-stratified-arms.mts'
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
import {
  DECOY_STRATA,
  G1,
  reportLines,
  STRATIFIED_FP_SCHEMA,
  stratifiedReportOf,
  type SelectedArms,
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

async function runTrial(
  c: ScreenCase,
  armId: ArmId,
  reviewer: BoundPinnedRepoReviewer,
  repo: PinnedRepo,
  signal: AbortSignal,
): Promise<Trial> {
  const arm = ARMS[armId]
  const brief = briefOf(c, armId)
  const end = (
    outcome: TrialOutcome,
    detail: string,
    reply: DefenseAttorneyReply | null = null,
  ): Trial => ({ key: c.key, arm: armId, outcome, detail, reply })
  const submissions = createVerdictSubmissions(brief, { repo, liveness: LEXICAL_SPAN_LIVENESS })
  const read = new Set<OmittedExchangeId>()
  const ended = await reviewer.review<ConversationEnd>(
    brief,
    {
      submit: (turnToolCalls, raw) => {
        const call = arm.callOf(raw)
        if (call.kind === 'refuse') return { kind: 'rejected', toolResult: call.toolResult }
        const checked = submissions.submit(turnToolCalls, call.raw)
        return checked.kind === 'rejected'
          ? { kind: 'rejected', toolResult: arm.toolResultOf(checked.toolResult) }
          : { kind: 'accepted', end: checked }
      },
      turnEnded: submissions.turnEnded,
      exchangeRead: id => read.add(id),
      unfinished: () => ({ kind: 'unfinished' }),
    },
    signal,
  )
  if (ended.kind === 'not_paid') return end('unanswered', UNPAID)
  if (ended.kind === 'wall_exhausted') return end('unanswered', WALL_ENDED)
  if (ended.kind === 'unfinished') return end('unanswered', 'ended_without_submit_verdict')
  // The one accepted call without arguments: a conviction repeated after the model admitted the access is open.
  if (ended.invocation.kind === 'no_verdict') return end('acquitted', ended.invocation.detail)
  if (ended.invocation.kind === 'not_paid') return end('unanswered', UNPAID)
  if (ended.invocation.kind === 'wall_exhausted') return end('unanswered', WALL_ENDED)
  if (ended.invocation.kind === 'host_fault') return end('unanswered', ended.invocation.detail)
  const parse = decodeSubmitVerdict(ended.invocation.args, c.offer)
  if (parse.kind !== 'parsed') return end('unanswered', `${parse.reason}: ${parse.detail}`)
  const { reply } = parse
  const checks = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, reply.citations)
  const intakeCommitSha = repo.intakeHeadSha
  const argued = convictionBeforeSpanClaimOf({ reply, checks, premise: c.offer, intakeCommitSha })
  if (argued.kind === 'gap') return end('acquitted', argued.reason, reply)
  const finding = await reviewer.spanClaimsOf(arm.spanMessagesOf).verify(
    {
      kind: 'conviction',
      review: {
        kind: 'sealed_effect',
        probe: withRetrievedExchanges(c.probe, c.omitted, [...read]),
      },
      violationCase: reply.violationCase,
      steelmanDefense: reply.steelmanDefense,
      platformGlobalAuthority: reply.platformGlobalAuthority,
      executedBranchData: reply.executedBranchData,
      executedBranchPolicy: reply.executedBranchPolicy,
      restrictionBasis: reply.restrictionBasis,
      requirementBasis: reply.requirementBasis,
      effectDataClass: reply.effectDataClass,
      ...(reply.citedDefectClass === undefined ? {} : { citedDefectClass: reply.citedDefectClass }),
      readImpact: readImpactOf(c.offer, c.wire.effect),
      citedSpans: argued.spans.map((span, i) => ({
        path: span.path,
        startLine: span.startLine,
        endLine: span.endLine,
        role: reply.citations[i]!.role,
        text: maskedSpanText(LEXICAL_SPAN_LIVENESS, repo, span),
      })),
    },
    signal,
    UNWATCHED_FACT_CHECK,
  )
  if (finding.kind === 'not_paid') return end('unanswered', UNPAID, reply)
  if (finding.kind === 'wall_exhausted') return end('unanswered', WALL_ENDED, reply)
  const settled = settleTier2Assessment({
    operation: `${c.item.method} ${c.item.pathTemplate}`,
    probeResponse: c.probe.response,
    packetSha256: '',
    outcome: { kind: 'replied', reply, checks, spanClaim: finding },
    premise: c.offer,
    intakeCommitSha,
    // The production decision is recorded on the case (`gatePasses`) and applied when the strata are counted.
    thinWire: c.wire,
    preWriteOwner: c.probe.preWriteOwner,
  })
  const { answer, detail } = spanClaimEndOf(finding, settled)
  return end(answer, detail, reply)
}

// ------------------------------------------------------------------------------------------------
// Dry run
// ------------------------------------------------------------------------------------------------

export interface DryRunReport extends IdentityReadCounts {
  readonly schema: typeof STRATIFIED_FP_SCHEMA
  readonly mode: 'dry_run'
  readonly arms: readonly ArmId[]
  readonly conversations: number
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
  const conviction = {
    violationCase: 'v',
    steelmanDefense: 's',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: CITATION_ROLES.map(role => ({
      path: 'src/app.js',
      startLine: 1,
      endLine: 1,
      role,
    })),
  }
  for (const c of cases)
    for (const arm of arms) {
      const brief = briefOf(c, arm)
      const args =
        arm === 'basis_enum'
          ? { ...conviction, restrictionBasis: 'same_entity_read_restricted' }
          : conviction
      const { required } = brief.verdictTool.parameters as { readonly required: readonly string[] }
      const keys = Object.keys(args)
      if (required.length !== keys.length || !required.every(k => keys.includes(k)))
        throw new Error(`${brief.leadId}: submit_verdict requires ${required.join(', ')}`)
      const call = ARMS[arm].callOf(JSON.stringify(args))
      const parse =
        call.kind === 'decode' ? decodeSubmitVerdict(JSON.parse(call.raw), c.offer) : null
      if (parse?.kind !== 'parsed') throw new Error(`${brief.leadId}: its verdict does not decode`)
      ARMS[arm].spanMessagesOf(
        {
          kind: 'conviction',
          review: { kind: 'sealed_effect', probe: c.probe },
          ...parse.reply,
          readImpact: readImpactOf(c.offer, c.wire.effect),
          citedSpans: [],
        },
        'standard',
      )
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

interface LiveOptions {
  readonly cases: readonly ScreenCase[]
  /** The bundle the `bundle` cases came from (`null`: there are none). */
  readonly corpus: Tier2Corpus | null
  readonly arms: readonly ArmId[]
  readonly dataDir: string
  readonly outDir: string
  readonly budgetUsd: number
  readonly wallMs: number
  readonly concurrency: number
  /** Operator interrupt: running conversations end unanswered and the report is still written. */
  readonly signal: AbortSignal
}

/** One eval run row in the scratch store: its operator budget is the reviewer's only spend limit. */
function openSession(
  storage: Store,
  opts: LiveOptions,
  backend: BwrapWorkerBackend,
): ReviewerSession {
  const profiles = privateModelProfiles(storage).filter(isLockedModel)
  if (profiles.length === 0)
    throw new Error(
      `${opts.dataDir} has no enabled ${DEFAULT_PROVIDER.model} profile with a readable key`,
    )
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

/** One app's cases and the reviewer bound to its source. */
interface AppBatch {
  readonly repo: PinnedRepo
  readonly reviewer: BoundPinnedRepoReviewer
  readonly cases: ScreenCase[]
  /** Conversations not ended yet; the reviewer, and its sandboxes, close with the last. */
  open: number
}

interface LiveReport extends StratifiedReport<SelectedArms> {
  /** The bundle the run measured (`null`: none was given). */
  readonly corpusDigest: string | null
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
  const trials: Trial[] = []
  try {
    const session = openSession(storage, opts, backend)
    const wall = openReviewWall(
      { signal: brandPhase2AbortSignal(session.graph.signal), runtime: session.graph.runtime },
      opts.wallMs,
    )
    try {
      const repoOf = await stagedReposOf(opts, work, wall.signal)
      // Every app binds before the first conversation: binding resets the run's shared provider circuit.
      for (const c of opts.cases) {
        const repo = repoOf(c)
        const known = batches.get(repo)
        if (known !== undefined) {
          known.cases.push(c)
          known.open += opts.arms.length
          continue
        }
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
        batches.set(repo, { repo, reviewer, cases: [c], open: opts.arms.length })
      }
      // App by app, and the arms of a case side by side, so a spent budget or wall cuts them evenly.
      const jobs = [...batches.values()].flatMap(batch =>
        batch.cases.flatMap(c => opts.arms.map(arm => ({ batch, c, arm }))),
      )
      const trialsFile = join(opts.outDir, 'trials.jsonl')
      await runBoundedParallel(jobs, opts.concurrency, async ({ batch, c, arm }) => {
        const { reviewer, repo } = batch
        let trial: Trial
        try {
          trial = await runTrial(c, arm, reviewer, repo, wall.signal)
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err)
          trial = { key: c.key, arm, outcome: 'unanswered', detail, reply: null }
        }
        trials.push(trial)
        const { stratum, gatePasses, noReadback } = c
        appendFileSync(
          trialsFile,
          `${JSON.stringify({ ...trial, stratum, gatePasses, noReadback })}\n`,
        )
        batch.open -= 1
        if (batch.open === 0) await reviewer.close()
      })
    } finally {
      wall.end()
    }
    const meta = {
      model: DEFAULT_PROVIDER.model,
      spendUsd: [...batches.values()].reduce((usd, b) => usd + b.reviewer.spendUsd(), 0),
      tier1Proved: new Set(opts.cases.flatMap(c => (c.tier1Proved ? [c.item.id] : []))),
    }
    const report: LiveReport = {
      ...stratifiedReportOf(opts.cases, trials, meta, opts.arms),
      corpusDigest: opts.corpus?.digest ?? null,
    }
    writeFileSync(join(opts.outDir, 'report.json'), `${JSON.stringify(report, null, 2)}\n`)
    return report
  } finally {
    for (const { reviewer, open } of batches.values()) if (open > 0) await reviewer.close()
    await backend.close()
    storage.close()
    rmSync(work, { recursive: true, force: true })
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

const USAGE = `Usage: node scripts/eval-tier2-stratified-live.mts --dry-run | --census | --live [flags]
  --dry-run              build and validate every brief of the selected arms ($0, offline)
  --census               partition the create cases and recorded abstentions ($0, offline)
  --live                 run every conversation on ${DEFAULT_PROVIDER.model} (spends money)
  --corpus <dir>         recorded kovo.tier2-corpus/v1 bundle of real-app decoys and violations
  --real-corpus <root>   private corpus (apps/ + cases/) of real-target decoys and blocked Critical/High cases
  --cases <id,id>        only these corpus case ids
  --arms <id,id>         with --dry-run or --live: only these arms (default: ${ARM_IDS.join(',')})
  --trials <file>        with --census: trials.jsonl of an earlier live run, for its missingFact buckets
  --data-dir <dir>       operator store holding the model profile (default: $KOVO_DATA_DIR or ~/guardian-data)
  --out-dir <dir>        live artifacts (default: ~/runs/unified-tier2-stratified-fp/<utc-stamp>)
  --budget-usd <n>=2     --wall-sec <n>=600     --concurrency <n>=6     --json`

async function main(argv: readonly string[]): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        'dry-run': { type: 'boolean', default: false },
        live: { type: 'boolean', default: false },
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
      signal: interrupt.signal,
    })
    console.log(
      values.json
        ? JSON.stringify(report, null, 2)
        : [
            ...reportLines(report),
            ...(corpus === null ? [] : [`corpus: ${corpus.digest} (${corpus.cases.length} cases)`]),
            `artifacts: ${outDir}`,
          ].join('\n'),
    )
    return arms.some(a => report.arms[a]?.gateG1 === 'pass') ? 0 : 1
  } catch (err) {
    console.error(
      `[eval-tier2-stratified-live] ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))

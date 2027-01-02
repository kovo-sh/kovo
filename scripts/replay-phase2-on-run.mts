#!/usr/bin/env node
/**
 * Replay Phase 2 (the one post-loop review: unified intake, thin wire, Defense-Attorney, Tier 2 / Tier 3 mint) over a
 * recorded run's `kovo.sqlite` and its repository, without re-running Phase 1.
 *
 * There is no replay-only review logic here. The script clones the recorded store, reopens the run on the clone and
 * hands it to the production coordinator (`startPostLoopReview` -> `startTier2JudgedPass`); the scorecard is read back
 * from the pass's own run events. The two modes differ only in the attorney binder:
 *   - live:      the production binder (`bindLiveAttorney`), always on the locked Flash model, with its shell in rootless
 *                `bwrap` sandboxes (`lib/bwrap-worker-backend.mts`);
 *   - --dry-run: an attorney that answers no case, so the same intake runs with no model and no network.
 *
 * The recorded store is only ever read: `kovo.sqlite` and its `-wal` are copied as files (never opened, so SQLite creates
 * no `-shm` beside them), and every write lands in the clone. On the clone, and only there, the run is put back to where
 * its Phase 2 started: `running`, with the verdicts of its recorded Phase 2 removed (they would exclude their own
 * operations) and its operator budget unspent. Persona credential files are hard-linked, never copied; model keys are
 * read in place through `KOVO_CREDENTIALS_DIR` (default: the recorded store's own `credentials/`).
 *
 * `runPhase2Diff` also reads how the recorded Phase 2 ended, off the same clone before it is put back
 * (`eval-tier2-judged-replay.mts --run-dir <dir> --diff`).
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from './lib/scripted-span-claims.mts'
import {
  brandPhase1AbortSignal,
  brandPhase2AbortSignal,
} from '../src/server/core/lifecycle/phase-signals.ts'
import {
  constants,
  copyFileSync,
  cpSync,
  existsSync,
  linkSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
} from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { parseArgs } from 'node:util'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../src/server/boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { readTier2AttorneyConfig } from '../src/server/core/config/index.ts'
import { kovoCredentialsDir } from '../src/server/core/config/kovo-paths.ts'
import { resolveWhiteBoxRepoRoot } from '../src/server/core/fs/white-box-repo-root.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { bootstrapV9Routes } from '../src/server/engine/live-bootstrap.ts'
import { approvedOriginsSet } from '../src/server/orchestration/execution-grants.ts'
import { attorneyPoolOf } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { startPostLoopReview } from '../src/server/orchestration/run-session-close.ts'
import {
  bindLiveAttorney,
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
  type Tier2AttorneyBinder,
  type Tier2JudgedSession,
} from '../src/server/orchestration/run-session-judged.ts'
import { RunWallClockBudgets } from '../src/server/orchestration/run-wallclock-helper.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  inspectModelProfileLoad,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store, type Run } from '../src/server/store.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import type { ThinWireRefusalReason } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { BwrapWorkerBackend } from './lib/bwrap-worker-backend.mts'
import { isLockedModel, type LockedFlashProfile } from './lib/eval-model-custody.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { readRunEvidence } from '../src/server/orchestration/run-evidence.ts'

const USAGE = `Usage: node scripts/replay-phase2-on-run.mts (--run-dir <dir> | --db <kovo.sqlite>) [options]

Replays Phase 2 (intake, thin wire, Defense-Attorney, Tier 2/3 mint) of a recorded run on a clone of its store.

  --run-dir <dir>      directory holding kovo.sqlite (or data/kovo.sqlite)
  --db <file>          the recorded kovo.sqlite
  --repo <dir>         the scanned repository (default: the run's repo under the store's repos/)
  --run-id <uuid>      the run to replay (default: the latest run in the store)
  --model <id|model>   attorney model profile: a profile id, name or model of the recorded store that serves
                       ${DEFAULT_PROVIDER.model} (default: KOVO_TIER2_ATTORNEY_PROFILE, else any that does)
  --dry-run            intake breakdown only: no model, no network, $0
  --json               print the scorecard as one JSON line
  --keep-tmp           keep the cloned store (its path is printed to stderr)
  --help               print this help

Model keys are read from KOVO_CREDENTIALS_DIR, else from credentials/ beside the recorded store.
Exit: 0 replayed, 1 the pass failed or reached no verdict, 2 usage or input error.`

/** A usage or input error (exit 2). */
export class ReplayInputError extends Error {}

export type Phase2ReplayMode =
  | { readonly kind: 'dry_run' }
  /** On a profile of the recorded store that serves the locked model. */
  | { readonly kind: 'live'; readonly model: string | null }
  /** On the operator's own profile, whatever the recorded store names. */
  | { readonly kind: 'locked_flash'; readonly profile: LockedFlashProfile }

export interface Phase2ReplayOptions {
  readonly db: string
  /** `null`: the run's own repository under the recorded store. */
  readonly repo: string | null
  /** `null`: the latest run of the store. */
  readonly runId: string | null
  readonly mode: Phase2ReplayMode
  readonly keepTmp: boolean
  /** Ends the pass early; the clone is still removed. */
  readonly signal: AbortSignal
}

/** The process edge a caller may replace: the container backend the attorney's `bash` runs in. */
export interface Phase2ReplayEdges {
  readonly openBackend: (storage: Store) => {
    readonly backend: WorkerBackend
    readonly close: () => Promise<void>
  }
}

const PRODUCTION_EDGES: Phase2ReplayEdges = {
  openBackend: storage => {
    const backend = new BwrapWorkerBackend({
      workspace: { id: storage.workspace.id, directory: storage.directory },
    })
    return { backend, close: () => backend.close() }
  },
}

type ScorecardMode = 'dry_run' | 'live'

export interface Phase2Scorecard {
  readonly runId: string
  readonly mode: ScorecardMode
  /** Stored leads and `kovo-board lead` posts handed to the intake. */
  readonly leads: number
  readonly boardLeads: number
  /** Cases with a sealed live effect (Tier 2 candidates), and stored leads without one (never argued). */
  readonly sealedEffects: number
  readonly sourceOnly: number
  /** Cases the intake settled without a review, by reason. */
  readonly refusedByReason: Readonly<Record<string, number>>
  readonly tier2Confirmed: number
  readonly tier3Confirmed: number
  /** Attorney conversations opened. */
  readonly argued: number
  readonly spendUsd: number
  readonly wallMs: number
  /** Every case's end as the pass counted it (live only: a dry run settles none). */
  readonly outcomes: Readonly<Record<string, number>>
  /** Why the pass did not finish cleanly, else `null`. */
  readonly failure: string | null
}

// ------------------------------------------------------------------------------------------------
// The clone
// ------------------------------------------------------------------------------------------------

const stampOf = (file: string): string => {
  const st = statSync(file, { bigint: true, throwIfNoEntry: false })
  return st === undefined ? 'absent' : `${st.ino}:${st.size}:${st.mtimeNs}`
}

/** Copy the store's files into `dir`; a store written to meanwhile would be a torn copy, so it is refused. */
function cloneDatabase(db: string, dir: string): void {
  const parts = [
    [db, 'kovo.sqlite'],
    [`${db}-wal`, 'kovo.sqlite-wal'],
  ] as const
  const stamps = (): string => parts.map(([from]) => stampOf(from)).join()
  const before = stamps()
  for (const [from, to] of parts)
    if (existsSync(from)) copyFileSync(from, join(dir, to), constants.COPYFILE_FICLONE)
  if (stamps() !== before)
    throw new ReplayInputError(`${db} changed while it was copied: replay a run that has ended`)
}

/**
 * Puts the chosen run of the copied file back to where its Phase 2 started, and returns its id. This is done before a store
 * opens the copy: a run that has ended never runs again, and an open store refuses to write otherwise.
 */
function reopenRunInCopy(dir: string, runId: string | null, db: string): string {
  const copy = new DatabaseSync(join(dir, 'kovo.sqlite'))
  try {
    const row = copy
      .prepare(
        'SELECT id FROM runs WHERE ?1 IS NULL OR id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1',
      )
      .get(runId)
    if (row === undefined)
      throw new ReplayInputError(runId === null ? `${db} holds no run` : `no run ${runId} in ${db}`)
    const id = String(row['id'])
    copy
      .prepare(
        "UPDATE runs SET status = 'running', phase = 'investigation', spent_usd = 0, spent_requests = 0 WHERE id = ?",
      )
      .run(id)
    return id
  } finally {
    copy.close()
  }
}

/** The run's sealed bodies and persona credentials, beside the cloned store as production expects them. */
function cloneRunFiles(storage: Store, run: Run, sourceDir: string): void {
  const artifacts = join(sourceDir, 'artifacts', run.id)
  if (existsSync(artifacts))
    cpSync(artifacts, join(storage.directory, 'artifacts', run.id), {
      recursive: true,
      mode: constants.COPYFILE_FICLONE,
    })
  const from = kovoCredentialsDir(sourceDir)
  const files = existsSync(from) ? readdirSync(from) : []
  for (const persona of storage.boundaryRows.listProjectPersonaRows(run.projectId)) {
    if (!run.approvedPersonaIds.includes(persona.id)) continue
    const own = files.filter(f => f.startsWith(persona.credentialId))
    if (own.length === 0)
      throw new ReplayInputError(
        `persona ${persona.handle} has no credential file in ${from}: its secret could not be redacted`,
      )
    for (const f of own) linkSync(join(from, f), join(kovoCredentialsDir(storage.directory), f))
  }
}

/**
 * Remove the verdicts of the recorded Phase 2: its findings would exclude their own operations, and what a later close
 * reads off its events would settle cases without a review: the acquittals of the cases it abstained on, and the root causes
 * its convictions stand for.
 */
function dropRecordedVerdicts(storage: Store, runId: string): void {
  for (const kind of [TIER2_JUDGED_EVENT.leadAbstained, TIER2_JUDGED_EVENT.leadJudged])
    storage.client.prepare('DELETE FROM events WHERE run_id = ? AND kind = ?').run(runId, kind)
  for (const table of ['policy_corroborated_assessments', 'source_evidenced_findings'])
    storage.client.prepare(`DELETE FROM ${table} WHERE run_id = ?`).run(runId)
}

// ------------------------------------------------------------------------------------------------
// The run session the pass reads
// ------------------------------------------------------------------------------------------------

/** The operations the recorded scan confirmed (the live ledger is in memory and ends with its session). */
function confirmedOperationsOf(storage: Store, runId: string) {
  const ledger = createConfirmedOperationLedger()
  const rows = storage.client
    .prepare(
      `SELECT f.origin, json_extract(f.finding, '$.method') AS method, json_extract(f.finding, '$.endpoint') AS endpoint,
              COALESCE(json_extract(s.proof_receipt, '$.receipt.vulnClass'), json_extract(f.finding, '$.category')) AS vulnClass
       FROM findings f LEFT JOIN replay_specs s ON s.id = f.replay_spec_id
       WHERE f.run_id = ? AND f.status = 'confirmed' AND f.verification_class = 'runtime_confirmed'`,
    )
    .all(runId)
  for (const { origin, method, endpoint, vulnClass } of rows)
    if (
      typeof origin === 'string' &&
      typeof method === 'string' &&
      typeof endpoint === 'string' &&
      typeof vulnClass === 'string'
    )
      ledger.observe(origin, method, endpoint, undefined, vulnClass)
  return ledger
}

function sessionOf(
  storage: Store,
  run: Run,
  repoDir: string,
  signal: AbortSignal,
  reviewer: {
    readonly backend: WorkerBackend | null
    readonly profiles: readonly ResolvedModelProfile[]
  },
): Tier2JudgedSession {
  const approved = run.candidates.filter(c => run.approved.includes(c.id))
  const origins = [...approvedOriginsSet(run)]
  const personas = resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: storage.directory })
  custody.registerPersonas(personas)
  return {
    run,
    assignment: storage.makeWorker(
      run,
      'investigation',
      approved[0],
      'Phase 2 replay',
      'Replay the post-loop review of a recorded run.',
    ),
    repoDir,
    intakeSnapshotParent: join(storage.directory, 'tmp', 'intake-pins'),
    routes: bootstrapV9Routes(storage, run),
    personas,
    secrets: mergeRunSecretsWithCustody([], personaSecrets(personas), custody),
    maxDurationMs: maxDurationMsOf(storage, run),
    approvedCandidateOrigins: origins,
    confirmedOperations: confirmedOperationsOf(storage, run.id),
    turnSource: 'llm',
    graph: {
      storage,
      signal: brandPhase1AbortSignal(signal),
      ...reviewer,
      runtime: liveHostRuntime,
      trace: createSeamTrace(),
    },
  }
}

/** The run's own wall clock (its persisted `run.wall_clock_budget`), which sizes the review wall. */
const maxDurationMsOf = (storage: Store, run: Run): number =>
  new RunWallClockBudgets({
    storage,
    approvedHostCount: r => approvedOriginsSet(r).size,
    mountedRepoCount: () => ok(1),
    event: (id, kind, message, detail) => void storage.event(id, kind, message, detail),
  }).resolve(run)

// ------------------------------------------------------------------------------------------------
// Attorney binders
// ------------------------------------------------------------------------------------------------

/** `--dry-run`: the pass decides its intake and builds every brief, and no case is argued. */
const DRY_RUN_BINDER: Tier2AttorneyBinder = () => ({
  kind: 'bound',
  model: 'none',
  port: {
    argue: async () => ({ kind: 'no_verdict', detail: 'dry run: no attorney is bound' }),
    spanClaims: SCRIPTED_SPAN_CLAIMS,
  },
  close: async () => undefined,
  spendUsd: () => 0,
})

/**
 * The attorney config of `--model` (else the operator's own), checked before the pass so a bad one is named. The pass is
 * handed only profiles of the locked model: Tier 2 is never reviewed by another.
 */
function attorneyConfigOf(storage: Store, model: string | null) {
  const { profiles, errors } = inspectModelProfileLoad(storage)
  const known = profiles.map(p => `${p.id} (${p.name}, ${p.model})`).join('; ') || 'none'
  const detail = `readable profiles: ${known}${errors.length > 0 ? `; unreadable: ${errors.join('; ')}` : ''}`
  let profileId: string | null = null
  if (model !== null) {
    const byId = profiles.filter(p => p.id === model)
    const [match, ...others] =
      byId.length > 0 ? byId : profiles.filter(p => p.model === model || p.name === model)
    if (match === undefined)
      throw new ReplayInputError(`--model ${model} names no readable profile (${detail})`)
    if (others.length > 0)
      throw new ReplayInputError(`--model ${model} names several profiles, pass an id (${detail})`)
    if (!isLockedModel(match))
      throw new ReplayInputError(
        `--model ${model} is ${match.model}: Tier 2 is reviewed by ${DEFAULT_PROVIDER.model} only`,
      )
    profileId = match.id
  }
  const locked = profiles.filter(isLockedModel)
  const config =
    profileId === null
      ? readTier2AttorneyConfig()
      : readTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: profileId })
  if (config.kind !== 'off' && attorneyPoolOf(config, locked).length === 0)
    throw new ReplayInputError(
      `no attorney model profile can be loaded that serves ${DEFAULT_PROVIDER.model} (${detail})`,
    )
  return { config, profiles: locked }
}

// ------------------------------------------------------------------------------------------------
// Scorecard
// ------------------------------------------------------------------------------------------------

/** The thin wire's refusals: the intake abstains on them before any conversation, an argued case never does. */
const THIN_WIRE_REFUSALS: Readonly<Record<ThinWireRefusalReason, true>> = {
  probe_unrecorded: true,
  probe_not_served: true,
  intervening_state_pollution: true,
  anonymous_public_object: true,
  own_object_disclosed: true,
  wire_read_lacks_counterparty_data: true,
  db_sensor_confirmed_noop: true,
}

/** The intake's share of the pass outcomes (`abstain.<reason>`, `source_excluded.<reason>`, `suspected.<reason>`). */
function refusedByReasonOf(outcomes: Readonly<Record<string, number>>): Record<string, number> {
  const refused: Record<string, number> = {}
  for (const [outcome, count] of Object.entries(outcomes)) {
    const dot = outcome.indexOf('.')
    const kind = outcome.slice(0, dot)
    const reason = outcome.slice(dot + 1)
    const byIntake =
      kind === 'suspected' ||
      kind === 'source_excluded' ||
      (kind === 'abstain' && Object.hasOwn(THIN_WIRE_REFUSALS, reason))
    if (byIntake) refused[reason] = (refused[reason] ?? 0) + count
  }
  return refused
}

type PassDetail = Readonly<Record<string, unknown>>

const numberOf = (detail: PassDetail | undefined, key: string): number => {
  const value = detail?.[key]
  return typeof value === 'number' ? value : 0
}
const countsOf = (detail: PassDetail | undefined, key: string): Record<string, number> => {
  const value = detail?.[key]
  return value !== null && typeof value === 'object' ? (value as Record<string, number>) : {}
}

const lastEventId = (storage: Store): number =>
  Number(storage.client.prepare('SELECT COALESCE(MAX(id), 0) AS id FROM events').get()?.['id'])

/** Read the pass back from the run events it recorded after `cursor`. */
function scorecardOf(
  storage: Store,
  runId: string,
  mode: ScorecardMode,
  cursor: number,
  wallMs: number,
): Phase2Scorecard {
  const events = storage.client
    .prepare('SELECT kind, detail FROM events WHERE run_id = ? AND id > ? ORDER BY id')
    .all(runId, cursor)
  const detailsOf = (kind: string): PassDetail[] =>
    events.flatMap(e => (e['kind'] === kind ? [JSON.parse(String(e['detail'])) as PassDetail] : []))
  const [started] = detailsOf(TIER2_JUDGED_EVENT.started)
  const [skipped] = detailsOf(TIER2_JUDGED_EVENT.skipped)
  const failed = detailsOf(TIER2_JUDGED_EVENT.failed)
  // Both a settled pass and one that ran out of wall or faulted on a lead carry the counts.
  const end = [...detailsOf(TIER2_JUDGED_EVENT.settled), ...failed].find(d => 'outcomes' in d)
  const outcomes = countsOf(end, 'outcomes')
  const argued = mode === 'dry_run' ? 0 : numberOf(end, 'argued')
  // Zero confirmations because no conversation reached a verdict (provider or sandbox down) is no result.
  const unanswered = ['abstain', 'source_abstain'].reduce(
    (n, kind) => n + numberOf(outcomes, `${kind}.attorney_failed`),
    0,
  )
  const failureOf = (): string | null => {
    if (skipped !== undefined)
      return skipped['reason'] === 'no_open_leads' ? null : `skipped: ${JSON.stringify(skipped)}`
    // A pass settles beside a faulted lead, but a replay with one is no clean result.
    const faulty = numberOf(end, 'faulted') > 0 && end !== undefined ? [end] : []
    const broken = [...new Set([...failed, ...faulty])]
    if (broken.length > 0) {
      const faults = broken.flatMap(d => (Array.isArray(d['hostFaults']) ? d['hostFaults'] : []))
      const [first] = faults as readonly PassDetail[]
      const names = broken.map(d => String(d['errorName'] ?? 'Tier2JudgedLeadFault')).join(', ')
      return first === undefined ? names : `${names}: ${String(first['detail'])}`
    }
    if (end === undefined) return 'the pass recorded no end'
    if (argued === 0 || unanswered < argued) return null
    const [first] = detailsOf(TIER2_JUDGED_EVENT.leadAbstained).filter(
      d => d['reason'] === 'attorney_failed',
    )
    return `no attorney conversation submitted a verdict: ${String(first?.['detail'])}`
  }
  const effects = countsOf(end, 'effects')
  return {
    runId,
    mode,
    leads: numberOf(started, 'leads'),
    boardLeads: numberOf(started, 'boardLeads'),
    sealedEffects:
      numberOf(effects, 'state_delta') +
      numberOf(effects, 'disclosure') +
      numberOf(effects, 'authority_gain') +
      numberOf(effects, 'credential_takeover') +
      numberOf(effects, 'minted_credential_reach') +
      numberOf(effects, 'stored_sink_execution'),
    sourceOnly: numberOf(end, 'sourceOnly'),
    refusedByReason: refusedByReasonOf(outcomes),
    tier2Confirmed: numberOf(end, 'judged'),
    tier3Confirmed: numberOf(end, 'sourceEvidenced'),
    argued,
    spendUsd: [end, ...failed].reduce((usd, d) => Math.max(usd, numberOf(d, 'spendUsd')), 0),
    wallMs,
    outcomes: mode === 'dry_run' ? {} : outcomes,
    failure: failureOf(),
  }
}

// ------------------------------------------------------------------------------------------------
// The replay
// ------------------------------------------------------------------------------------------------

function repoDirOf(repo: string | null, sourceDir: string, projectId: string): string {
  const dir =
    repo === null ? resolveWhiteBoxRepoRoot(projectReposDir(sourceDir, projectId)) : resolve(repo)
  if (dir === null)
    throw new ReplayInputError(`no repository of the run under ${sourceDir}: pass --repo <dir>`)
  if (!statSync(dir, { throwIfNoEntry: false })?.isDirectory())
    throw new ReplayInputError(`--repo ${dir} is no directory`)
  return dir
}

/** Read model keys where the recorded store keeps them, unless the operator names another custody dir. */
function bindCredentialsDir(sourceDir: string, cleanup: AsyncDisposableStack): void {
  const prior = process.env.KOVO_CREDENTIALS_DIR
  const dir = kovoCredentialsDir(sourceDir)
  if (prior?.trim() || !existsSync(dir)) return
  process.env.KOVO_CREDENTIALS_DIR = dir
  cleanup.defer(() => {
    if (prior === undefined) delete process.env.KOVO_CREDENTIALS_DIR
    else process.env.KOVO_CREDENTIALS_DIR = prior
  })
}

/** How one Phase 2 of a run ended. */
interface Phase2End {
  readonly card: Phase2Scorecard
  /** The operations it convicted. */
  readonly convicted: readonly string[]
}

const convictedOf = (storage: Store, runId: string): string[] =>
  storage
    .listPolicyCorroboratedAssessmentsForRun(runId)
    .map(a => `${a.origin} ${a.operationKey}`)
    .sort()

/** The latest Phase 2 the store recorded, read before its verdicts are dropped (`null`: it recorded none). */
function recordedEndOf(storage: Store, runId: string): Phase2End | null {
  const row = storage.client
    .prepare('SELECT MAX(id) AS id FROM events WHERE run_id = ? AND kind = ?')
    .get(runId, TIER2_JUDGED_EVENT.started)
  const started = row?.['id']
  if (typeof started !== 'number') return null
  return {
    card: scorecardOf(storage, runId, 'live', started - 1, 0),
    convicted: convictedOf(storage, runId),
  }
}

/** Replay Phase 2 of one recorded run on a clone of its store. The recorded store is never written. */
export const runPhase2Replay = async (
  options: Phase2ReplayOptions,
  edges: Phase2ReplayEdges = PRODUCTION_EDGES,
): Promise<Phase2Scorecard> => (await replayOnClone(options, edges)).replayed.card

async function replayOnClone(
  options: Phase2ReplayOptions,
  edges: Phase2ReplayEdges,
): Promise<{ readonly recorded: Phase2End | null; readonly replayed: Phase2End }> {
  const { mode, signal } = options
  const startedAt = performance.now()
  const db = resolve(options.db)
  if (!statSync(db, { throwIfNoEntry: false })?.isFile())
    throw new ReplayInputError(`no recorded store at ${db}`)
  const sourceDir = dirname(db)
  // Released in reverse order, whatever happened: broker, sandbox backend, run scope, store, clone.
  await using cleanup = new AsyncDisposableStack()
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'replay-phase2-'))
  cleanup.defer(() => {
    rmSync(options.keepTmp ? kovoCredentialsDir(dir) : dir, { recursive: true, force: true })
    if (options.keepTmp) process.stderr.write(`replay-phase2: kept ${dir}\n`)
  })
  cloneDatabase(db, dir)
  const runId = reopenRunInCopy(dir, options.runId, db)
  // No crash recovery: it would settle the recorded run's rows and reap containers it names.
  const storage = new Store(dir, { autoRecover: false })
  cleanup.defer(() => void storage.close()) // a clone: what it could not save goes with it
  const run = storage.run(runId)
  const repoDir = repoDirOf(options.repo, sourceDir, run.projectId)
  cloneRunFiles(storage, run, sourceDir)
  const recorded = recordedEndOf(storage, run.id)
  dropRecordedVerdicts(storage, run.id)
  cleanup.defer(async () => void (await disposeRunScope(run.id)))

  let binder = DRY_RUN_BINDER
  let reviewer: Parameters<typeof sessionOf>[4] = { backend: null, profiles: [] }
  if (mode.kind !== 'dry_run') {
    if (mode.kind === 'live') bindCredentialsDir(sourceDir, cleanup)
    const { config, profiles } =
      mode.kind === 'live'
        ? attorneyConfigOf(storage, mode.model)
        : {
            config: readTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: mode.profile.id }),
            profiles: [mode.profile],
          }
    const { backend, close } = edges.openBackend(storage)
    cleanup.defer(close)
    reviewer = { backend, profiles }
    binder = input => bindLiveAttorney({ ...input, config })
  }
  const session = sessionOf(storage, run, repoDir, signal, reviewer)
  const cursor = lastEventId(storage)
  await startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: {
        kind: 'reconciled',
        leads: storage
          .listVerificationLeadsForRun(run.id)
          .filter(l => l.operatorDisposition !== 'dismissed'),
      },
      evidence: readRunEvidence(session.graph, run.id, session.confirmedOperations),
    },
    (s, plan, intake, wall) => startTier2JudgedPass(s, plan, intake, wall, binder),
    brandPhase2AbortSignal(signal),
    Promise.resolve(), // a replay holds no live target
  )
  const wallMs = Math.round(performance.now() - startedAt)
  const cardMode = mode.kind === 'dry_run' ? 'dry_run' : 'live'
  return {
    recorded,
    replayed: {
      card: scorecardOf(storage, run.id, cardMode, cursor, wallMs),
      convicted: convictedOf(storage, run.id),
    },
  }
}

// ------------------------------------------------------------------------------------------------
// The diff against the recorded pass
// ------------------------------------------------------------------------------------------------

export interface Phase2Diff {
  readonly recorded: Phase2Scorecard
  readonly replayed: Phase2Scorecard
  /** What ended differently; a dry run argues no case, so it compares the intake alone. */
  readonly changed: readonly {
    readonly what: string
    readonly recorded: number
    readonly replayed: number
  }[]
}

const INTAKE_COUNTS = ['leads', 'boardLeads', 'sealedEffects', 'sourceOnly'] as const

/** What is compared, by name: counts, and each convicted operation as one, so a swap never cancels out. */
function comparedOf({ card, convicted }: Phase2End, mode: ScorecardMode): Map<string, number> {
  const counts = new Map<string, number>(INTAKE_COUNTS.map(k => [k, card[k]]))
  for (const [reason, n] of Object.entries(card.refusedByReason)) counts.set(`refused ${reason}`, n)
  if (mode === 'dry_run') return counts
  counts.set('tier3Confirmed', card.tier3Confirmed)
  for (const operation of convicted) {
    const what = `convicted ${operation}`
    counts.set(what, (counts.get(what) ?? 0) + 1)
  }
  return counts
}

/** Replay Phase 2 and compare its end with the recorded one. */
export async function runPhase2Diff(
  options: Phase2ReplayOptions,
  edges: Phase2ReplayEdges = PRODUCTION_EDGES,
): Promise<Phase2Diff> {
  const { recorded, replayed } = await replayOnClone(options, edges)
  if (recorded === null)
    throw new ReplayInputError(`${options.db} recorded no Phase 2 of the run to compare with`)
  const { mode } = replayed.card
  const [was, now] = [comparedOf(recorded, mode), comparedOf(replayed, mode)]
  const changed = [...new Set([...was.keys(), ...now.keys()])].flatMap(what => {
    const [before, after] = [was.get(what) ?? 0, now.get(what) ?? 0]
    return before === after ? [] : [{ what, recorded: before, replayed: after }]
  })
  return { recorded: recorded.card, replayed: replayed.card, changed }
}

export const renderPhase2Diff = ({ recorded, replayed, changed }: Phase2Diff): string =>
  [
    `run ${replayed.runId}: recorded Phase 2 -> replayed (${replayed.mode})`,
    ...changed.map(c => `  ${c.what}: ${c.recorded} -> ${c.replayed}`),
    ...(changed.length === 0 ? ['  no difference'] : []),
    ...(recorded.failure === null ? [] : [`  the recorded pass failed: ${recorded.failure}`]),
    ...(replayed.failure === null ? [] : [`  the replay failed: ${replayed.failure}`]),
    `cost $${replayed.spendUsd.toFixed(4)} in ${(replayed.wallMs / 1000).toFixed(1)}s`,
  ].join('\n')

// ------------------------------------------------------------------------------------------------
// CLI
// ------------------------------------------------------------------------------------------------

type CliCommand =
  | { readonly kind: 'help' }
  | {
      readonly kind: 'replay'
      readonly json: boolean
      readonly options: Omit<Phase2ReplayOptions, 'signal'>
    }

function dbOf(runDir: string | undefined, db: string | undefined): string {
  if ((runDir === undefined) === (db === undefined))
    throw new ReplayInputError('pass exactly one of --run-dir <dir> and --db <kovo.sqlite>')
  return db ?? recordedDbOf(runDir!)
}

/** The store of a run directory. */
export function recordedDbOf(runDir: string): string {
  const candidates = ['kovo.sqlite', join('data', 'kovo.sqlite')].map(f => join(runDir, f))
  const found = candidates.find(f => existsSync(f))
  if (found === undefined) throw new ReplayInputError(`no ${candidates.join(' or ')}`)
  return found
}

function parseCli(argv: readonly string[]): CliCommand {
  const text = { type: 'string' } as const
  const flag = { type: 'boolean', default: false } as const
  let values
  try {
    ;({ values } = parseArgs({
      args: [...argv],
      options: {
        'run-dir': text,
        db: text,
        repo: text,
        'run-id': text,
        model: text,
        'dry-run': flag,
        json: flag,
        'keep-tmp': flag,
        help: flag,
      },
    }))
  } catch (err) {
    throw new ReplayInputError(err instanceof Error ? err.message : String(err))
  }
  if (values.help) return { kind: 'help' }
  const model = values.model ?? null
  if (values['dry-run'] && model !== null)
    throw new ReplayInputError('--dry-run calls no model: drop --model')
  return {
    kind: 'replay',
    json: values.json,
    options: {
      db: dbOf(values['run-dir'], values.db),
      repo: values.repo ?? null,
      runId: values['run-id'] ?? null,
      mode: values['dry-run'] ? { kind: 'dry_run' } : { kind: 'live', model },
      keepTmp: values['keep-tmp'],
    },
  }
}

const breakdownOf = (counts: Readonly<Record<string, number>>): string =>
  Object.entries(counts)
    .map(([reason, n]) => `${reason}=${n}`)
    .join(' ') || 'none'

function renderScorecard(s: Phase2Scorecard): string {
  return [
    `run ${s.runId} (${s.mode})`,
    `intake   leads=${s.leads} boardLeads=${s.boardLeads} sealedEffects=${s.sealedEffects} sourceOnly=${s.sourceOnly}`,
    `refused  ${breakdownOf(s.refusedByReason)}`,
    ...(s.mode === 'live'
      ? [
          `verdicts tier2=${s.tier2Confirmed} tier3=${s.tier3Confirmed} argued=${s.argued}`,
          `outcomes ${breakdownOf(s.outcomes)}`,
        ]
      : []),
    `cost     $${s.spendUsd.toFixed(4)} in ${(s.wallMs / 1000).toFixed(1)}s`,
  ].join('\n')
}

async function main(argv: readonly string[]): Promise<number> {
  const interrupt = new AbortController()
  for (const name of ['SIGINT', 'SIGTERM'] as const)
    process.once(name, () => interrupt.abort(new Error(`interrupted by ${name}`)))
  try {
    const command = parseCli(argv)
    if (command.kind === 'help') {
      process.stdout.write(`${USAGE}\n`)
      return 0
    }
    const scorecard = await runPhase2Replay({ ...command.options, signal: interrupt.signal })
    process.stdout.write(
      `${command.json ? JSON.stringify(scorecard) : renderScorecard(scorecard)}\n`,
    )
    if (scorecard.failure === null) return 0
    process.stderr.write(`replay-phase2: ${scorecard.failure}\n`)
    return 1
  } catch (err) {
    process.stderr.write(`replay-phase2: ${err instanceof Error ? err.message : String(err)}\n`)
    if (!(err instanceof ReplayInputError)) return 1
    process.stderr.write(`Run ${basename(import.meta.filename)} --help for usage.\n`)
    return 2
  }
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)))

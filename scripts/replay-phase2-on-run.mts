#!/usr/bin/env node
/**
 * Replay Phase 2 (the one post-loop review: unified intake, thin wire, Defense-Attorney, Tier 2 / Tier 3 mint) over a
 * recorded run's `kovo.sqlite` and its repository, without re-running Phase 1.
 *
 * There is no replay-only review logic here. The script clones the recorded store, reopens the run on the clone and
 * hands it to the production coordinator (`startPostLoopReview` -> `startTier2JudgedPass`); the scorecard is read back
 * from the pass's own run events. The two modes differ only in the attorney binder:
 *   - live:      the production binder (`bindLiveAttorney`);
 *   - --dry-run: an attorney that answers no case, so the same intake runs with no model and no network.
 *
 * The recorded store is only ever read: `kovo.sqlite` and its `-wal` are copied as files (never opened, so SQLite creates
 * no `-shm` beside them), and every write lands in the clone. On the clone, and only there, the run is put back to where
 * its Phase 2 started: `running`, with the verdicts of its recorded Phase 2 removed (they would exclude their own
 * operations) and its operator budget unspent. Persona credential files are hard-linked, never copied; model keys are
 * read in place through `KOVO_CREDENTIALS_DIR` (default: the recorded store's own `credentials/`).
 */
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
import { parseArgs } from 'node:util'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../src/server/boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { readTier2AttorneyConfig } from '../src/server/core/config/index.ts'
import { kovoCredentialsDir } from '../src/server/core/config/kovo-paths.ts'
import { resolveWhiteBoxRepoRoot } from '../src/server/core/fs/white-box-repo-root.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { PostWorkerAdjudicator } from '../src/server/core/ports/post-worker-adjudicator.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { createPostWorkerAdjudicator } from '../src/server/engine/coding-swarm/post-worker-adjudicator.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import {
  bootstrapV9Routes,
  loadPhase0RuntimeCatalogsFromStorage,
  mergePhase0CatalogRoutes,
} from '../src/server/engine/live-bootstrap.ts'
import { Execution } from '../src/server/execution.ts'
import { approvedOriginsSet, permitted } from '../src/server/orchestration/execution-grants.ts'
import { attorneyPoolOf } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { startPostLoopReview } from '../src/server/orchestration/run-session-close.ts'
import {
  bindLiveAttorney,
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
  type Tier2AttorneyBinder,
  type Tier2JudgedSession,
} from '../src/server/orchestration/run-session-judged.ts'
import { createNullTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { RunWallClockBudgets } from '../src/server/orchestration/run-wallclock-helper.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  inspectModelProfileLoad,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  LinuxWorkerBackend,
  type WorkerBackend,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store, type Run } from '../src/server/store.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import type { ThinWireRefusalReason } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'

const USAGE = `Usage: node scripts/replay-phase2-on-run.mts (--run-dir <dir> | --db <kovo.sqlite>) [options]

Replays Phase 2 (intake, thin wire, Defense-Attorney, Tier 2/3 mint) of a recorded run on a clone of its store.

  --run-dir <dir>      directory holding kovo.sqlite (or data/kovo.sqlite)
  --db <file>          the recorded kovo.sqlite
  --repo <dir>         the scanned repository (default: the run's repo under the store's repos/)
  --run-id <uuid>      the run to replay (default: the latest run in the store)
  --model <id|model>   attorney model profile: a profile id, name or model of the recorded store
                       (default: KOVO_TIER2_ATTORNEY_PROFILE, else the run's own pool)
  --live-origin <url>  let the attorney send read-only GET/HEAD requests to this approved origin of the run
                       (default: offline, source and recorded wire only)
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
  | { readonly kind: 'live'; readonly model: string | null; readonly liveOrigin: string | null }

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
    const backend = new LinuxWorkerBackend({
      workspace: { id: storage.workspace.id, directory: storage.directory },
    })
    return { backend, close: () => backend.close() }
  },
}

export interface Phase2Scorecard {
  readonly runId: string
  readonly mode: Phase2ReplayMode['kind']
  /** Stored leads and `kovo-board lead` posts handed to the intake. */
  readonly leads: number
  readonly boardLeads: number
  /** Cases with a sealed live effect (Tier 2 candidates) and source-only cases (Tier 3 candidates). */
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

function selectRun(storage: Store, runId: string | null, db: string): Run {
  const row = storage.client
    .prepare(
      'SELECT id FROM runs WHERE ?1 IS NULL OR id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1',
    )
    .get(runId)
  if (row === undefined)
    throw new ReplayInputError(runId === null ? `${db} holds no run` : `no run ${runId} in ${db}`)
  return storage.run(String(row['id']))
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

/** Put the cloned run back to where its Phase 2 started. */
function reopenRun(storage: Store, runId: string): Run {
  for (const table of ['policy_corroborated_assessments', 'source_evidenced_findings'])
    storage.client.prepare(`DELETE FROM ${table} WHERE run_id = ?`).run(runId)
  storage.updateRun(runId, {
    status: 'running',
    phase: 'investigation',
    spentUsd: 0,
    spentRequests: 0,
  })
  return storage.run(runId)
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
              json_extract(s.proof_receipt, '$.receipt.vulnClass') AS vulnClass
       FROM findings f LEFT JOIN replay_specs s ON s.id = f.replay_spec_id
       WHERE f.run_id = ? AND f.status = 'confirmed' AND f.verification_class = 'runtime_confirmed'`,
    )
    .all(runId)
  for (const { origin, method, endpoint, vulnClass } of rows)
    if (typeof origin === 'string' && typeof method === 'string' && typeof endpoint === 'string')
      ledger.observe(
        origin,
        method,
        endpoint,
        undefined,
        typeof vulnClass === 'string' ? vulnClass : null,
      )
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
    routes: mergePhase0CatalogRoutes(
      bootstrapV9Routes(storage, run),
      loadPhase0RuntimeCatalogsFromStorage(storage, run.id),
      origins,
    ),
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
    mountedRepoCount: () => 1,
    event: (id, kind, message, detail) => void storage.event(id, kind, message, detail),
  }).resolve(run)

// ------------------------------------------------------------------------------------------------
// Attorney binders
// ------------------------------------------------------------------------------------------------

/** `--dry-run`: the pass decides its intake and builds every brief, and no case is argued. */
const DRY_RUN_BINDER: Tier2AttorneyBinder = () => ({
  kind: 'bound',
  model: 'none',
  network: { kind: 'offline' },
  port: {
    argue: async () => ({ kind: 'failed', detail: 'dry run: no attorney is bound' }),
    spanClaims: { kind: 'unwired', reason: 'offline_replay' },
  },
  close: async () => undefined,
  spendUsd: () => 0,
})

/** The attorney config of `--model` (else the operator's own), checked before the pass so a bad one is named. */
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
    profileId = match.id
  }
  const config =
    profileId === null
      ? readTier2AttorneyConfig()
      : readTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: profileId })
  if (config.kind !== 'off' && attorneyPoolOf(config, profiles).length === 0)
    throw new ReplayInputError(`no attorney model profile can be loaded (${detail})`)
  return { config, profiles }
}

/** The scan's own read-only adjudicator over a fresh broker, for one origin the recorded run was approved for. */
function openLiveAdjudicator(
  storage: Store,
  run: Run,
  liveOrigin: string,
  signal: AbortSignal,
  backend: WorkerBackend,
  cleanup: AsyncDisposableStack,
): PostWorkerAdjudicator {
  const origin = URL.parse(liveOrigin)?.origin
  const approved = [...approvedOriginsSet(run)]
  // Persona credentials go only where the run's operator approved them.
  if (origin === undefined || !approved.includes(origin))
    throw new ReplayInputError(
      `--live-origin ${liveOrigin} is no approved origin of the run (approved: ${approved.join(', ') || 'none'})`,
    )
  const runtime = new AppRuntime({
    dataDir: storage.directory,
    store: storage,
    maintenance: false,
  })
  cleanup.defer(async () => void (await runtime.dispose()))
  const engine = new Execution(storage, { runtime, backend })
  cleanup.defer(() => engine.stop())
  const source = createNullTurnSource()
  const session = openRunSession(
    composeRun(
      {
        storage,
        signal,
        permitted,
        profiles: [],
        broker: engine.broker,
        personaAuth: engine.personaAuth,
        canaryBroker: engine.canaryBroker,
        maxDurationMs: maxDurationMsOf(storage, run),
      },
      run,
    ),
    run,
    source,
  )
  cleanup.defer(async () => void (await session.dispose()))
  const seam = buildV9LiveSeam(session, { kind: 'disabled_no_llm' })
  const adjudicator = createPostWorkerAdjudicator({
    seam,
    runId: run.id,
    allowedOrigins: [origin],
    personas: resolvePersonas(seam).prove,
  })
  cleanup.defer(() => {
    if (adjudicator.kind === 'live') adjudicator.dispose()
  })
  return adjudicator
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
      // The clone holds no earlier verdict, so `already_corroborated` is a source-only case a sibling settled mid-pass.
      (kind === 'source_excluded' && reason !== 'already_corroborated') ||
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
  mode: Phase2ReplayMode['kind'],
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
    if (failed.length > 0) return failed.map(d => String(d['errorName'])).join(', ')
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
    sealedEffects: numberOf(effects, 'state_delta') + numberOf(effects, 'disclosure'),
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

/** Replay Phase 2 of one recorded run on a clone of its store. The recorded store is never written. */
export async function runPhase2Replay(
  options: Phase2ReplayOptions,
  edges: Phase2ReplayEdges = PRODUCTION_EDGES,
): Promise<Phase2Scorecard> {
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
  // No crash recovery: it would settle the recorded run's rows and reap containers it names.
  const storage = new Store(dir, { autoRecover: false })
  cleanup.defer(() => storage.close())
  const recorded = selectRun(storage, options.runId, db)
  const repoDir = repoDirOf(options.repo, sourceDir, recorded.projectId)
  cloneRunFiles(storage, recorded, sourceDir)
  const run = reopenRun(storage, recorded.id)
  cleanup.defer(async () => void (await disposeRunScope(run.id)))

  let binder = DRY_RUN_BINDER
  let reviewer: Parameters<typeof sessionOf>[4] = { backend: null, profiles: [] }
  if (mode.kind === 'live') {
    bindCredentialsDir(sourceDir, cleanup)
    const { config, profiles } = attorneyConfigOf(storage, mode.model)
    const { backend, close } = edges.openBackend(storage)
    cleanup.defer(close)
    const adjudicator: PostWorkerAdjudicator =
      mode.liveOrigin === null
        ? { kind: 'unavailable', reason: 'session_disposed' }
        : openLiveAdjudicator(storage, run, mode.liveOrigin, signal, backend, cleanup)
    reviewer = { backend, profiles }
    binder = input => bindLiveAttorney({ ...input, config }, adjudicator)
  }
  const session = sessionOf(storage, run, repoDir, signal, reviewer)
  const cursor = lastEventId(storage)
  await startPostLoopReview(
    session,
    (s, plan, intake, wall) => startTier2JudgedPass(s, plan, intake, wall, binder),
    brandPhase2AbortSignal(signal),
  )
  const wallMs = Math.round(performance.now() - startedAt)
  return scorecardOf(storage, run.id, mode.kind, cursor, wallMs)
}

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
  if (db !== undefined) return db
  const candidates = ['kovo.sqlite', join('data', 'kovo.sqlite')].map(f => join(runDir!, f))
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
        'live-origin': text,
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
  const liveOrigin = values['live-origin'] ?? null
  if (values['dry-run'] && (model !== null || liveOrigin !== null))
    throw new ReplayInputError(
      '--dry-run calls no model and no target: drop --model / --live-origin',
    )
  return {
    kind: 'replay',
    json: values.json,
    options: {
      db: dbOf(values['run-dir'], values.db),
      repo: values.repo ?? null,
      runId: values['run-id'] ?? null,
      mode: values['dry-run'] ? { kind: 'dry_run' } : { kind: 'live', model, liveOrigin },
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

import { lstatSync, readFileSync, readdirSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  isMainThread,
  MessageChannel,
  receiveMessageOnPort,
  Worker,
  workerData,
  type MessagePort,
} from 'node:worker_threads'
import type {
  KisUncapturedReason,
  PreKernelStage,
  VerifyResultLinkage,
} from '../../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateSnapshot } from '../../src/server/verify/diagnostics/counterfactual-diff.ts'
import { readKernelInputSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { sqliteKisExchangeResolvers } from '../../src/server/verify/replay/kis-v3-store-codec.ts'
import { runDirOf, runLabelOf, SQLITE_NAME } from '../bench-trajectory-digest.mts'
import { classifyPairMember, PAIR_ROLES, type PairRole } from './arena-pair-eligibility.mts'

const VERIFY_RESULT = 'v9.option7.verify_result'
/** The emit-time linkage record each post-cutover final verdict carries (`reportSeamVerdict`). */
const VERIFY_RESULT_LINKAGE = 'v9.option7.verify_result_linkage'
const TWIN_SUFFIX = /-(?:clean-twin|clean|twin)$/

function* runDatabases(root: string): Generator<string> {
  const pending = [root]
  while (pending.length > 0) {
    const dir = pending.pop()!
    const entries = readdirSync(dir, { withFileTypes: true })
    for (const entry of entries) {
      if (entry.isDirectory()) pending.push(join(dir, entry.name))
      if (entry.isFile() && entry.name === SQLITE_NAME) yield join(dir, entry.name)
    }
  }
}

function runIdentity(dbPath: string, root: string): { app: string; label: string; role: PairRole } {
  const dir = runDirOf(dbPath)
  const label = runLabelOf(dir, root)
  const path = join(dir, 'scorecard.json')
  let markers: Record<string, unknown> = {}
  const scorecard = lstatSync(path, { throwIfNoEntry: false })
  if (scorecard) {
    if (!scorecard.isFile()) throw new Error(`Expected a regular scorecard file for ${label}`)
    let parsed: unknown
    try {
      parsed = JSON.parse(readFileSync(path, 'utf8'))
    } catch (error) {
      if (error instanceof SyntaxError) throw new Error(`Invalid scorecard JSON for ${label}`)
      throw error
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`Expected a scorecard object for ${label}`)
    }
    markers = parsed as Record<string, unknown>
  }
  const str = (value: unknown) => (typeof value === 'string' ? value : undefined)
  const target = str(markers.target)?.trim() || label
  const role = classifyPairMember({
    target: TWIN_SUFFIX.test(label) ? label : target,
    cohort: str(markers.cohort),
    role: str(markers.role),
    kind: str(markers.kind),
    variant: str(markers.variant),
    cleanTwin: typeof markers.cleanTwin === 'boolean' ? markers.cleanTwin : undefined,
  })
  return { app: target.replace(TWIN_SUFFIX, ''), label, role }
}

function counts() {
  return {
    databases: 0,
    cleanTwinDatabases: 0,
    ambiguousPairDatabases: 0,
    databasesWithoutSnapshots: 0,
    replayed: 0,
    beforeConfirmed: 0,
    afterConfirmed: 0,
    flips: 0,
    regressions: 0,
    cleanTwinFPs: 0,
    /** Denominator for `cleanTwinFPs`: clean-twin snapshots the current kernel actually re-evaluated. */
    cleanTwinSnapshotsEvaluated: 0,
    invalidSnapshots: 0,
    unsupportedSnapshots: 0,
    /** Final settlements of pre-linkage runs (no `VerifyResultLinkage`): never relabeled as replayed. */
    unreplayableSettlements: 0,
    /** DBs whose final settlements carry no linkage record at all (historical corpus). */
    preLinkageDatabases: 0,
    /** Post-cutover settlements linked to a snapshot this replay re-evaluated. */
    linkedSettlements: 0,
    /** Post-cutover rejections settled before any kernel evaluation (nothing to replay). */
    preKernelRejects: 0,
    /** Post-cutover settlements with no replayable linked snapshot (uncaptured, dangling, malformed, unpaired). */
    unreplayableNewRun: 0,
    /** FP firewall: `pre_kernel_reject` records carrying a confirmed verdict (always fail closed). */
    linkageFirewallViolations: 0,
  }
}

type Counts = ReturnType<typeof counts>

function hasTable(db: DatabaseSync, table: string): boolean {
  return (
    db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?").get(table) !==
    undefined
  )
}

/**
 * Broker attestation lookup for legacy fingerprint-less RBAC snapshots: the run's own `broker_exchanges` row for the
 * same host exchange id and run. `null` (no lookup; replay stays fail-closed) when the run predates the column.
 */
function brokerCredentials(
  db: DatabaseSync,
): ((runId: string, exchangeId: string) => string | null) | null {
  if (!hasTable(db, 'broker_exchanges')) return null
  const columns = db.prepare("SELECT 1 FROM pragma_table_info('broker_exchanges') WHERE name = ?")
  if (columns.get('credential_fingerprint') === undefined) return null
  const lookup = db.prepare(
    'SELECT credential_fingerprint AS fp FROM broker_exchanges WHERE id = ? AND run_id = ?',
  )
  return (runId, exchangeId) => {
    const fp = lookup.get(exchangeId, runId)?.fp
    return typeof fp === 'string' ? fp : null
  }
}

const PRE_KERNEL_STAGES: Readonly<Record<PreKernelStage, true>> = {
  oracle_unroutable: true,
  seam_fact_log_absent: true,
  auto_matrix_no_wire_leak: true,
}
const UNCAPTURED_REASONS: Readonly<Record<KisUncapturedReason, true>> = {
  no_decisive_probe: true,
  no_snapshot_for_probe: true,
  storage_ceiling_clipped: true,
}

/**
 * A recorded linkage record's verdict + linkage, or `null` when its linkage is malformed (fail closed, never guessed).
 * `confirmed` is true when EITHER verdict field claims a confirmation, so a disagreeing record still trips the firewall.
 */
function parseLinkageRecord(raw: unknown): {
  readonly confirmed: boolean
  readonly consistent: boolean
  readonly linkage: VerifyResultLinkage
} | null {
  let detail: unknown
  try {
    detail = typeof raw === 'string' ? JSON.parse(raw) : null
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
  if (!detail || typeof detail !== 'object') return null
  const { verified, outcome, linkage } = detail as Record<string, unknown>
  const confirmed = verified === true || outcome === 'confirmed'
  const consistent =
    typeof verified === 'boolean' && outcome === (verified ? 'confirmed' : 'rejected')
  if (!linkage || typeof linkage !== 'object') return null
  const l = linkage as Record<string, unknown>
  const wellFormed =
    (l.kind === 'linked' && typeof l.kisId === 'string' && l.kisId !== '') ||
    (l.kind === 'pre_kernel_reject' && Object.hasOwn(PRE_KERNEL_STAGES, String(l.stage))) ||
    (l.kind === 'uncaptured' && Object.hasOwn(UNCAPTURED_REASONS, String(l.reason)))
  return wellFormed ? { confirmed, consistent, linkage: linkage as VerifyResultLinkage } : null
}

function assertNever(value: never): never {
  throw new Error(`unhandled variant: ${JSON.stringify(value)}`)
}

/**
 * Join a DB's final settlements to the snapshots this replay re-evaluated. A DB with settlements but no linkage record
 * is a pre-linkage (historical) run; a post-cutover run must link every settlement or count it `unreplayableNewRun`.
 */
function tallySettlements(
  db: DatabaseSync,
  replayed: ReadonlyMap<string, boolean>,
  tally: Counts,
): void {
  if (!hasTable(db, 'events')) return
  const count = db.prepare('SELECT COUNT(*) AS n FROM events WHERE kind = ?')
  const settlements = Number(count.get(VERIFY_RESULT)?.n)
  const records = db.prepare('SELECT detail FROM events WHERE kind = ? ORDER BY id')
  let linkageRecords = 0
  for (const row of records.iterate(VERIFY_RESULT_LINKAGE)) {
    ++linkageRecords
    const record = parseLinkageRecord(row.detail)
    if (!record) {
      ++tally.unreplayableNewRun
      continue
    }
    const { confirmed, consistent, linkage } = record
    // FP firewall first: a pre-kernel reject claiming a confirmation is a violation whatever else the record says.
    if (linkage.kind === 'pre_kernel_reject' && confirmed) {
      ++tally.linkageFirewallViolations
      continue
    }
    if (!consistent) {
      ++tally.unreplayableNewRun
      continue
    }
    switch (linkage.kind) {
      case 'pre_kernel_reject':
        ++tally.preKernelRejects
        break
      case 'linked': {
        const snapshotConfirmed = replayed.get(linkage.kisId)
        // A confirmation must link to a confirmed capsule; a sink downgrade may link a confirmed capsule to a reject.
        if (snapshotConfirmed === undefined || (confirmed && !snapshotConfirmed))
          ++tally.unreplayableNewRun
        else ++tally.linkedSettlements
        break
      }
      case 'uncaptured':
        ++tally.unreplayableNewRun
        break
      default:
        return assertNever(linkage)
    }
  }
  if (linkageRecords === 0) {
    tally.unreplayableSettlements += settlements
    if (settlements > 0) ++tally.preLinkageDatabases
    return
  }
  // Every post-cutover settlement carries exactly one linkage record; any surplus or deficit is unreplayable.
  tally.unreplayableNewRun += Math.abs(settlements - linkageRecords)
}

function replayDatabase(path: string, role: PairRole, tally: Counts): void {
  const db = new DatabaseSync(path, { readOnly: true })
  try {
    db.exec('BEGIN')
    ++tally.databases
    if (role === PAIR_ROLES.cleanTwin) ++tally.cleanTwinDatabases
    if (role === PAIR_ROLES.unknown) ++tally.ambiguousPairDatabases
    /** Re-evaluated snapshot id -> its recorded (historical) verdict, the linkage join's target set. */
    const replayed = new Map<string, boolean>()
    try {
      replaySnapshots(db, role, tally, replayed)
    } finally {
      tallySettlements(db, replayed, tally)
    }
  } finally {
    db.close()
  }
}

function replaySnapshots(
  db: DatabaseSync,
  role: PairRole,
  tally: Counts,
  replayed: Map<string, boolean>,
): void {
  if (!hasTable(db, 'kernel_input_snapshots')) {
    ++tally.databasesWithoutSnapshots
    return
  }
  let seenSnapshot = false
  const brokerCredentialOf = brokerCredentials(db)
  const exchangesOf = sqliteKisExchangeResolvers(db)
  const snapshots = db.prepare(
    'SELECT id, run_id, oracle, outcome, snapshot_json FROM kernel_input_snapshots',
  )
  for (const row of snapshots.iterate()) {
    seenSnapshot = true
    const runId = String(row.run_id)
    const read =
      typeof row.snapshot_json === 'string'
        ? readKernelInputSnapshot(row.snapshot_json, exchangesOf(runId))
        : null
    const snapshot = read?.ok ? read.snapshot : null
    if (
      !snapshot ||
      snapshot.oracle !== row.oracle ||
      snapshot.outcome !== row.outcome ||
      typeof snapshot.verdict.confirmed !== 'boolean' ||
      row.outcome !== (snapshot.verdict.confirmed ? 'confirmed' : 'rejected')
    ) {
      ++tally.invalidSnapshots
      continue
    }
    const after = evaluateSnapshot(
      snapshot,
      brokerCredentialOf ? f => brokerCredentialOf(runId, f.exchangeId) : undefined,
    )
    if (after === null) {
      ++tally.unsupportedSnapshots
      continue
    }
    const before = snapshot.verdict.confirmed
    replayed.set(String(row.id), before)
    ++tally.replayed
    if (before) ++tally.beforeConfirmed
    if (after.confirmed) ++tally.afterConfirmed
    if (!before && after.confirmed) ++tally.flips
    if (before && !after.confirmed) ++tally.regressions
    if (role === PAIR_ROLES.cleanTwin) {
      ++tally.cleanTwinSnapshotsEvaluated
      if (after.confirmed) ++tally.cleanTwinFPs
    }
  }
  if (!seenSnapshot) ++tally.databasesWithoutSnapshots
}

/** One replay job: a run DB and its pair role (resolved on the main thread from the run's scorecard). */
type ReplayJob = readonly [path: string, role: PairRole]

/** How the replay ran (reported, never silent): serial, or a local `node:worker_threads` fold. */
export type ReplayExecution =
  | {
      readonly kind: 'serial'
      readonly reason: 'single_worker' | 'worker_permission_denied' | 'caller_requested'
    }
  | { readonly kind: 'worker_threads'; readonly workers: number }

/**
 * The caller's required execution choice: `parallel` folds over local worker threads when the host allows them;
 * `serial` replays on the calling thread (same byte-identical tallies, no worker boot cost).
 */
export type ReplayExecutionPolicy = 'parallel' | 'serial'

const SHARD_KIND = 'replay-gate2-shard'
interface ShardData {
  readonly kind: typeof SHARD_KIND
  readonly moduleUrl: string
  readonly signal: SharedArrayBuffer
  readonly port: MessagePort
  readonly jobs: readonly ReplayJob[]
}
type ShardResult =
  | { readonly kind: 'done'; readonly tallies: readonly Counts[] }
  | { readonly kind: 'failed'; readonly error: string }

/** Wake the blocked main thread: `1` = result posted, `2` = the shard died first (first write wins). */
const SHARD_BOOT = `data:text/javascript,${encodeURIComponent(`
import { workerData } from 'node:worker_threads'
const flag = new Int32Array(workerData.signal)
const died = () => { if (Atomics.compareExchange(flag, 0, 0, 2) === 0) Atomics.notify(flag, 0) }
process.on('exit', died)
import(workerData.moduleUrl).catch(error => {
  workerData.port.postMessage({ kind: 'failed', error: String(error && error.message || error) })
  died()
})`)}`

function isShardData(value: unknown): value is ShardData {
  return !!value && typeof value === 'object' && (value as { kind?: unknown }).kind === SHARD_KIND
}

/** Worker side: replay this shard's DBs in job order, post their per-DB tallies, then wake the main thread. */
function runShard(data: ShardData): void {
  let result: ShardResult
  try {
    const tallies = data.jobs.map(([path, role]) => {
      const tally = counts()
      replayDatabase(path, role, tally)
      return tally
    })
    result = { kind: 'done', tallies }
  } catch (error) {
    result = { kind: 'failed', error: error instanceof Error ? error.message : String(error) }
  }
  data.port.postMessage(result)
  const flag = new Int32Array(data.signal)
  Atomics.store(flag, 0, 1)
  Atomics.notify(flag, 0)
}

if (!isMainThread && isShardData(workerData)) runShard(workerData)

function executionFor(jobs: number, policy: ReplayExecutionPolicy): ReplayExecution {
  switch (policy) {
    case 'serial':
      return { kind: 'serial', reason: 'caller_requested' }
    case 'parallel':
      break
    default:
      return assertNever(policy)
  }
  const workers = Math.min(availableParallelism(), jobs)
  if (workers < 2) return { kind: 'serial', reason: 'single_worker' }
  if (process.permission && !process.permission.has('worker')) {
    return { kind: 'serial', reason: 'worker_permission_denied' }
  }
  return { kind: 'worker_threads', workers }
}

/**
 * Per-DB tallies in job order. The worker fold is synchronous (the main thread blocks on each shard's
 * `Atomics.wait`) and round-robin sharded; per-DB integer tallies fold associatively, so the report is byte-identical
 * to serial execution.
 */
function replayJobs(jobs: readonly ReplayJob[], execution: ReplayExecution): Counts[] {
  switch (execution.kind) {
    case 'serial':
      return jobs.map(([path, role]) => {
        const tally = counts()
        replayDatabase(path, role, tally)
        return tally
      })
    case 'worker_threads':
      return replayShards(jobs, execution.workers)
    default:
      return assertNever(execution)
  }
}

function replayShards(jobs: readonly ReplayJob[], workers: number): Counts[] {
  const shards = Array.from({ length: workers }, (_, w) => jobs.filter((_, i) => i % workers === w))
  const running = shards.map(shard => {
    const signal = new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT)
    const { port1, port2 } = new MessageChannel()
    const data: ShardData = {
      kind: SHARD_KIND,
      moduleUrl: import.meta.url,
      signal,
      port: port2,
      jobs: shard,
    }
    const worker = new Worker(new URL(SHARD_BOOT), { workerData: data, transferList: [port2] })
    worker.unref()
    return { flag: new Int32Array(signal), port: port1 }
  })
  const results = running.map(({ flag, port }) => {
    Atomics.wait(flag, 0, 0)
    const message = receiveMessageOnPort(port)?.message as ShardResult | undefined
    port.close()
    if (!message) throw new Error('replay shard exited without a result')
    if (message.kind === 'failed') throw new Error(`replay shard failed: ${message.error}`)
    return message.tallies
  })
  return jobs.map((_, i) => results[i % workers]![Math.floor(i / workers)]!)
}

/** Why a replay cannot certify its `0` clean-twin FP claim (each a structural gap, never a guess). */
export type ReplayGap =
  | 'nothing_replayed'
  | 'no_clean_twin_evaluated'
  | 'cohort_without_clean_twin'
  | 'missing_apps'
  | 'ambiguous_pair_roles'
  | 'databases_without_snapshots'
  | 'invalid_snapshots'
  | 'unsupported_snapshots'
  | 'unreplayable_new_run'

/**
 * Closed replay completeness. Historical runs without linkage stay `pre_linkage_corpus` (never relabeled complete); a
 * post-cutover corpus is `complete` only with `unreplayableNewRun === 0` and `cleanTwinSnapshotsEvaluated > 0` in EVERY
 * cohort (c111 W0-B: an aggregate `0/N` never masks a cohort whose clean twin was never re-evaluated); a
 * `pre_kernel_reject` carrying a confirmed verdict is a firewall violation (fail closed, whatever else holds).
 */
export type ReplayCompleteness =
  | { readonly kind: 'complete' }
  | { readonly kind: 'incomplete'; readonly gaps: readonly ReplayGap[] }
  | {
      readonly kind: 'pre_linkage_corpus'
      readonly preLinkageSettlements: number
      readonly gaps: readonly ReplayGap[]
    }
  | {
      readonly kind: 'linkage_firewall_violation'
      readonly violations: number
      readonly gaps: readonly ReplayGap[]
    }

/** One cohort (an app with its clean twin) and its exact clean-twin FP count over its own evaluated twins. */
export interface ReplayCohort {
  readonly cohort: string
  readonly cleanTwinSnapshotsEvaluated: number
  readonly cleanTwinFPs: number
}

function completenessOf(
  totals: Counts,
  cohorts: readonly ReplayCohort[],
  missingApps: readonly string[],
): ReplayCompleteness {
  const gaps: ReplayGap[] = []
  if (totals.replayed === 0) gaps.push('nothing_replayed')
  // A `0` clean-twin FP claim is vacuous unless at least one clean-twin snapshot was re-evaluated...
  if (totals.cleanTwinSnapshotsEvaluated === 0) gaps.push('no_clean_twin_evaluated')
  // ...in every cohort: one cohort's twins never stand in for another's.
  if (cohorts.some(c => c.cleanTwinSnapshotsEvaluated === 0)) gaps.push('cohort_without_clean_twin')
  if (missingApps.length > 0) gaps.push('missing_apps')
  if (totals.ambiguousPairDatabases > 0) gaps.push('ambiguous_pair_roles')
  if (totals.databasesWithoutSnapshots > 0) gaps.push('databases_without_snapshots')
  if (totals.invalidSnapshots > 0) gaps.push('invalid_snapshots')
  if (totals.unsupportedSnapshots > 0) gaps.push('unsupported_snapshots')
  if (totals.unreplayableNewRun > 0) gaps.push('unreplayable_new_run')
  if (totals.linkageFirewallViolations > 0) {
    return {
      kind: 'linkage_firewall_violation',
      violations: totals.linkageFirewallViolations,
      gaps,
    }
  }
  if (totals.preLinkageDatabases > 0) {
    return {
      kind: 'pre_linkage_corpus',
      preLinkageSettlements: totals.unreplayableSettlements,
      gaps,
    }
  }
  return gaps.length > 0 ? { kind: 'incomplete', gaps } : { kind: 'complete' }
}

/** The CLI's exit-code contract (`2` unless complete), derived from the closed completeness ADT only. */
function isIncomplete(completeness: ReplayCompleteness): boolean {
  switch (completeness.kind) {
    case 'complete':
      return false
    case 'incomplete':
    case 'pre_linkage_corpus':
    case 'linkage_firewall_violation':
      return true
    default:
      return assertNever(completeness)
  }
}

export function replayGate2Transcripts(
  runDir: string,
  requestedApps: readonly string[],
  policy: ReplayExecutionPolicy,
) {
  const root = resolve(runDir)
  const requested = new Set(requestedApps)
  const missing = new Set(requested)
  const jobs: ReplayJob[] = []
  const appOf: string[] = []
  for (const path of runDatabases(root)) {
    const { app, label, role } = runIdentity(path, root)
    if (requested.size > 0 && !requested.has(app) && !requested.has(label)) continue
    missing.delete(app)
    missing.delete(label)
    jobs.push([path, role])
    appOf.push(app)
  }
  const execution = executionFor(jobs.length, policy)
  const byApp = new Map<string, Counts>()
  for (const [i, partial] of replayJobs(jobs, execution).entries()) {
    const app = appOf[i]!
    let tally = byApp.get(app)
    if (!tally) byApp.set(app, (tally = counts()))
    for (const key of Object.keys(tally) as (keyof Counts)[]) tally[key] += partial[key]
  }
  const totals = counts()
  const apps = [...byApp.keys()].sort().map(app => ({ app, ...byApp.get(app)! }))
  for (const app of apps) {
    for (const key of Object.keys(totals) as (keyof Counts)[]) totals[key] += app[key]
  }
  const missingApps = [...missing].sort()
  const cohorts: ReplayCohort[] = apps.map(a => ({
    cohort: a.app,
    cleanTwinSnapshotsEvaluated: a.cleanTwinSnapshotsEvaluated,
    cleanTwinFPs: a.cleanTwinFPs,
  }))
  const cohortsWithoutCleanTwin = cohorts
    .filter(c => c.cleanTwinSnapshotsEvaluated === 0)
    .map(c => c.cohort)
  // The KIS tap sees individual kernel evaluations; final settlements replay only through their emit-time linkage.
  const completeness = completenessOf(totals, cohorts, missingApps)
  const incomplete = isIncomplete(completeness)
  return {
    replayUnit: 'kernel_input_snapshot',
    apps,
    totals,
    cohorts,
    cohortsWithoutCleanTwin,
    missingApps,
    completeness,
    incomplete,
    execution,
  } as const
}

/** RPC handlers for run lifecycle, commands, and run-scoped readers (`src/actions.ts` run server functions). */
import type { z } from 'zod'
import type { newRun, runCommand } from '../../../domain.ts'
import { loadRunPersonaKeyring } from '../../boundary/custody/vault.ts'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { requireRedactionKeyring } from '../../core/result/stage-result.ts'
import { inspectModelProfileLoad, modelReady } from '../../runtime/llm/model-settings.ts'
import { deleteRunWithActiveGuard } from '../../store.ts'
import type { Store } from '../../store.ts'
import { intakeError, projectIntakeOf } from '../../orchestration/execution-grants.ts'
import { leastScanBudget } from '../../orchestration/judging-money.ts'
import { requireOwnAddresses } from '../../orchestration/run-own-addresses.ts'
import { recordRunStartedTelemetry } from '../../orchestration/telemetry/telemetry-hooks.ts'
import { isZdrModeEnabled } from '../../redact.ts'
import { readWorkerSession } from '../../worker-session-reader.ts'
import type { ActionContext } from '../action-context.ts'
import { listRunFiles, readRunFileSlice, resolveRunFsDir } from './run-fs-jail.ts'
import type { RunFsRoot } from './run-fs-jail.ts'
import { assertScanWorkerLimits } from './scan-worker.ts'
import { budgetWarning } from '../../../shared/scan-budget.ts'

/**
 * Web-UI scans always need an enabled model profile: `--no-llm` is an internal benchmark/CI path
 * (CLI + harnesses call `Store` directly and never reach these RPC handlers).
 */
const MODEL_REQUIRED_ERROR = 'MODEL_REQUIRED: Configure an AI model provider in Settings before starting a scan.'

/**
 * Whether the command starts or restarts the scan itself. Without a usable model it is refused as a whole: the next wake
 * would end the run as `failed`, which nothing can resume.
 */
const startsScan = (data: z.output<typeof runCommand>): boolean =>
  data.action === 'scope' || data.action === 'resume' || (data.action === 'raise_budget' && data.resume)

/** Whether the command makes a run send requests: the caller then gets a refusal of its addresses as the answer. */
const startsRequests = (data: z.output<typeof runCommand>): boolean =>
  startsScan(data) || data.action === 'retest_finding'

/** Fail closed when no enabled model profile can be used (web RPC only), and say what is wrong with those there are. */
function assertModelReadyForScan(db: Store): void {
  const { profiles, errors } = inspectModelProfileLoad(db)
  if (profiles.length > 0) return
  throw new Error(errors.length > 0 ? `MODEL_REQUIRED: No AI model can be used: ${errors.join(' ')}` : MODEL_REQUIRED_ERROR)
}

/**
 * Create a run and move it straight to scope review, so the operator lands on the project's hosts. A project with a target
 * outside the local labs, or without readable source, is refused before a run exists. After that the run exists either way:
 * `reviewError` says why it still waits for discovery consent, which an operator can give by hand.
 */
export function createRunInReview(
  db: Store,
  data: Omit<z.infer<typeof newRun>, 'allowWebSearch'> & { allowWebSearch?: boolean },
): ReturnType<Store['createRun']> & { reviewError: string | null } {
  const projectId = unwrapOrThrow(projectIntakeOf(db, data.projectId), intakeError)
  const created = db.createRun({ ...data, projectId })
  try {
    const run = db.run(created.id)
    if (run.phase === 'consent' && run.status === 'waiting') {
      db.command({
        requestId: globalThis.crypto.randomUUID(),
        runId: created.id,
        action: 'discover',
        consent: true,
      })
    }
    return { ...created, reviewError: null }
  } catch (failure) {
    // A failed query names its SQL; what stopped it is the cause.
    const reason = failure instanceof Error && failure.cause instanceof Error ? failure.cause : failure
    return { ...created, reviewError: reason instanceof Error ? reason.message : String(reason) }
  }
}

async function createRun({ store }: ActionContext, data: z.output<typeof newRun>) {
  const db = store()
  assertModelReadyForScan(db)
  await assertScanWorkerLimits()
  const created = createRunInReview(db, data)
  recordRunStartedTelemetry(db)
  // Nothing is spent yet. The run is there whatever this says: `kovo scan` passes it on.
  const { budgetUsd, projectId } = db.run(created.id)
  return { ...created, budgetWarning: budgetWarning(budgetUsd, leastScanBudget(db, projectId)) }
}

function removeRun({ store, execution }: ActionContext, data: { runId: string; stopActive?: boolean }) {
  const exec = execution()
  return deleteRunWithActiveGuard(store(), exec, exec.labRunner, data)
}

async function commandRun({ store, execution }: ActionContext, data: z.output<typeof runCommand>) {
  const db = store()
  // `pause` / `stop` / `approve_tier3` / … stay available so a run can always be wound down.
  if (startsScan(data)) {
    assertModelReadyForScan(db)
    await assertScanWorkerLimits()
  }
  const asksModel = data.action === 'message' || data.action === 'inject_hint'
  const command = () => db.command(data, !asksModel || modelReady(db))
  // First no more requests, then the disk: a stop holds before the stored answers are forced.
  const isStop = data.action === 'stop'
  const result = isStop ? db.lostAnswers.endBeforeForcing(data.runId, command) : command()
  const exec = execution()
  exec.wake()
  if (isStop) await db.lostAnswers.settleEnd(data.runId)
  if (startsRequests(data)) await requireOwnAddresses(exec, data.runId, new AbortController().signal)
  return result
}

function readArtifact({ store }: ActionContext, data: { runId: string; artifactId: string }) {
  return store().artifact(data.runId, data.artifactId)
}

function readExchange({ store }: ActionContext, data: { runId: string; exchangeId: string }) {
  return store().getExchange(data.runId, data.exchangeId)
}

function searchRunExchanges(
  { store }: ActionContext,
  data: { runId: string; query: string; origin?: string; limit?: number },
) {
  const db = store()
  const run = db.run(data.runId)
  const approvedOrigins = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))
  return db.searchExchanges(data.runId, data.query, {
    approvedOrigins,
    ...(data.origin !== undefined ? { origin: data.origin } : {}),
    ...(data.limit !== undefined ? { limit: data.limit } : {}),
  })
}

function readRunWorkerSession({ store }: ActionContext, data: { runId: string; workerId: string }) {
  return readWorkerSession(store(), data.runId, data.workerId)
}

interface RunFsRequest {
  projectId: string
  runId: string
  root: RunFsRoot
  path: string
  offset?: number
}

/**
 * Ownership + scrub scope for run-file reads: the run must exist AND belong to `projectId` (another project's run is
 * never readable through a guessed run id); the jailed root is keyed by the verified run's own id.
 */
function runFsScope(db: Store, data: RunFsRequest) {
  const run = db.run(data.runId)
  if (run.projectId !== data.projectId) throw new Error('RUN_FS_FORBIDDEN: run does not belong to this project.')
  return {
    dir: resolveRunFsDir(db.directory, data.root, run.id),
    secrets: requireRedactionKeyring([loadRunPersonaKeyring(db, run)], 'run files'),
    zdr: isZdrModeEnabled(),
  }
}

function listRunFilesRpc({ store }: ActionContext, data: RunFsRequest & { limit?: number }) {
  const { dir, secrets, zdr } = runFsScope(store(), data)
  return listRunFiles(dir, data.path, {
    secrets,
    zdr,
    ...(data.offset !== undefined ? { offset: data.offset } : {}),
    ...(data.limit !== undefined ? { limit: data.limit } : {}),
  })
}

function readRunFileSliceRpc({ store }: ActionContext, data: RunFsRequest & { limitBytes?: number }) {
  const { dir, secrets, zdr } = runFsScope(store(), data)
  return readRunFileSlice(dir, data.path, {
    secrets,
    zdr,
    ...(data.offset !== undefined ? { offset: data.offset } : {}),
    ...(data.limitBytes !== undefined ? { limitBytes: data.limitBytes } : {}),
  })
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const runsRpc = Object.freeze({
  createRun,
  removeRun,
  commandRun,
  readArtifact,
  readExchange,
  searchRunExchanges,
  readRunWorkerSession,
  listRunFiles: listRunFilesRpc,
  readRunFileSlice: readRunFileSliceRpc,
})

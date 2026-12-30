/** RPC handlers for run lifecycle, commands, and run-scoped readers (`src/actions.ts` run server functions). */
import type { z } from 'zod'
import type { newRun, runCommand } from '../../../domain.ts'
import { loadRunPersonaKeyring } from '../../boundary/custody/vault.ts'
import { requireRedactionKeyring } from '../../core/result/stage-result.ts'
import { runDiscoverySubdomainsForRun } from '../../discovery/surface/subdomain-discovery.ts'
import type { RunDiscoverySubdomainsResult } from '../../discovery/surface/subdomain-discovery.ts'
import { modelReady } from '../../runtime/llm/model-settings.ts'
import { deleteRunWithActiveGuard } from '../../store.ts'
import type { Store } from '../../store.ts'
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

export const SUBDOMAIN_DISCOVERY_TIMEOUT_MS = 30_000

/**
 * Web-UI scans always need an enabled model profile: `--no-llm` is an internal benchmark/CI path
 * (CLI + harnesses call `Store` directly and never reach these RPC handlers).
 */
const MODEL_REQUIRED_ERROR = 'MODEL_REQUIRED: Configure an AI model provider in Settings before starting a scan.'

/** Run commands that start or restart scanning work and therefore fail closed without a model. */
type RunCommandAction = z.output<typeof runCommand>['action']
const MODEL_GATED_ACTIONS: Partial<Record<RunCommandAction, true>> = { scope: true, resume: true }

/** Whether the command makes a run send requests: the caller then gets a refusal of its addresses as the answer. */
const startsRequests = (data: z.output<typeof runCommand>): boolean =>
  data.action === 'scope' || data.action === 'resume' || data.action === 'retest_finding' ||
  (data.action === 'raise_budget' && Boolean(data.resume))

/** Fail closed when no enabled model profile is configured (web RPC only). */
function assertModelReadyForScan(db: Store): void {
  if (!modelReady(db)) throw new Error(MODEL_REQUIRED_ERROR)
}

/**
 * Emit `discovery.subdomains_started` and execute subdomain discovery asynchronously in the
 * background so navigation returns immediately. Always guarantees a matching
 * `discovery.subdomains_discovered` event on completion, skip, or error.
 */
export function launchSubdomainDiscoveryInBackground(
  db: Store,
  runId: string,
  runDiscovery: (signal?: AbortSignal) => Promise<RunDiscoverySubdomainsResult>,
  timeoutMs = SUBDOMAIN_DISCOVERY_TIMEOUT_MS,
  options: { signal?: AbortSignal } = {},
): Promise<void> {
  const signal = options.signal
  if (signal?.aborted) return Promise.resolve()
  let startedEventId = 0
  try {
    db.event(
      runId,
      'discovery.subdomains_started',
      'Discovering subdomains in the background (CT logs + DNS)…',
      { timeoutMs },
    )
    const recent = db.eventsAfter(runId, 0, 1000)
    startedEventId = recent.at(-1)?.id ?? 0
  } catch {
    // Store may be unavailable; still return a resolved promise so callers never reject.
    return Promise.resolve()
  }

  return Promise.resolve()
    .then(() => runDiscovery(signal))
    .then(result => {
      if (signal?.aborted) return
      try {
        db.run(runId)
        const after = db.eventsAfter(runId, startedEventId, 100)
        if (!after.some(ev => ev.kind === 'discovery.subdomains_discovered')) {
          db.event(
            runId,
            'discovery.subdomains_discovered',
            result.skipped
              ? `Subdomain discovery skipped (${result.reason ?? 'ineligible'}).`
              : `Subdomain discovery finished (${result.addedOrigins.length} newly added).`,
            {
              skipped: result.skipped,
              reason: result.reason ?? null,
              discoveredCount: result.discovery.discovered.length,
              addedCount: result.addedOrigins.length,
              thirdPartyCount: result.thirdPartyOrigins.length,
              addedOrigins: result.addedOrigins,
              thirdPartyOrigins: result.thirdPartyOrigins,
              warnings: result.discovery.warnings,
            },
          )
        }
      } catch {
        // Store may have closed or run may have been deleted before background discovery settled.
      }
    })
    .catch(err => {
      if (signal?.aborted) return
      try {
        db.run(runId)
        db.event(
          runId,
          'discovery.subdomains_discovered',
          `Subdomain discovery finished with warning: ${err instanceof Error ? err.message : String(err)}`,
          {
            error: err instanceof Error ? err.message : String(err),
            discoveredCount: 0,
            addedCount: 0,
            thirdPartyCount: 0,
            addedOrigins: [],
            thirdPartyOrigins: [],
          },
        )
      } catch {
        // Store may have closed or run may have been deleted before background discovery rejected.
      }
    })
}

/** Core of `createRun`: instant navigation + non-blocking async subdomain discovery. */
export function createRunWithAsyncDiscovery(
  db: Store,
  data: Omit<z.infer<typeof newRun>, 'allowWebSearch'> & { allowWebSearch?: boolean },
  options: {
    discover: typeof runDiscoverySubdomainsForRun
    timeoutMs?: number
    /**
     * Production (`createRun`): run discovery under Execution's supervised per-run background-task
     * registry, which passes an abort signal through to `discover`. Omitted, discovery launches directly.
     */
    supervise?: (runId: string, task: (signal: AbortSignal) => Promise<void>) => Promise<void>
  },
): { created: ReturnType<Store['createRun']>; discoveryPromise: Promise<void> | null } {
  const created = db.createRun(data)
  let discoveryPromise: Promise<void> | null = null
  try {
    const run = db.run(created.id)
    if (run.phase === 'consent' && run.status === 'waiting') {
      db.command({
        requestId: globalThis.crypto.randomUUID(),
        runId: created.id,
        action: 'discover',
        consent: true,
      })
      const timeoutMs = options.timeoutMs ?? SUBDOMAIN_DISCOVERY_TIMEOUT_MS
      discoveryPromise = options.supervise
        ? options.supervise(created.id, signal => launchSubdomainDiscoveryInBackground(
            db,
            created.id,
            sig => options.discover(db, created.id, {
              timeoutMs,
              ...(sig ? { signal: sig } : {}),
            }),
            timeoutMs,
            { signal },
          ))
        : launchSubdomainDiscoveryInBackground(
            db,
            created.id,
            () => options.discover(db, created.id, { timeoutMs }),
            timeoutMs,
          )
    }
  } catch {
    // Auto-discovery must never fail run creation; the run still exists and can be reviewed/discovered.
  }
  return { created, discoveryPromise }
}

async function createRun({ store, execution }: ActionContext, data: z.output<typeof newRun>) {
  const db = store()
  assertModelReadyForScan(db)
  await assertScanWorkerLimits()
  const { created } = createRunWithAsyncDiscovery(db, data, {
    discover: runDiscoverySubdomainsForRun,
    supervise: (runId, task) => execution().runSupervisedBackgroundTask(runId, 'subdomain-discovery', task),
  })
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
  if (Object.hasOwn(MODEL_GATED_ACTIONS, data.action)) {
    assertModelReadyForScan(db)
    await assertScanWorkerLimits()
  }
  const shouldDiscoverSubdomains = data.action === 'discover' && data.consent && (() => {
    try {
      return db.run(data.runId).phase === 'consent'
    } catch {
      return false
    }
  })()
  const result = db.command(data, data.action !== 'message' || modelReady(db))
  if (shouldDiscoverSubdomains) {
    void execution().runSupervisedBackgroundTask(
      data.runId,
      'subdomain-discovery',
      signal => launchSubdomainDiscoveryInBackground(
        db,
        data.runId,
        sig => runDiscoverySubdomainsForRun(db, data.runId, {
          timeoutMs: SUBDOMAIN_DISCOVERY_TIMEOUT_MS,
          ...(sig ? { signal: sig } : {}),
        }),
        SUBDOMAIN_DISCOVERY_TIMEOUT_MS,
        { signal },
      ),
    )
  }
  const exec = execution()
  exec.wake()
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
    origin: data.origin,
    limit: data.limit,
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
  return listRunFiles(dir, data.path, { secrets, zdr, offset: data.offset, limit: data.limit })
}

function readRunFileSliceRpc({ store }: ActionContext, data: RunFsRequest & { limitBytes?: number }) {
  const { dir, secrets, zdr } = runFsScope(store(), data)
  return readRunFileSlice(dir, data.path, { secrets, zdr, offset: data.offset, limitBytes: data.limitBytes })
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

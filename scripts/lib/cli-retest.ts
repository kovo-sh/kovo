/**
 * `kovo retest --artifact <path> --origin <url> [--personas <bundle>] [--finding-id <id>] [--local-lab] [--json]`:
 * a `$0` (zero LLM calls) CI gate re-executing one persisted Tier-1 proof artifact (`PersistedProveArtifact`) against a
 * (patched) target through the ONE Verify-Fix retest path (`retestReplaySpec` -> `retestPersistedProveArtifact` ->
 * `retestProveScript`): fresh host mints every round, a real `RequestBroker`, and the untouched confirmation kernel.
 *
 * The CLI only adapts custody: the artifact is rebased onto `--origin` and staged in a throwaway `Store` (the retest's
 * one artifact source), and `--personas` (a 0600 persona bundle) is registered through the vault so the grant's
 * personas resolve exactly as a scan run's do. Exit codes are deterministic and fail closed: `0` = fixed (the kernel
 * refuted the proof over a target that answered), `1` = reproduced, `2` = inconclusive or any setup / transport error.
 */
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, extname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  defaultBudgetRequests,
  defaultBudgetUsd,
  defaultMaxRpsPerOrigin,
  defaultWorkerConcurrency,
  defaultWorkerMaxTurns,
} from '../../src/domain.ts'
import {
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../../src/server/boundary/transport/broker.ts'
import { sealRunEgress } from '../../src/server/orchestration/run-egress-seal.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../../src/server/orchestration/run-fork-prewarm.ts'
import type { LabRunAttachScope } from '../../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { WorkerBackend } from '../../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../../src/server/store.ts'
import {
  ProveArtifactValidationError,
  proveArtifactStorageRow,
  validatePersistedProveArtifact,
} from '../../src/server/verify/coding-prove/prove-artifact.ts'
import {
  retestReplaySpec,
  type RetestVerdict,
} from '../../src/server/verify/replay/replay-verifier.ts'
import { validateOriginForCli } from './cli-args.ts'
import { cliPersonaCreateInput, loadPersonaSpecs } from './cli-persona-file.ts'

/** CI exit code per retest verdict: only a kernel refutation over an answering target is `0`. */
const RETEST_EXIT_CODES = { fixed: 0, reproduced: 1, inconclusive: 2 } as const satisfies Record<
  RetestVerdict,
  number
>
export type RetestExitCode = (typeof RETEST_EXIT_CODES)[RetestVerdict]

interface RetestSummary {
  readonly findingId: string | null
  readonly oracle: string | null
  readonly status: RetestVerdict
  readonly reasonCode: string
  readonly exchangeCount: number
}

interface RetestCliOptions {
  readonly artifactPath: string
  readonly origin: string
  readonly personasPath: string | null
  readonly findingId: string
  readonly localLab: boolean
}

const USAGE =
  'Usage: kovo retest --artifact <path> --origin <url> [--personas <bundle.json>] [--finding-id <id>] [--local-lab] [--json]'

/** A replay retest never execs a sandbox worker: the Docker exec boundary fails loudly if anything reaches it. */
const NO_EXEC_BACKEND: WorkerBackend = {
  supportsVerifyScript: false,
  run: () => Promise.reject(new Error('kovo retest never reaches the worker exec boundary')),
  openSession: () => Promise.reject(new Error('kovo retest never opens a worker session')),
  // It creates no container and stages no snapshot, so lifecycle calls have nothing to release.
  reclaimInactive: () => Promise.resolve(),
  evictRunWarmPool: () => Promise.resolve(),
  closeWarmPool: () => Promise.resolve(),
}

/** The retest process boots, attaches and forks no lab: its run is statically bound to none. */
const CLI_RETEST_FORK_SCOPE: LabRunAttachScope = { kind: 'no_lab' }

class RetestSetupError extends Error {
  readonly reasonCode: string
  constructor(reasonCode: string, message: string) {
    super(message)
    this.name = 'RetestSetupError'
    this.reasonCode = reasonCode
  }
}

function parseRetestArgs(argv: readonly string[]): RetestCliOptions & { readonly json: boolean } {
  const { values, positionals } = parseArgs({
    args: [...argv],
    strict: true,
    allowPositionals: true,
    options: {
      artifact: { type: 'string' },
      origin: { type: 'string' },
      personas: { type: 'string' },
      'finding-id': { type: 'string' },
      'local-lab': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
  })
  if (positionals.length > 0)
    throw new RetestSetupError('cli_usage', `unexpected argument ${positionals[0]}. ${USAGE}`)
  if (!values.artifact || !values.origin) throw new RetestSetupError('cli_usage', USAGE)
  const artifactPath = resolve(values.artifact)
  const localLab = values['local-lab'] === true
  return {
    artifactPath,
    origin: validateOriginForCli(values.origin, localLab),
    personasPath: values.personas ? resolve(values.personas) : null,
    findingId: values['finding-id'] ?? basename(artifactPath, extname(artifactPath)),
    localLab,
    json: values.json === true,
  }
}

/** The artifact file rebased onto the retest origin and validated (fail closed with the validator's reason code). */
function loadRebasedArtifact(path: string, origin: string) {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    throw new RetestSetupError('prove_artifact_unreadable', `artifact ${path}: ${why}`)
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new RetestSetupError(
      'prove_artifact_field_invalid',
      `artifact ${path} is not a JSON object`,
    )
  }
  try {
    return validatePersistedProveArtifact({ ...raw, targetOrigin: origin })
  } catch (err) {
    if (err instanceof ProveArtifactValidationError)
      throw new RetestSetupError(err.reasonCode, err.message)
    throw err
  }
}

/** Stage the artifact + personas in a throwaway store and settle one retest through the shared replay path. */
async function retestInScratchStore(
  opts: RetestCliOptions,
  signal: AbortSignal,
): Promise<RetestSummary> {
  const artifact = loadRebasedArtifact(opts.artifactPath, opts.origin)
  const parsedPersonas = opts.personasPath
    ? loadPersonaSpecs(`@${opts.personasPath}`, [opts.origin], opts.localLab)
    : []
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-retest-'))
  const storage = new Store(join(scratch, 'data'), { autoRecover: false })
  try {
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: `CLI Retest (${opts.findingId})`,
      seeds: [opts.origin],
      environment: opts.localLab ? 'local-lab' : 'public',
    })
    const personaIds = parsedPersonas.map(
      p =>
        createProjectPersona(
          storage,
          cliPersonaCreateInput(p, projectId),
          p.headers,
          p.routingHeaders,
          p.plantedRows,
        ).id,
    )
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: `Zero-LLM retest of persisted proof ${opts.findingId} against ${opts.origin}`,
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: personaIds,
      // The retest makes zero LLM calls and runs no workers: the run row only anchors the artifact + persona custody.
      budgetUsd: defaultBudgetUsd,
      budgetRequests: defaultBudgetRequests,
      maxRpsPerOrigin: defaultMaxRpsPerOrigin,
      workerConcurrency: defaultWorkerConcurrency,
      workerMaxTurns: defaultWorkerMaxTurns,
    })
    storage.findingsRepo.recordProveArtifact(
      runId,
      opts.findingId,
      proveArtifactStorageRow(artifact),
    )
    const personas = resolveRunPersonas(storage, projectId, personaIds)
    const grant: Grant = {
      origin: opts.origin,
      tier: 2,
      allowLocalLab: opts.localLab,
      personas,
      secrets: personaSecrets(personas),
      canRead: o => o === opts.origin,
      audit: (outcome, o) => {
        if (outcome === 'denied') console.error(`[kovo] retest: broker denied ${o}`)
      },
    }
    const broker = new RequestBroker()
    // One retest is all this process sends: no other round shares its personas. This process opens the run bound to no
    // lab (no runner, no fork source), even for a loopback `--local-lab` origin, so the run's standing `S_0` fact is
    // `run_has_no_lab`: an attach scope would read a fork universe that can never settle and refuse every WS message.
    sealRunEgress(broker, runId, {
      authority: 'grant',
      ...{ approvedOrigins: [opts.origin], personas: new Map() },
      forkUniverse: () =>
        runForkUniverseBinding(null, runId, CLI_RETEST_FORK_SCOPE, labForkDbSnapshots),
    })
    const retest = await retestReplaySpec({
      spec: null,
      broker,
      backend: NO_EXEC_BACKEND,
      grant,
      signal,
      storage,
      runId,
      findingId: opts.findingId,
    })
    return {
      findingId: opts.findingId,
      oracle: artifact.oracle,
      status: retest.verdict,
      reasonCode: retest.replay.outcome.reason ?? retest.replay.outcome.observed,
      exchangeCount: retest.replay.exchanges.length,
    }
  } finally {
    storage.close()
    rmSync(scratch, { recursive: true, force: true })
  }
}

function report(summary: RetestSummary, json: boolean): RetestExitCode {
  if (json) console.log(JSON.stringify(summary))
  else {
    console.log(
      `[kovo] retest ${summary.findingId ?? '(unknown)'} (${summary.oracle ?? 'unknown oracle'}): ${summary.status}` +
        ` — ${summary.reasonCode} (${summary.exchangeCount} exchanges)`,
    )
  }
  return RETEST_EXIT_CODES[summary.status]
}

/** `kovo retest ...`: SIGINT / SIGTERM abort the in-flight retest (settles `inconclusive`, exit 2). */
export async function runRetestCli(argv: readonly string[]): Promise<RetestExitCode> {
  const json = argv.includes('--json')
  const operator = new AbortController()
  const abort = () => operator.abort(new Error('kovo retest interrupted by the operator'))
  process.once('SIGINT', abort)
  process.once('SIGTERM', abort)
  let opts: RetestCliOptions | null = null
  try {
    opts = parseRetestArgs(argv)
    return report(await retestInScratchStore(opts, operator.signal), json)
  } catch (err) {
    const reasonCode = err instanceof RetestSetupError ? err.reasonCode : 'retest_setup_error'
    console.error(`[kovo] retest: ${err instanceof Error ? err.message : String(err)}`)
    const summary = { findingId: opts?.findingId ?? null, oracle: null, exchangeCount: 0 }
    return report({ ...summary, status: 'inconclusive', reasonCode }, json)
  } finally {
    process.off('SIGINT', abort)
    process.off('SIGTERM', abort)
  }
}

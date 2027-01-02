/**
 * `kovo retest --artifact <path> --origin <url> --repo <path> [--personas <bundle>] [--finding-id <id>] [--yes] [--json]`:
 * a `$0` (zero LLM calls) CI gate re-executing one persisted Tier-1 proof artifact (`PersistedProveArtifact`) against a
 * (patched) target through the ONE Verify-Fix retest path (`retestPersistedProveArtifact` -> `retestProveScript`): fresh
 * host mints every round, a real `RequestBroker`, and the untouched confirmation kernel.
 *
 * Like a scan, it asks only an app on this computer or in a local lab, and only with the readable source of that app
 * (`--repo`, copied read-only into the throwaway store). Without either it ends as `2` before any request.
 *
 * The CLI only adapts custody: the artifact is rebased onto `--origin` and staged in a throwaway `Store` (the retest's
 * one artifact source), and `--personas` (a 0600 persona bundle) is registered through the vault so the grant's
 * personas resolve exactly as a scan run's do. Exit codes are deterministic and fail closed: `0` = fixed (the kernel
 * refuted the proof over a target that answered), `1` = reproduced, `2` = inconclusive or any setup / transport error.
 *
 * A proof may change what the app stores (a `DELETE`, an upload). At an address of this computer the retest repeats that by
 * itself; at a name that has to be looked up (`http://app:3000`), only with `--yes`, and without it the retest ends as `2`,
 * never with a verdict.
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
import { classifyHostLiteral } from '../../src/server/boundary/egress/gateway-address.ts'
import { RequestBroker, type Grant } from '../../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../../src/server/boundary/transport/request-admission.ts'
import { runSourceOf, type IntakeRefusal } from '../../src/server/orchestration/execution-grants.ts'
import { unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import { sealRunEgress } from '../../src/server/orchestration/run-egress-seal.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../../src/server/orchestration/run-fork-prewarm.ts'
import type { LabRunAttachScope } from '../../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { projectReposDir } from '../../src/server/remediation/github-repo-sync-api.ts'
import { Store } from '../../src/server/store.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import {
  checkPersistedProveArtifactVersion,
  proveArtifactStorageRow,
  type ArtifactVersionCheck,
} from '../../src/server/verify/coding-prove/prove-artifact.ts'
import { retestPersistedProveArtifact } from '../../src/server/verify/replay/replay-prove-retest.ts'
import type { RetestVerdict } from '../../src/server/verify/replay/replay-verifier.ts'
import { validateOriginForCli } from './cli-args.ts'
import { cliPersonaCreateInput, loadPersonaSpecs } from './cli-persona-file.ts'
import { mountLocalReposReadOnlyCopy } from './cli-repo-mount.ts'
import { stateChangeKindOf, stateChangesWrittenIn } from './cli-retest-state-changes.ts'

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
  /** The source checkout of the app at `origin`. */
  readonly repoPath: string
  /** Whether this retest may send state-changing requests to `origin`: at an address of this computer, or with `--yes`. */
  readonly mayChangeState: boolean
}

const USAGE =
  'Usage: kovo retest --artifact <path> --origin <url> --repo <path> [--personas <bundle.json>] [--finding-id <id>] [--yes] [--json]\n' +
  '  --repo Source code of the app at --origin (required; copied, never changed).\n' +
  '  --yes  Let the proof repeat requests that change data in the app at --origin, such as deletes and uploads. It counts for\n' +
  '         this run only. Without it, a proof that needs them ends as inconclusive (exit code 2). An address of this\n' +
  '         computer, such as http://localhost:3000, does not need it.'

/** The proof needs a state-changing request, and nobody has allowed it. */
const NEEDS_YES = 'retest_needs_yes'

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

/**
 * Whether `origin` is this computer by its address or name alone. A name that has to be looked up is not, nor is a private
 * address: a team's shared server may be there.
 */
const isThisComputer = (origin: string): boolean =>
  classifyHostLiteral(new URL(origin).hostname) === 'loopback'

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
      repo: { type: 'string' },
      yes: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
  })
  if (positionals.length > 0)
    throw new RetestSetupError('cli_usage', `unexpected argument ${positionals[0]}. ${USAGE}`)
  if (!values.artifact || !values.origin) throw new RetestSetupError('cli_usage', USAGE)
  if (!values.repo)
    throw new RetestSetupError(
      'source_missing',
      `A retest needs the source code of the app: pass --repo <path>. ${USAGE}`,
    )
  const artifactPath = resolve(values.artifact)
  const origin = validateOriginForCli(values.origin, true)
  return {
    artifactPath,
    origin,
    personasPath: values.personas ? resolve(values.personas) : null,
    findingId: values['finding-id'] ?? basename(artifactPath, extname(artifactPath)),
    repoPath: resolve(values.repo),
    mayChangeState: values.yes === true || isThisComputer(origin),
    json: values.json === true,
  }
}

/**
 * The artifact file rebased onto the retest origin: validated, or retired (a script version this CLI no longer replays).
 * A malformed one fails closed with the validator's reason code.
 */
function loadRebasedArtifact(
  path: string,
  origin: string,
): Exclude<ArtifactVersionCheck, { readonly kind: 'invalid' }> {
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
  const checked = checkPersistedProveArtifactVersion({ ...raw, targetOrigin: origin })
  switch (checked.kind) {
    case 'current':
    case 'retired_v1':
      return checked
    case 'invalid':
      throw new RetestSetupError(checked.reasonCode, checked.message)
    default:
      return assertNever(checked, 'ArtifactVersionCheck')
  }
}

/**
 * Copies the app's source into the project of the throwaway store; a source that is missing, empty or unreadable ends the
 * retest. A fault of the store itself is thrown as it is.
 */
function mountSource(storage: Store, projectId: string, repoPath: string): string {
  const refuse = (code: IntakeRefusal['code'], why: string) =>
    new RetestSetupError(code, `--repo ${repoPath}: ${why}`)
  const reposDir = projectReposDir(storage.directory, projectId)
  unwrapOrThrow(mountLocalReposReadOnlyCopy([repoPath], reposDir), ({ message }) =>
    refuse('source_unreadable', message),
  )
  unwrapOrThrow(runSourceOf(storage, projectId), ({ code, message }) => refuse(code, message))
  return reposDir
}

/** Says on stderr which requests need the user's word. */
function askForYes(kinds: Iterable<string>, origin: string, sent: string): void {
  console.error(
    `[kovo] retest: this proof sends requests to ${origin} that can change or delete data there: ` +
      `${[...kinds].join(', ')}. ${sent} To allow them for this run, add --yes.`,
  )
}

/** Stage the artifact + personas in a throwaway store and settle one retest through the shared replay path. */
async function retestInScratchStore(
  opts: RetestCliOptions,
  signal: AbortSignal,
): Promise<RetestSummary> {
  const loaded = loadRebasedArtifact(opts.artifactPath, opts.origin)
  if (loaded.kind === 'retired_v1') {
    return {
      findingId: opts.findingId,
      oracle: null,
      status: 'inconclusive',
      reasonCode: loaded.reason,
      exchangeCount: 0,
    }
  }
  const { artifact } = loaded
  // A redacted artifact is never replayed: allowing its requests would change nothing.
  const written =
    opts.mayChangeState || artifact.replay !== 'sealed'
      ? []
      : stateChangesWrittenIn(artifact.scriptSource)
  if (written.length > 0) {
    askForYes(written, opts.origin, 'Nothing was sent.')
    return {
      ...{ findingId: opts.findingId, oracle: artifact.oracle, status: 'inconclusive' },
      ...{ reasonCode: NEEDS_YES, exchangeCount: 0 },
    }
  }
  const parsedPersonas = opts.personasPath
    ? loadPersonaSpecs(`@${opts.personasPath}`, [opts.origin], true)
    : []
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-retest-'))
  const storage = new Store(join(scratch, 'data'), { autoRecover: false })
  try {
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: `CLI Retest (${opts.findingId})`,
      seeds: [opts.origin],
    })
    const reposDir = mountSource(storage, projectId, opts.repoPath)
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
    const heldBack = new Set<string>()
    const grant: Grant = {
      origin: opts.origin,
      // The tier in which the broker asks `isStateChangeApproved`; the rate stays the usual one, not the tier's own.
      tier: 3,
      maxRpsPerOrigin: defaultMaxRpsPerOrigin,
      isStateChangeApproved: (origin, method, pathAndQuery, context) => {
        if (opts.mayChangeState) return STATE_CHANGE_APPROVED
        const isUpload = context?.hasMultipart === true
        heldBack.add(stateChangeKindOf(context?.effectiveMethod ?? method, isUpload))
        return {
          ...{ kind: 'denied', reason: 'tier3_approval_required' },
          message: `${method} ${origin}${pathAndQuery} can change data there, and this retest runs without --yes.`,
        }
      },
      allowLocalLab: true,
      personas,
      secrets: personaSecrets(personas),
      canRead: o => o === opts.origin,
      audit: (outcome, o) => {
        if (outcome === 'denied') console.error(`[kovo] retest: broker denied ${o}`)
      },
    }
    const broker = new RequestBroker()
    // One retest is all this process sends: no other round shares its personas. This process opens the run bound to no
    // lab (no runner, no fork source), even for a loopback origin, so the run's standing `S_0` fact is
    // `run_has_no_lab`: an attach scope would read a fork universe that can never settle and refuse every WS message.
    sealRunEgress(broker, runId, {
      authority: 'grant',
      ...{ approvedOrigins: [opts.origin], personas: new Map() },
      forkUniverse: () =>
        runForkUniverseBinding(null, runId, CLI_RETEST_FORK_SCOPE, labForkDbSnapshots),
    })
    const retest = await retestPersistedProveArtifact({
      ...{ spec: null, broker, grant, signal, storage, runId, reposDir },
      findingId: opts.findingId,
    })
    if (retest === null)
      throw new RetestSetupError(
        'prove_artifact_missing',
        'the staged proof artifact was not found',
      )
    const summary = {
      ...{ findingId: opts.findingId, oracle: artifact.oracle },
      exchangeCount: retest.replay.exchanges.length,
    }
    // The script may go on after a refused request, so whatever it settled says nothing about the app.
    if (heldBack.size > 0) {
      askForYes(heldBack, opts.origin, 'They were not sent.')
      return { ...summary, status: 'inconclusive', reasonCode: NEEDS_YES }
    }
    return {
      ...summary,
      status: retest.verdict,
      reasonCode: retest.replay.outcome.reason ?? retest.replay.outcome.observed,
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

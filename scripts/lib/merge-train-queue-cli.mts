/**
 * The merge-train queue command line (`cli`). It is started as `node scripts/lib/merge-train-queue.mjs <command>`
 * (usage in that file's header); this module only runs a command when that entry point calls it.
 */
import { join, resolve } from 'node:path'
import * as docsLane from './merge-batch-docs-lane.mts'
import { DEFAULT_LANDING } from './merge-batch-ticket-landing.mts'
import * as size from './merge-train-batch-size.mts'
import * as drumLane from './merge-train-drum.mts'
import { runEnqueueKernelLane } from './merge-train-enqueue-kernel-lane.mts'
import { enqueueRefusalOf } from './merge-train-enqueue-refusal.mts'
import { branchLaneFacts, gitOut, mainHead, trainPush } from './merge-train-git-facts.mts'
import {
  MAIN_MOVED_REARM,
  rearmRefusal,
  repoRefusalIo,
  sameHeadRefusal,
} from './merge-train-head-refusal.mts'
import { routeTrainCli } from './merge-train-host.mts'
import { liveJobLines } from './merge-train-dispatch-owners.mts'
import * as op from './merge-train-operator.mts'
import { jobStartFor } from './merge-train-operator-drop.mts'
import * as lane from './merge-train-priority.mts'
import {
  dropBranch,
  enqueueBranch,
  log,
  queuePath,
  queueStateDir,
  readQueue,
  setHold,
  whileEnqueueAtWork,
  withQueue,
} from './merge-train-queue-store.mts'
import { diagnoseCiRun, redLockFields } from './merge-train-red-lock.mts'
import { recordRepairEnqueueRefusal, repairBindingFor } from './merge-train-repair-binding.mts'
import { markLandedIn } from './merge-train-settlement.mts'
import { preEnqueueCheckCli } from './pre-enqueue-check.mts'
import { preEnqueueAskedAt, preEnqueueStanding } from './pre-enqueue-deferral.mts'
import { runPublicPushEntry } from './public-push-entry.mts'

/** CLI verbs that read / write the queue: run only on the merge-train host (merge-train-host.mts routeTrainCli). */
const TRAIN_HOST_COMMANDS: ReadonlySet<string | undefined> = new Set([
  'enqueue',
  'status',
  'batch-band',
  'force-land',
  ...op.OPERATOR_COMMANDS,
])

async function consumeCycle(
  base: string | undefined,
  push: boolean | undefined,
  remoteGate: string | undefined,
): Promise<unknown> {
  const { runQueuedBatch } = (await import(
    new URL('../merge-batch.mjs', import.meta.url).href
  )) as {
    runQueuedBatch(o: object, deps: object): Promise<unknown>
  }
  // R3-05 runs through merge-batch's single defaultKernelReview (fresh child + widened manifest); never inject
  // a train-only reviewer here (tests/merge-batch-kernel-lane-unmanifested-file.test.ts guards the drift).
  return runQueuedBatch({ base, push, remoteGate }, {})
}

/** Parsed argv: the positionals (`_`), the known switches, and each `--name value` under its own name. */
interface CliArgs {
  _: string[]
  readonly by?: string
  preflightVerified?: boolean
  skipPreflightReview?: boolean
  /** `--push` / `--no-push`; absent = told neither (merge-batch-ticket-landing.mts `resolveBatchPush`). */
  push?: boolean
  skipCheck?: boolean
  clear?: boolean
  readonly branch?: string
  readonly sha?: string
  readonly stream?: string
  readonly repo?: string
  readonly base?: string
  readonly run?: string
  readonly gh?: string
  readonly reason?: string
  readonly priority?: string
  readonly drum?: string
  readonly min?: string
  readonly max?: string
  readonly 'remote-gate'?: string
  readonly 'until-landed'?: string
  readonly 'critical-reason'?: string
  readonly 'reslice-of'?: string
  readonly 'opus-review-sha'?: string
}

/** The `--name value` options of every command. */
const VALUE_OPTIONS = [
  'branch',
  'sha',
  'stream',
  'repo',
  'base',
  'run',
  'gh',
  'reason',
  'by',
  'priority',
  'drum',
  'min',
  'max',
  'remote-gate',
  'until-landed',
  'critical-reason',
  'reslice-of',
  'opus-review-sha',
] as const satisfies ReadonlyArray<keyof CliArgs>
const VALUE_FLAGS: ReadonlySet<string> = new Set(VALUE_OPTIONS.map(name => `--${name}`))

/** A command line this CLI cannot run as written: refused whole (exit 2), never run without the part it misread. */
class CliUsageError extends Error {}

function cliArgs(argv: readonly string[]): CliArgs {
  const o: CliArgs = { _: [] }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--preflight-verified') o.preflightVerified = true
    else if (a === '--skip-preflight-review') o.skipPreflightReview = true
    else if (a === '--push') o.push = true
    else if (a === '--no-push') o.push = false
    else if (a === '--skip-check') o.skipCheck = true
    else if (a === '--clear') o.clear = true
    else if (!a.startsWith('--')) o._.push(a)
    else {
      if (!VALUE_FLAGS.has(a)) throw new CliUsageError(`unknown flag: ${a}`)
      const value = argv[++i]
      if (value === undefined || value.startsWith('--'))
        throw new CliUsageError(`${a} requires a value`)
      Object.assign(o, { [a.slice(2)]: value })
    }
  }
  return o
}

/** `enqueue` of `branch` at `sha`: its refusals and checks, then the ticket. Returns the exit code. */
async function enqueueHead(
  o: CliArgs,
  { repo, branch, sha }: { readonly repo: string; readonly branch: string; readonly sha: string },
): Promise<number> {
  const current = readQueue().entries.find(e => e.branch === branch) ?? null // same-SHA bump: no re-check
  const requested = lane.parseTicketPriority(o.priority) ?? lane.entryPriority(current ?? {})
  drumLane.resolveTicketDrum(o.drum, requested, current) // --drum needs a high ticket: reject before the check
  const refusal = sameHeadRefusal(current, sha, repoRefusalIo(repo)) // a known deterministic verdict
  if (refusal.kind === 'refused') return (process.stderr.write(`merge-train: ${refusal.line}\n`), 1)
  const standing = preEnqueueStanding(queueStateDir(), branch, sha) // a FAIL head never re-checks: new sha
  if (standing.kind === 'refused')
    return (process.stderr.write(`merge-train: ${standing.line}\n`), 1)
  const rearm = rearmRefusal(current, sha, mainHead(repo), MAIN_MOVED_REARM) // enqueueBranch would no-op: say so
  if (rearm.kind === 'refused') return (process.stderr.write(`merge-train: ${rearm.line}\n`), 1)
  // `enqueueBranch` asks this of every ticket; asked here as well, private content is refused before a check is placed.
  const guard = runPublicPushEntry({ repo, branch, sha }, process.env)
  if (guard.kind !== 'enqueue')
    return (process.stderr.write(`merge-train: ${guard.line}\n`), guard.kind === 'refused' ? 1 : 75)
  // A behavioural kernel change enqueues only with its pre-landing R3-05 review, before any pre-enqueue work.
  const kernelLane = runEnqueueKernelLane({ repo, branch, sha, env: process.env }, log)
  if (kernelLane.kind === 'refused')
    return (
      process.stderr.write(`merge-train: ${kernelLane.line}\n`), kernelLane.retryable ? 75 : 1
    )
  const check = {
    repoRoot: repo,
    branch,
    sha,
    skip: o.skipCheck === true,
    stream: o.stream || branch,
    ticket: current,
  }
  const checkFrom = new Date().toISOString()
  const checkedSha = preEnqueueCheckCli(check, log) // the enqueue autofix may move the branch
  if (checkedSha === null) return 1
  const main = mainHead(repo)
  const docs = await docsLane.classifyDocsLane({
    repo,
    mainSha: main,
    head: checkedSha,
    env: process.env,
  })
  const ticket = {
    branch,
    sha: checkedSha,
    stream: o.stream,
    preflightVerified: o.preflightVerified,
    skipPreflightReview: o.skipPreflightReview,
    ...branchLaneFacts(repo, 'main', checkedSha),
    docsOnly: docs.kind === 'docs-only',
    gateLane: docsLane.decisionGateLane(docs),
    opusReviewSha: o['opus-review-sha'],
    priority: o.priority,
    drum: o.drum ?? null,
    criticalReason: o['critical-reason'] ?? null,
    resliceOf: o['reslice-of'] ?? null,
    mainSha: main,
    landing: DEFAULT_LANDING,
    repairBinding: repairBindingFor(process.env, branch), // set only inside an orphan repair's process tree
    jobStartedAt: jobStartFor(process.env, branch), // null: somebody enqueues by hand
    checkAskedAt: preEnqueueAskedAt(queueStateDir(), { branch, sha: checkedSha }, checkFrom), // null: no check ran
  }
  const r = enqueueBranch(ticket, { repo })
  // A docs-only ticket skips the priority line: it lands through the operator fast lane (merge-batch-docs-lane.mts).
  const fast =
    docs.kind === 'docs-only' && r.enqueued === true
      ? docsLane.launchDocsLane({
          repo,
          branch,
          push: trainPush({ push: null, repo }),
          logDir: join(queueStateDir(), 'merge-queue-logs'),
          env: process.env,
        })
      : null
  log(docsLane.docsLaneLine({ branch, sha: checkedSha, decision: docs, fastLane: fast }))
  process.stdout.write(`${JSON.stringify(r)}\n`)
  if (r.enqueued === false && !r.refused && ['failed', 'superseded', 'dropped'].includes(r.state))
    process.stderr.write(
      `merge-train: ENQUEUE_NOT_REARMED branch=${branch} sha=${checkedSha.slice(0, 12)} state=${r.state} ` +
        `failed_main=${String(r.failedMainSha || 'unknown').slice(0, 12)} (re-arms once main moves; see rearmRefusal)\n`,
    )
  const why = enqueueRefusalOf(r)
  if (why.kind !== 'refused') return 0 // admitted, or a SHA in flight / landed on another ticket (no refusal)
  const rec = {
    branch,
    sha: checkedSha,
    stream: o.stream || branch,
    message: why.message,
  }
  await recordRepairEnqueueRefusal(process.env, rec, l => process.stderr.write(`${l}\n`))
  return 1
}

export async function cli(argv: readonly string[]): Promise<number> {
  let o: CliArgs
  try {
    o = cliArgs(argv)
  } catch (err) {
    if (!(err instanceof CliUsageError)) throw err
    process.stderr.write(`merge-train-queue: ${err.message}\n`)
    return 2
  }
  const cmd = o._[0] ?? ''
  // Queue reads / writes run only on the merge-train host (merge-train-host.mts): elsewhere forwarded or refused.
  if (TRAIN_HOST_COMMANDS.has(cmd)) {
    const route = routeTrainCli('scripts/lib/merge-train-queue.mjs', argv, queueStateDir())
    if (route.kind === 'forwarded') return route.code
  }
  if (cmd === 'consume') {
    process.stdout.write(
      `${JSON.stringify(await consumeCycle(o.base, o.push, o['remote-gate']))}\n`,
    )
    return 0
  }
  if (cmd === 'red-lock-fields') {
    process.stdout.write(redLockFields(diagnoseCiRun({ runId: o.run, ghBin: o.gh || 'gh' })))
    return 0
  }
  if (cmd === 'status') {
    const queue = readQueue()
    process.stderr.write(lane.formatStatusLines(queue.entries)) // stdout stays the JSON document
    const lastClaim = lane.lastClaimStatusLine(queue)
    if (lastClaim) process.stderr.write(`${lastClaim.trim()}\n`)
    process.stderr.write(op.formatHoldLines(queue))
    process.stdout.write(`${JSON.stringify(queue)}\n`)
    return 0
  }
  if (op.OPERATOR_COMMANDS.has(cmd)) {
    const usage = (line: string) => process.stderr.write(`${line}\n`)
    return op.operatorCli(cmd, o, { setHold, dropBranch, liveJobs: liveJobLines, log, usage })
  }
  if (cmd === 'force-land') {
    const { forceLandCli } = await import('./merge-train-force-land.mts') // lands through merge-batch (imports us)
    const { startPostMergeReview } = await import('./post-merge-review.mts')
    const loadBuildTip = async () => (await import('./merge-batch-build-tip.mts')).buildTip
    return forceLandCli(
      { ...o },
      {
        queueFile: queuePath(),
        queueDir: queueStateDir(),
        readQueue,
        markLanded: markLandedIn,
        push: trainPush,
        loadBuildTip,
        postMergeReview: startPostMergeReview,
      },
    )
  }
  if (cmd === 'batch-band') {
    const line = size.batchBandCli(o, mutate => withQueue(queuePath(), mutate))
    if (line === null)
      process.stderr.write('merge-train-queue: batch-band needs --min <n> --max <n> | --clear\n')
    else process.stdout.write(`${line}\n`)
    return line === null ? 2 : 0
  }
  if (cmd === 'enqueue') {
    const branch = o.branch as string // a missing --branch is refused by enqueueBranch
    const repo = resolve(o.repo || process.cwd())
    const sha =
      o.sha ||
      gitOut(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`]).out
    const head = { repo, branch, sha }
    return whileEnqueueAtWork(head, () => enqueueHead(o, head)) // no claim gates an older head meanwhile
  }
  process.stderr.write(
    'usage: merge-train-queue.mjs enqueue --branch <b> [--sha s] [--skip-preflight-review]' +
      ' [--priority critical|high|normal|low|p0..p3] [--critical-reason merge-infra|main-red|p0] [--drum <id>]' +
      ' [--reslice-of <stream>] [--skip-check]' +
      ' | status | red-lock-fields --run <id> [--gh bin]' +
      ' | hold --branch <b> --until-landed <b2> [--reason r] | release --branch <b> | drop --branch <b> --reason r' +
      ' | batch-band --min <n> --max <n> | batch-band --clear' +
      ' | force-land --branch <b> --by <name> --reason <text> [--repo <dir>]\n',
  )
  return 2
}

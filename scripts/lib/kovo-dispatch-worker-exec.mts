/**
 * `kovo-dispatch.mjs worker-exec`: what the placed node runs. Sets up the worktree / audit mirror, runs the Claude, Codex
 * or AgY worker, formats a clean implement result, and relays the result, session and rescue markers on stdout.
 */

import { spawn as nodeSpawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import {
  buildClaudeInvocation,
  claudeWorkerLoadsHooks,
  registerWorkerExit,
  registerWorkerStart,
  runDispatch,
} from '../dispatch-worker.mjs'
import { HANDOFF_EXIT_CODE } from '../run-batch-report.mts'
import { AGY_BACKEND, formatAgyDone, isLocalCliModel, runAgyWorker } from './dispatch-agy.mts'
import { ATTACH_FLAG, withAttachedFiles } from './dispatch-attachments.mts'
import { formatCodexDone, runCodexWorker } from './dispatch-codex.mjs'
import { CYBER_REFUSAL_REASONS } from './dispatch-cyber-env.mts'
import { OUT_OF_REPO_HANDOFF_MODES } from './dispatch-ops-mode.mjs'
import { HANDOFF_FILENAME } from './dispatch-outcome.mts'
import { labelsFromEnv } from './dispatch-title-why.mjs'
import { effortChoiceError } from './dispatch-velocity-preamble.mts'
import { gateOverrideMarkerLine } from './gate-override.mts'
import {
  choice,
  modelChoice,
  normalizeAuditBranch,
  normalizeTargetMirror,
  resolveModel,
} from './kovo-dispatch-job-fields.mts'
import {
  DONE_PREFIX,
  extractFinalResult,
  RESCUE_MARKER,
  RESULT_MARKER,
} from './kovo-dispatch-job-log.mts'
import { buildWorkerArgv, RESUME_TIP_ENV } from './kovo-dispatch-job-plan.mts'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { reattachResumeWorktree } from './kovo-dispatch-repo-context.mts'
import { EXTERNAL_WORKER_EXEC_FLAG, wtNewArgs } from './kovo-dispatch-repo.mts'
import {
  ABORT_EXIT_CODE,
  KovoDispatchUsageError,
  readOr,
  runPreGateOxfmtAll,
  statusForExit,
} from './kovo-dispatch-results.mjs'
import { AUDIT_BRANCH_FLAG, openAuditMirror } from './kovo-dispatch-target-branch.mts'
import {
  checkpointWorktree,
  createProgressPassthrough,
  timeoutCheckpointSubject,
  WORKTREE_CHECKPOINT_EXCLUDES,
} from './kovo-dispatch-timeout-rescue.mjs'
import {
  BRANCH_PREFIX,
  DISPATCH_MODES,
  RESEARCH_HANDOFF_MARKER,
  SHA_RE,
  STREAM_RE,
  USAGE_EXIT_CODE,
} from './kovo-dispatch-usage.mts'
import { rescueWipSubject } from './kovo-dispatch-velocity.mjs'
import { openWorkerExecSession } from './kovo-dispatch-worker-session.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { writeGeneratedBrief } from './log-redact.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { NODE_RUNTIME_MISMATCH_EXIT, resolveWorkerNodeBin } from './node-runtime-pin.mts'
import { preGateOxfmtShaLine } from './pre-gate-oxfmt-sha.mts'
import { sessionNodeEnv } from './session-node-test.mts'
import { openSessionTests } from './session-tests-run.mts'
import { openWorkerInbox } from './worker-inbox.mts'
import { WORKER_SELF_CHECK_STREAM_ENV, WORKER_STREAM_ENV } from './worker-registry.mjs'
import { readWorkerResult, RESULT_LOG_UNREADABLE } from './worker-result-relay.mts'
import { workerGateFailuresEnv } from './worker-gate-failures-env.mts'
import type { PreGateOxfmtResult } from './kovo-dispatch-results.mjs'
import type { ChildProcess, SpawnOptions } from 'node:child_process'
import type {
  registerWorkerExit as RegisterExit,
  registerWorkerStart as RegisterStart,
  runDispatch as RunDispatch,
  WorkerHandle,
  WorkerRunResult,
} from '../dispatch-worker.mjs'
import type { spawnSync as SpawnSync } from 'node:child_process'
import type { runCodexWorker as RunCodex } from './dispatch-codex.mjs'
import type { WorkerResultRead } from './worker-result-relay.mts'
import type { RunMode } from './merge-train-pressure-ledger.mts'
import type { Env, Git, Say, Sink } from './kovo-dispatch-types.mts'

/** The parsed `worker-exec` argv of one job. */
interface WorkerExecArgs {
  stream: string
  mode: RunMode
  model: string
  base: string
  promptB64: string
  serviceTier?: string
  effort?: string
  localWorktree?: string
  resumeTip?: string
  targetMirror?: string
  auditBranch?: string
  attach?: string[]
  externalRepo?: true
}
/** Injected seams of `worker-exec` (a test's fakes; the real process and backends by default). */
export interface WorkerExecDeps {
  readonly env?: Env
  readonly stdout?: Sink
  readonly stderr?: Sink
  readonly cwd?: string
  readonly git?: Git
  readonly nodeRuntime?: { version: string; execPath: string }
  readonly spawnImpl?: typeof nodeSpawn
  readonly spawnSync?: typeof SpawnSync
  readonly codexSpawnImpl?: unknown
  readonly runCodexWorker?: typeof RunCodex
  readonly runDispatch?: typeof RunDispatch
  readonly registerWorkerStart?: typeof RegisterStart
  readonly registerWorkerExit?: typeof RegisterExit
  readonly workerExecOxfmt?: typeof runWorkerExecOxfmt
}
type AgyRunResult = Awaited<ReturnType<typeof runAgyWorker>>
/** What `spawn` is called with on the worker path. */
type SpawnFn = (command: string, args: readonly string[], options: SpawnOptions) => ChildProcess

/** Swap ONLY the claude `--model` value (dispatch-worker pins `opus`); every other arg is untouched. */
export function rewriteClaudeModelArgs(args: readonly string[], alias: string): readonly string[] {
  if (!Array.isArray(args) || alias === 'opus') return args
  const isClaude =
    args.includes('-p') && args.includes('--output-format') && args.includes('stream-json')
  if (!isClaude) return args
  const i = args.findIndex((a, k) => a === '--model' && args[k + 1] === 'opus')
  if (i < 0) return args
  const next = [...args]
  next[i + 1] = alias
  return next
}

export function createModelSpawn(alias: string, spawnImpl: SpawnFn = nodeSpawn): SpawnFn {
  if (alias === 'opus') return spawnImpl
  return (command, args, options) =>
    spawnImpl(command, rewriteClaudeModelArgs(args, alias), options)
}

function parseWorkerExecArgs(argv: readonly string[]): WorkerExecArgs {
  const o: Partial<WorkerExecArgs> = {}
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]
    const val = () => {
      if (i + 1 >= argv.length)
        throw new KovoDispatchUsageError(`worker-exec: ${flag} requires a value`)
      return argv[++i]
    }
    if (flag === '--stream') o.stream = val()
    else if (flag === '--mode') o.mode = choice('worker-exec --mode', val(), DISPATCH_MODES)
    else if (flag === '--model') o.model = modelChoice('worker-exec --model', val())
    else if (flag === '--service-tier') o.serviceTier = val()
    else if (flag === '--effort') o.effort = val()
    else if (flag === '--base') o.base = val()
    else if (flag === '--local-worktree') o.localWorktree = val()
    else if (flag === '--prompt-b64') o.promptB64 = val()
    else if (flag === '--resume-tip') o.resumeTip = val()
    else if (flag === '--target-mirror') o.targetMirror = val()
    else if (flag === AUDIT_BRANCH_FLAG) o.auditBranch = val()
    else if (flag === ATTACH_FLAG) (o.attach ??= []).push(val())
    else if (flag === EXTERNAL_WORKER_EXEC_FLAG) o.externalRepo = true
    else throw new KovoDispatchUsageError(`worker-exec: unknown option ${flag}`)
  }
  if (
    !o.stream ||
    !STREAM_RE.test(o.stream) ||
    !o.mode ||
    !o.model ||
    !SHA_RE.test(o.base ?? '') ||
    !o.promptB64
  ) {
    throw new KovoDispatchUsageError(
      'worker-exec needs --stream --mode --model --base <sha> --prompt-b64',
    )
  }
  if (o.mode === 'implement' && !o.localWorktree)
    throw new KovoDispatchUsageError('worker-exec: implement needs --local-worktree')
  if (o.resumeTip !== undefined && !SHA_RE.test(o.resumeTip))
    throw new KovoDispatchUsageError('worker-exec: --resume-tip needs a commit sha')
  const effortError =
    o.effort === undefined ? null : effortChoiceError('worker-exec --effort', o.effort)
  if (effortError || (o.effort !== undefined && isLocalCliModel(o.model))) {
    throw new KovoDispatchUsageError(
      effortError ?? 'worker-exec: --effort only applies to Claude models',
    )
  }
  const mirrorAt = { baseDir: '/', where: 'worker-exec', stream: o.stream }
  if (o.targetMirror !== undefined)
    o.targetMirror = normalizeTargetMirror(o.targetMirror, o.mode, mirrorAt)
  if (o.auditBranch !== undefined) normalizeAuditBranch(o, o.mode, 'worker-exec')
  return o as WorkerExecArgs // the required flags were checked above
}

/** Local resume tip: legacy `--resume-tip` flag, else the local-only env var buildJobCommand sets (sha-validated). */
function resolveResumeTip(o: WorkerExecArgs, env: Env): string | null {
  if (o.resumeTip) return o.resumeTip
  const v = env[RESUME_TIP_ENV]
  if (v === undefined || v === '') return null
  if (!SHA_RE.test(v))
    throw new KovoDispatchUsageError(`worker-exec: ${RESUME_TIP_ENV} needs a commit sha`)
  return v
}

/** Commit whatever a failed / timed-out implement worker left (never the handoff file / module symlinks). */
function rescueRemoteWorktree(
  wt: string,
  { stream, exitCode, git = defaultGit }: { stream: string; exitCode: number; git?: Git },
): string {
  // A SIGTERM'd (timed-out) worker aborts with ABORT_EXIT_CODE: checkpoint it like any other failure.
  const subject =
    exitCode === ABORT_EXIT_CODE
      ? timeoutCheckpointSubject(stream)
      : rescueWipSubject(stream, exitCode)
  const { committed } = checkpointWorktree(wt, {
    subject,
    git,
    excludes: WORKTREE_CHECKPOINT_EXCLUDES,
  })
  let handoffB64 = '-'
  const hp = join(wt, HANDOFF_FILENAME)
  if (existsSync(hp)) handoffB64 = Buffer.from(readFileSync(hp, 'utf8'), 'utf8').toString('base64')
  return `${RESCUE_MARKER}exit=${exitCode} committed=${committed ? 1 : 0} handoff_b64=${handoffB64}`
}

/**
 * Zero-LLM PRE_GATE_OXFMT inside worker-exec, right after a clean implement exit 0 and BEFORE remote-exec
 * bundles the branch back: identical on local and remote nodes, so a remote branch (no local worktree at
 * job-done) never reaches the merge gate with format-only drift. Never throws, never fails the job.
 */
export function runWorkerExecOxfmt(
  worktree: string,
  {
    stream,
    base,
    env,
    say,
    git = defaultGit,
    spawnSync: spawnImpl = spawnSync,
  }: {
    stream: string
    base: string
    env: Env
    say: Say
    git?: Git
    spawnSync?: typeof SpawnSync
  },
): PreGateOxfmtResult {
  try {
    const branch = git(worktree, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout
    const job = {
      stream,
      mode: 'implement',
      branch: branch && branch !== 'HEAD' ? branch : null,
      localWorktree: worktree,
    }
    return runPreGateOxfmtAll(job, { env, say, git, base, spawnSync: spawnImpl })
  } catch (err) {
    say(
      `[kovo-dispatch] PRE_GATE_OXFMT job=${stream} fixed=0 reason=error:${String((err as Error | null)?.message ?? err).split('\n')[0]}`,
    )
    return { fixed: false, reason: 'error' }
  }
}

export async function runWorkerExec(
  argv: readonly string[],
  deps: WorkerExecDeps = {},
): Promise<number> {
  const env = ensureKovoTmpEnv(deps.env ?? process.env) // worker + tsx/test children stay off /tmp tmpfs
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const cwd = deps.cwd ?? process.cwd()
  const o = parseWorkerExecArgs(argv)
  const labels = labelsFromEnv(env) // display-only title / why exported by buildJobCommand
  const remote = env.KOVO_POOL_REMOTE === '1'
  const node = env.KOVO_POOL_NODE || (remote ? env.KOVO_POOL_HOST || 'remote' : 'local')
  const { alias, expectedModel, backend, workerModel } = resolveModel(o.model, o.serviceTier)
  // opus-cyber / fable-cyber pin their model inside dispatch-worker (`--model`); the claude spawn keeps the plain Opus seam.
  const spawnAlias = workerModel ? 'opus' : alias // dispatch-worker spawns `claude --model <expectedModel>`

  // One Node-pin preflight for every backend (claude, fable seam, codex, agy): a host without the pinned Node gets the
  // typed exit-78 refusal here, before any worker-env build (resolveWorkerEnv throws NODE_RUNTIME_MISMATCH).
  const nodeBin = resolveWorkerNodeBin(env, deps.nodeRuntime ?? process)
  if (nodeBin.kind === 'missing') {
    stderr.write(`[kovo-dispatch] ${nodeBin.line}\n`)
    stdout.write(
      `${DONE_PREFIX} status=failed exit=${NODE_RUNTIME_MISMATCH_EXIT} stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=node-runtime-mismatch\n`,
    )
    return NODE_RUNTIME_MISMATCH_EXIT
  }

  // Fail fast if dispatch-worker stops pinning `--model opus` (the fable seam would silently no-op).
  if (spawnAlias !== 'opus' && !backend) {
    const probe = buildClaudeInvocation({
      mode: o.mode,
      worktree: cwd,
      prompt: '',
      baseEnv: env,
    }).args
    if (rewriteClaudeModelArgs(probe, alias) === probe) {
      stderr.write(
        `[kovo-dispatch] error: dispatch-worker claude args no longer carry --model opus; cannot pin ${alias}\n`,
      )
      return USAGE_EXIT_CODE
    }
  }

  let worktree = o.targetMirror ?? cwd // read-only audits run inside the external repo mirror
  if (o.mode === 'implement' && !remote) {
    worktree = o.localWorktree as string // parseWorkerExecArgs: implement needs it
    if (resolveResumeTip(o, env)) {
      // A remote-eligible resume placed (or fallen back) local: re-attach the worktree detached for the pull-back.
      const re = reattachResumeWorktree({
        worktree,
        branch: `${BRANCH_PREFIX}${o.stream}`,
        git: deps.git,
      })
      if (!re.ok) {
        stderr.write(
          `[kovo-dispatch] RESUME_SYNC_REFUSED job=${o.stream} worktree=${worktree} reason=${re.reason}\n`,
        )
        stdout.write(
          `${DONE_PREFIX} status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=resume-sync\n`,
        )
        return 1
      }
    }
    const wtArgs = [
      ...wtNewArgs(Boolean(o.externalRepo)),
      '--reuse',
      `${BRANCH_PREFIX}${o.stream}`,
      worktree,
      o.base,
    ]
    const setup = spawnSync('bash', wtArgs, { cwd, env, encoding: 'utf8' })
    if (setup.status !== 0) {
      stderr.write(
        `[kovo-dispatch] error: worktree setup failed for ${o.stream}: ${(setup.stderr || setup.stdout || '').trim().split('\n').slice(-3).join(' | ')}\n`,
      )
      stdout.write(
        `${DONE_PREFIX} status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=worktree-setup\n`,
      )
      return 1
    }
  }

  // --audit-branch: the read-only worker runs inside a detached worktree of <ref> (+ <ref>.diff), removed below.
  const mirrorOf = (ref: string) =>
    openAuditMirror({
      repoRoot: cwd,
      ref,
      git: deps.git ?? defaultGit,
      scratchRoot: resolveKovoTmpDir(env),
    })
  const audit = o.auditBranch ? mirrorOf(o.auditBranch) : null
  if (audit && !audit.ok) {
    stderr.write(
      `[kovo-dispatch] AUDIT_MIRROR_FAILED job=${o.stream} ref=${o.auditBranch} reason=${audit.reason}\n`,
    )
    const done = `status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node}`
    stdout.write(`${DONE_PREFIX} ${done} reason=audit-mirror\n`)
    return 1
  }
  if (audit) {
    worktree = audit.dir
    stderr.write(
      `[kovo-dispatch] AUDIT_MIRROR job=${o.stream} ref=${o.auditBranch} base=${audit.base} dir=${audit.dir}\n`,
    )
  }
  // Same-conversation resume (kovo-dispatch-worker-session.mts): a Claude implement worker runs the dispatcher's session.
  const session = openWorkerExecSession({
    implement: o.mode === 'implement',
    remote,
    claude: !backend,
    env,
    node,
    worktree,
    stream: o.stream,
    say: l => stderr.write(`${l}\n`),
    nowMs: Date.now(),
  })
  // WORKER-STEER-3: git-exclude + announce the operator inbox (a live job-log marker kovo-steer.mts resolves). The inbox
  // lives in the worktree, so only a job that owns its checkout gets one: an implement worktree or a per-job audit
  // mirror. A shared repo root / node repo dir or a read-only target mirror would hand one inbox to every concurrent
  // job (a steer, even --terminate, reaching the wrong stream), so those jobs announce none and kovo-steer fails closed.
  const ownsWorktree = o.mode === 'implement' || audit !== null
  const opensInbox = ownsWorktree && (backend || claudeWorkerLoadsHooks(o.mode))
  const inbox = opensInbox
    ? openWorkerInbox({
        stream: o.stream,
        backend: backend ?? 'claude',
        node,
        host: env.KOVO_POOL_HOST || null,
        worktree,
        sessionId: null,
        announce: l => stderr.write(`${l}\n`),
      })
    : null
  // The coordinator fetches a request's commit into its Kovo checkout: no other repo's job may ask.
  const sessionTests =
    inbox && o.mode === 'implement' && !o.externalRepo
      ? openSessionTests({
          ...{ stream: o.stream, node, worktree },
          announce: l => stderr.write(`${l}\n`),
        })
      : null
  const prompt = withAttachedFiles(
    Buffer.from(o.promptB64, 'base64').toString('utf8'),
    o.attach ?? [],
    env,
  )
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-prompt-'))
  const promptFile = join(tmp, 'prompt.md')
  writeGeneratedBrief(promptFile, prompt)
  const controller = new AbortController()
  const onSignal = () => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  const capture = createProgressPassthrough(stdout) // PROGRESS heartbeats stream live; the rest prints at exit
  // Per-job KOVO_JOB_* vars stay readable in-process; every worker child spawn drops them (dispatch-job-env.mts).
  // KOVO_WORKER_BRIEF + KOVO_WORKER_STREAM: scripts/worker-self-check.sh runs the brief's `## Deliverable Check`
  // manifest against the worktree (a cutover-shaped stream requires one); both survive the KOVO_JOB_* strip.
  const workerEnv = {
    ...env,
    KOVO_WORKER_BRIEF: promptFile,
    [WORKER_SELF_CHECK_STREAM_ENV]: o.stream,
    ...workerGateFailuresEnv(env),
    // `node --test <files>` in a Claude session's own shells may use a free tests-only machine.
    ...(sessionTests && !backend ? sessionNodeEnv(tmp, worktree) : {}),
  }
  let handle: WorkerHandle = null
  let res: WorkerRunResult = { exitCode: 1 }
  try {
    if (backend) {
      const cliOpts = {
        ...o,
        worktree,
        prompt: readFileSync(promptFile, 'utf8'),
        env: workerEnv,
        signal: controller.signal,
      }
      const agy = backend === AGY_BACKEND
      const runCodex = deps.runCodexWorker ?? runCodexWorker
      res = agy
        ? await runAgyWorker(cliOpts)
        : await runCodex({ ...cliOpts, spawnImpl: deps.codexSpawnImpl })
      for (const w of res.warnings ?? []) stderr.write(`[dispatch-${backend}] WARN ${w}\n`)
      capture.write(
        `${agy ? formatAgyDone(res as AgyRunResult, { mode: o.mode }) : formatCodexDone(res, { mode: o.mode })}\n`,
      )
    } else
      res = await (deps.runDispatch ?? runDispatch)(
        buildWorkerArgv({ ...o, worktree, promptFile, labels }),
        {
          env: { ...workerEnv, [WORKER_STREAM_ENV]: o.stream }, // shared-checkout registry key + log name (labels ride argv)
          stdout: capture,
          stderr,
          signal: controller.signal,
          spawnImpl: session.wrap(createModelSpawn(spawnAlias, deps.spawnImpl)),
          onWorkerStart: info => {
            handle = (deps.registerWorkerStart ?? registerWorkerStart)(info)
          },
        },
      )
  } finally {
    ;(deps.registerWorkerExit ?? registerWorkerExit)(handle, res.exitCode, {
      oom: Boolean(res.oom),
    })
    sessionTests?.close()
    inbox?.settle(res.threadId ?? null) // a codex thread id routes a late steer to `codex queue`
    session.settle() // a pool node stashes the transcript in its stream-keyed store before remote-exec tears $WT down
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    rmSync(tmp, { recursive: true, force: true })
    audit?.close()
  }

  let exitCode = res.exitCode
  const lines = [session.marker()].filter((l): l is string => Boolean(l)) // WORKER_SESSION: the dispatcher ledgers (sessionId, node, worktree)
  // Every mode relays its untruncated final result (the summary block is clipped): research/review `--out` files and
  // the post-merge P0 supervisor's `LEASE_WIDEN:` lines (post-merge-p0-widen.mts) both read this marker, local or remote.
  // An unreadable worker log is a host fault (INFRA_FAULT_EXIT: retried, never blamed), not a missing result.
  const result: WorkerResultRead | { readonly kind: 'none' } =
    exitCode === 0 ? readWorkerResult(res, extractFinalResult) : { kind: 'none' }
  if (result.kind === 'text')
    lines.push(`${RESULT_MARKER}${Buffer.from(result.text, 'utf8').toString('base64')}`)
  if (result.kind === 'infra_fault') {
    stderr.write(`[kovo-dispatch] ${RESULT_LOG_UNREADABLE} job=${o.stream} ${result.detail}\n`)
    exitCode = INFRA_FAULT_EXIT
  }
  // handoff_override receipt (gate-override.mts): relayed before a remote node tears $WT down (job-done settles it).
  const gateOverride = o.mode === 'implement' ? gateOverrideMarkerLine(worktree) : null
  if (gateOverride) lines.push(gateOverride)
  if (exitCode === 0 && o.mode === 'implement' && o.externalRepo) {
    stderr.write(`[kovo-dispatch] PRE_GATE_OXFMT job=${o.stream} fixed=0 reason=external-repo\n`)
  } else if (exitCode === 0 && o.mode === 'implement') {
    const say = (l: string) => stderr.write(`${l}\n`)
    const oxfmtDeps = {
      stream: o.stream,
      base: o.base,
      env,
      say,
      git: deps.git ?? defaultGit,
      spawnSync: deps.spawnSync,
    }
    const formatted = (deps.workerExecOxfmt ?? runWorkerExecOxfmt)(worktree, oxfmtDeps)
    const bound = preGateOxfmtShaLine(formatted, worktree, oxfmtDeps.git) // job-done skips its re-run on this head
    if (bound) lines.push(bound)
  }
  let transportExit = exitCode
  if (o.mode === 'implement' && exitCode !== 0 && (remote || exitCode === ABORT_EXIT_CODE)) {
    lines.push(rescueRemoteWorktree(worktree, { stream: o.stream, exitCode, git: deps.git }))
    if (remote) transportExit = 0 // the RESCUE marker carries the real code
  }
  // Research handoffs live outside the repo (on whichever node ran): relay the record for the <synthetic> retry.
  const outOfRepoHandoff =
    OUT_OF_REPO_HANDOFF_MODES.includes(o.mode) && exitCode === HANDOFF_EXIT_CODE
  const researchHandoff = outOfRepoHandoff ? readOr(res.handoffPath, null) : null
  if (researchHandoff)
    stdout.write(
      `${RESEARCH_HANDOFF_MARKER}${Buffer.from(researchHandoff, 'utf8').toString('base64')}\n`,
    )
  stdout.write(capture.text())
  for (const l of lines) stdout.write(`${l}\n`)
  const rescued = lines.some(l => l.startsWith(RESCUE_MARKER)) ? ' rescued=1' : ''
  const where = `stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node}`
  stdout.write(
    `${DONE_PREFIX} status=${statusForExit(exitCode)} exit=${exitCode} ${where}${rescued}${doneReason(res)}\n`,
  )
  return transportExit
}

/** Typed DONE `reason=` the escalation walker reads (the cyber-tier custody miss / proxy model mismatch). */
const doneReason = (res: WorkerRunResult) =>
  CYBER_REFUSAL_REASONS.includes(res.reason ?? '') ? ` reason=${res.reason}` : ''

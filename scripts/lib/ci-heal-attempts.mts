/**
 * ci-auto-heal ladder steps (b) and (c), run by scripts/ci-auto-heal.mjs while it holds ci-heal.pid: the bounded Opus
 * heal attempts, then the ONE owned fix job, then the escalation.
 */
import { mkdirSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { currentOwner, ownerAlive } from './boot-safe-lock.mts'
import { EXIT } from './ci-heal-args.mts'
import { clip } from './ci-heal-dossier.mts'
import { enqueueArgv, healLandingFor } from './ci-heal-enqueue.mts'
import {
  type HealJob,
  type HealOutcome,
  type HealTick,
  type JobNote,
  detectKernelFiles,
  dispatchFailure,
  healDispatchArgv,
  mergeArgvFor,
  runHealJob,
  stopOnRedLock,
  stopUnpushable,
} from './ci-heal-job.mts'
import { buildHealPrompt } from './ci-heal-prompt.mts'
import { healLockGate } from './ci-heal-red-lock-gate.mts'
import { HEAL_ALREADY_ON_MAIN, type OwnedFix, ownedFixOwnerAlive } from './ci-heal-state.mts'
import { writeGeneratedBrief } from './log-redact.mts'

/** Outcomes that hand a heal off (landed / on the train); `healHandoffFate` reads back whether it actually landed. */
const HANDED_OFF: ReadonlySet<string> = new Set(['merged', 'enqueued'])
/** What a shell runs for the push `runHealJob` does itself (public-push.mts). */
const PUSH_CLI = 'scripts/lib/public-push-cli.mts'

/** Outcome of a job whose landing could not be checked for private content (`HealJob.defer`). */
const UNCHECKED = 'private_check_deferred'

type SettledFix = Exclude<OwnedFix, { status: 'running' }>

/** Spend the remaining heal attempts, then run the owned fix or escalate. Returns the tick's result. */
export function runHealAttempts(tick: HealTick): HealOutcome {
  const {
    opts,
    exec,
    now,
    paths,
    root,
    dry,
    event,
    base,
    runId,
    state,
    rs,
    persist,
    dossier,
    ciOnly,
    summary,
    escalate,
  } = tick
  // The red-lock gate runs before EVERY dispatch (each attempt and the owned fix): a lock written mid-run stops the
  // loop before the next one. Only a heal-waivable lock is waived, by the token observed before that dispatch; a lock
  // replaced meanwhile blocks merge-stream's landing (`--clear-red-lock-if`), stays, and stops the loop too.
  let waiveLock = 'none'
  const lockGateStop = (attempt: HealJob['attempt']) => {
    const gate = healLockGate(paths.lockFile)
    if (gate.kind === 'open') {
      waiveLock = gate.waiveLock
      return null
    }
    return stopOnRedLock(tick, 'HEAL_BLOCKED_OPERATOR_LOCK', attempt, 'lock_gate', gate.lockToken, {
      lockSource: gate.lockSource,
    })
  }
  const stream = `ci-heal-${runId}`
  const priority = 'normal' // GitHub red never locks main: the bounded heal attempts land at normal merge priority
  while (state.consecutive < opts.maxAttempts) {
    const attempt = state.consecutive + 1
    const blocked = lockGateStop(attempt) ?? stopUnpushable(tick, attempt, waiveLock)
    if (blocked) return blocked
    const promptFile = join(paths.promptDir, `ci-heal-${runId}-attempt${attempt}.prompt.md`)
    mkdirSync(paths.promptDir, { recursive: true })
    writeGeneratedBrief(
      promptFile,
      buildHealPrompt({
        dossier,
        attempt,
        maxAttempts: opts.maxAttempts,
        branch: opts.branch,
        stream,
        ciOnly,
      }),
    )
    if (dry) {
      const healBranch = `agents/${stream}`
      const branchExists =
        exec('git', ['-C', root, 'rev-parse', '--verify', '--quiet', `refs/heads/${healBranch}`])
          .code === 0
      const kernel = branchExists
        ? detectKernelFiles({ exec, root, base: opts.branch, head: healBranch })
        : null
      const dispatchArgv = healDispatchArgv(stream, promptFile, {
        priority,
        failedHeadSha: dossier.headSha,
      })
      const plan = {
        dispatch: ['node', ...dispatchArgv],
        kernelReview: kernel ? kernel.files.length > 0 : 'after_dispatch',
        kernelFiles: kernel?.files ?? [],
        ...(healLandingFor(waiveLock).kind === 'enqueue'
          ? { enqueue: ['node', ...enqueueArgv(healBranch, '<head sha>', priority)] }
          : {
              merge: ['bash', ...mergeArgvFor(tick, healBranch, waiveLock)],
              push: ['node', PUSH_CLI, '--repo', tick.root, '--branch', opts.branch],
            }),
      }
      const result = {
        status: 'HEAL_OPUS',
        ...base,
        dryRun: true,
        attempt,
        maxAttempts: opts.maxAttempts,
        promptFile,
        plan,
      }
      return { code: EXIT.OK, result: { ...result, ...summary(dossier) } }
    }
    state.consecutive = attempt
    const rec = { n: attempt, at: now(), stream, outcome: 'dispatching' }
    rs.attempts.push(rec)
    persist()
    event({ type: 'heal_dispatch', ...base, attempt, promptFile })
    const finish = (outcome: string, extra: JobNote = {}) => {
      rec.outcome = outcome
      Object.assign(rec, extra)
      persist()
      event({ type: 'heal_attempt', ...base, attempt, outcome, ...extra })
      return null
    }
    // An infra deferral refunds the attempt ONCE per (run, attempt) ledger record; a repeat consumes it (-> escalate).
    // One for want of the private content check judged nothing: it always refunds, and is no such record.
    const refunded = rs.attempts.some(
      a =>
        a !== rec &&
        a.n === attempt &&
        String(a.outcome).endsWith('_deferred') &&
        a.outcome !== UNCHECKED,
    )
    const defer: HealJob['defer'] = (stage, r, verdict, reason = verdict.detail) => {
      if (!refunded || stage === 'private_check')
        state.consecutive = Math.max(0, state.consecutive - 1)
      finish(`${stage}_deferred`, {
        ...dispatchFailure(r),
        fault: verdict.fault,
        detail: verdict.detail,
      })
      return {
        code: EXIT.OK,
        result: { status: 'HEAL_DEFERRED', ...base, attempt, fault: verdict.fault, reason },
      }
    }
    const stopRedMain = (extra: JobNote) => finish('merge_blocked_red_main', extra)
    const done = runHealJob(
      tick,
      { stream, attempt, promptFile, priority, finish, defer, stopRedMain },
      waiveLock,
    )
    if (done) return done
  }
  return ownedFixOrEscalate()

  // (c) attempts exhausted: ONE owned fix job per run (critical, same dispatch path), its owner recorded in
  // ci-heal-state. Escalate only once that job failed or its owner died; never while the owner is alive.
  function ownedFixOrEscalate(): HealOutcome {
    const blocked = lockGateStop('owned') ?? stopUnpushable(tick, 'owned', waiveLock)
    if (blocked) return blocked
    const exhausted = `max_attempts_exhausted(${opts.maxAttempts})`
    const prior = rs.ownedFix
    if (
      prior?.status === 'running' &&
      ownedFixOwnerAlive(prior, { host: hostname(), isAlive: ownerAlive })
    )
      return { code: EXIT.OK, result: { status: 'OWNED_FIX_IN_PROGRESS', ...base, owner: prior } }
    if (prior && prior.status !== 'deferred') {
      const fate = prior.status === 'running' ? 'owner_died' : `${prior.status}:${prior.detail}`
      return escalate(`${exhausted};owned_fix=${prior.stream}:${fate}`)
    }
    const ownedStream = `${stream}-owned`
    const promptFile = join(paths.promptDir, `${ownedStream}.prompt.md`)
    mkdirSync(paths.promptDir, { recursive: true })
    const owned = { maxAttempts: opts.maxAttempts, attempts: rs.attempts }
    writeGeneratedBrief(
      promptFile,
      buildHealPrompt({
        dossier,
        attempt: 'owned',
        branch: opts.branch,
        stream: ownedStream,
        ciOnly,
        owned,
      }),
    )
    if (dry) {
      const plan = {
        dispatch: [
          'node',
          ...healDispatchArgv(ownedStream, promptFile, {
            priority: 'critical',
            failedHeadSha: dossier.headSha,
          }),
        ],
      }
      return {
        code: EXIT.OK,
        result: { status: 'OWNED_FIX', ...base, dryRun: true, promptFile, plan },
      }
    }
    const owner = {
      stream: ownedStream,
      host: hostname(),
      pid: process.pid,
      owner: currentOwner(),
      startedAt: now(),
    }
    rs.ownedFix = { ...owner, status: 'running' }
    persist()
    event({ type: 'owned_fix_start', ...base, owner, promptFile })
    const settle = (status: SettledFix['status'], outcome: string, extra: JobNote) => {
      const detail = [outcome, extra.reason].filter(Boolean).join(': ')
      const sha = status === 'enqueued' ? { sha: extra.sha } : {} // the head handed over; the ticket may move past it
      rs.ownedFix = { ...owner, status, endedAt: now(), detail: clip(String(detail), 200), ...sha }
      persist()
      event({ type: 'owned_fix', ...base, status, outcome, ...extra })
      return null
    }
    const finish = (outcome: string, extra: JobNote = {}) =>
      settle(
        outcome === HEAL_ALREADY_ON_MAIN
          ? 'merged'
          : HANDED_OFF.has(outcome)
            ? (outcome as 'merged' | 'enqueued')
            : 'failed',
        outcome,
        extra,
      )
    // A dispatch-infra deferral restarts the owned job next tick ONCE; a repeat settles it failed (-> escalate).
    const defer: HealJob['defer'] = (stage, r, verdict, reason = verdict.detail) => {
      const extra = { ...dispatchFailure(r), fault: verdict.fault, reason }
      const again = prior?.status === 'deferred' && !prior.detail.startsWith(UNCHECKED)
      if (again && stage !== 'private_check')
        return settle('failed', `${stage}_deferred_twice`, extra)
      settle('deferred', `${stage}_deferred`, extra)
      return {
        code: EXIT.OK,
        result: {
          status: 'HEAL_DEFERRED',
          ...base,
          attempt: 'owned',
          fault: verdict.fault,
          reason,
        },
      }
    }
    const stopRedMain = (extra: JobNote) => settle('deferred', 'merge_blocked_red_main', extra) // re-run once the freeze lifts
    const ownedJob: HealJob = {
      stream: ownedStream,
      attempt: 'owned',
      promptFile,
      priority: 'critical',
      finish,
      defer,
      stopRedMain,
    }
    const done = runHealJob(tick, ownedJob, waiveLock)
    return (
      done ??
      escalate(
        `${exhausted};owned_fix=${ownedStream}:failed:${(tick.rs.ownedFix as SettledFix).detail}`,
      )
    )
  }
}

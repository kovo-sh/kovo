/**
 * Kernel-check offload (`ho-b4f80b66ddec` Wave 1): the R3-05 checker children (`check-kernel-review.ts`, its
 * widened-manifest re-run, the kernel fast guard) leave a dispatcher host whose `local` node is disabled for heavy
 * compute (host-parked.mts `registryParked`), through post-job-remote-offload.mts `runOnPoolNodeAtRef`;
 * every run that stays local holds the host-wide `withLocalPostJobLock(label)` (concurrency 1).
 *
 * A remote run uses the same inputs as the local check:
 *  - `--base <ref>` is resolved on the coordinator. A base outside the candidate's ancestry ships as an extra
 *    commit. `--root <dir>` becomes the remote worktree (`.`).
 *  - `checker: 'worktree'` already runs the worktree's own scripts (the snapshot ships those bytes). `trusted-host`
 *    runs a checker outside the worktree (BH16-01: never the candidate's copy): the remote copy is run as-is when
 *    the candidate leaves `scripts/` and the package manifests byte-identical to `--base` (landed code); otherwise
 *    (`checker_inputs_changed`) the pool node checks out the trusted tree at `--base` beside the snapshot and runs
 *    THAT checker against `--root .` (`trustedBaseCommand`), never the candidate's copy and never this host.
 *  - `pinLocal` names host-only inputs (a custom checker script); `stateFile` ships one (the `--delta-session` ledger).
 *  - A clean worktree runs at its exact HEAD, which can reuse the scheduler's commit bundle.
 * The remote command's stdout crosses `remote-exec --json` (which routes it to stderr) as ONE base64 frame line.
 * Fail closed: an unplaced pick, an unreachable remote, a missing frame or any routing error is `unplaced` /
 * status null -- a non-verdict every caller treats as a failed check, never a pass.
 * A transient capacity miss (post-job-remote-offload `cause: 'capacity'`, e.g. `pick: pool_saturated`) is a wait,
 * not a verdict (post-job-capacity-wait.mts): the pick is re-run every POST_JOB_WAIT_PROBE_MS (`POST_JOB_OFFLOAD_WAIT`) until
 * it places or the caller's own `timeoutMs` has passed since the first pick. A spent wait stays `unplaced`
 * (`cause: 'capacity'`); `kernelCheckResult` raises it as `KernelCheckUnplacedError`, which
 * `settleKernelCheckUnplaced` turns into the infra-fault detail `kernel-check-unplaced` (never `kernel-review-failed`).
 * Only a repo the pool serves (post-job-placement `poolServesRepo`) can ever be shipped to a remote, so a capacity miss
 * on any other repo (a temp fixture) is a routing miss at once: no later pick could place it.
 */
import { spawnSync } from 'node:child_process'
import { gzipSync } from 'node:zlib'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
  INFRA_FAULT_EXIT,
} from './merge-infra-verdict.mts'
import { registryParked } from './host-parked.mts'
import {
  framedRemoteArgv,
  nodeShellCommand,
  unframe as unframeOutput,
} from './heavy-script-offload.mts'
import { shellQuote } from './shell-quote.mts'
import { newPoolJobId } from './pool-critical-waiter.mts'
import { offloadWithCapacityWait } from './post-job-capacity-wait.mts'
import type { WaitClock } from './post-job-placement.mts'
import { underTestRunner } from './pool-leases.mjs'
import {
  type RunResult,
  runOffloadedPostJobCommand,
  runOnPoolNodeAtRef,
  type SchedulerSpawn,
  spawnPoolScheduler,
  type UnplacedCause,
  withLocalPostJobLock,
} from './post-job-remote-offload.mts'
import { snapshotWorktree } from './worktree-snapshot.mts'

type Env = Record<string, string | undefined>
/** Inputs a `trusted-host` checker's remote copy must leave unchanged vs `--base`. */
const CHECKER_INPUTS = ['scripts', ':(top,glob)package*.json'] as const
/**
 * Billed as pool-profiles `merge-train-check` (typecheck-sized, placed in the `merge-gate` workload class so the
 * landing's own check is not held behind waiting gates); its 5-min lease TTL is stretched to the check's
 * `timeoutMs` by pool-lease-hold `holdLeaseForWork` while `remote-exec` blocks.
 */
const KERNEL_CHECK_JOB_KIND = 'merge-train-check'
/** The dispatch-row detail of a kernel check the pool never placed in its budget: an infra fault, not a verdict. */
export const KERNEL_CHECK_UNPLACED = 'kernel-check-unplaced'

/**
 * The `spawnSync` bounds of a local check: every `runLocal` that spawns the check spreads them, so a hung child is
 * killed (status null, a failed check) and the host-wide post-job lock is released.
 */
interface LocalCheckBounds {
  readonly timeout: number
  /** Never SIGTERM: a child spinning in a synchronous loop never runs its own handler for it. */
  readonly killSignal: 'SIGKILL'
}

export interface KernelCheckSpec {
  /** Lock name + telemetry label (`[A-Za-z0-9._-]`). */
  readonly label: string
  /** The git worktree the check reads (its working tree is what a remote run ships). */
  readonly cwd: string
  /** The exact local command (argv[0] = node). */
  readonly local: readonly string[]
  /** The same check as repo-relative node args (no `node`), run in the remote snapshot of `cwd`. */
  readonly remote: readonly string[]
  readonly checker: 'worktree' | 'trusted-host'
  /** Why this check must stay on this host, else null. */
  readonly pinLocal: string | null
  /** A host-custody state file the check reads (`<KOVO_STATE_DIR>/<name>`), shipped with a remote run; null: none. */
  readonly stateFile: { readonly name: string; readonly text: string } | null
  /** The check's run timeout, local (`LocalCheckBounds`) or remote; also the capacity wait's budget (from the first pick). */
  readonly timeoutMs: number
  /** The capacity wait's clock (production: post-job-placement `wallClock`). */
  readonly clock: WaitClock
  readonly env: Env
  readonly runLocal: (argv: readonly string[], cwd: string, bounds: LocalCheckBounds) => RunResult
  readonly scheduler: SchedulerSpawn
  readonly say: (line: string) => void
}

export type KernelCheckRun =
  | { readonly where: 'local' | 'remote'; readonly result: RunResult }
  | { readonly where: 'unplaced'; readonly cause: UnplacedCause; readonly reason: string }

function gitOk(cwd: string, args: readonly string[], env: Env): { ok: boolean; out: string } {
  const r = spawnSync('git', ['-C', cwd, ...args], { env, encoding: 'utf8' })
  const exit: ChildExit = r.error
    ? { kind: 'spawn_error', message: r.error.message }
    : closeExit(r.status, r.signal, '')
  // A crashed or unspawnable git provides no evidence for routing.
  const ok = foldInfraVerdict(
    childVerdict(exit, `git ${args[0]}`, code => code === 0),
    { conclusive: pass => pass, inconclusive: () => false },
  )
  return { ok, out: String(r.stdout ?? '').trim() }
}

const flagValue = (argv: readonly string[], flag: string): string | null => {
  const i = argv.indexOf(flag)
  return i >= 0 && i + 1 < argv.length ? argv[i + 1]! : null
}

type RemoteCommand = { cmd: string; extraRef: string | null } | { reason: string }

/** Resolve the exact base commit and candidate root for the remote checker. */
function remoteCommand(s: KernelCheckSpec): RemoteCommand {
  const args = [...s.remote]
  const rootAt = args.indexOf('--root')
  if (rootAt >= 0) args[rootAt + 1] = '.'
  const base = flagValue(args, '--base')
  if (base === null)
    return s.checker === 'worktree'
      ? { cmd: nodeShellCommand(args), extraRef: null }
      : { reason: 'trusted_checker_without_base' }
  const sha = gitOk(s.cwd, ['rev-parse', '--verify', '--quiet', `${base}^{commit}`], s.env)
  if (!sha.ok || !sha.out) return { reason: `base_unresolved(${base})` }
  const ancestor = gitOk(s.cwd, ['merge-base', '--is-ancestor', sha.out, 'HEAD'], s.env)
  const extraRef = ancestor.ok ? null : sha.out
  args[args.indexOf('--base') + 1] = sha.out
  if (s.checker === 'trusted-host') {
    const same = gitOk(s.cwd, ['diff', '--quiet', sha.out, '--', ...CHECKER_INPUTS], s.env)
    const extra = gitOk(
      s.cwd,
      ['ls-files', '--others', '--exclude-standard', '--', ...CHECKER_INPUTS],
      s.env,
    )
    if (!same.ok || !extra.ok || extra.out) {
      const [script, ...rest] = args
      if (!script?.startsWith('scripts/'))
        return { reason: 'checker_inputs_changed(checker outside scripts/)' }
      return { cmd: trustedBaseCommand(sha.out, script, rest), extraRef }
    }
  }
  return { cmd: nodeShellCommand(args), extraRef }
}

/**
 * `checker_inputs_changed`: the candidate edits `scripts/` or the package manifests, so its checker copy is never run.
 * The pool node checks out the landed tree at `base` in a sibling of the remote worktree,
 * uses the pool repo's dependency install, runs that checker with cwd =
 * the candidate snapshot (`--root .`), and removes the trusted checkout. Any setup failure is a nonzero exit (a failed
 * check, never a pass). Only a checker under `scripts/` (one of CHECKER_INPUTS) has a trusted copy at `base`.
 */
function trustedBaseCommand(base: string, script: string, args: readonly string[]): string {
  const t = '"$KOVO_TRUSTED_BASE"'
  const add = `git -c core.hooksPath=/dev/null worktree add -q --detach ${t} ${shellQuote(base)} >&2`
  const run = ['node', `${t}/${shellQuote(script)}`, ...args.map(shellQuote)].join(' ')
  return (
    `KOVO_TRUSTED_BASE="$(cd .. && pwd)/kovo-trusted-base-$$"; ${add} || exit $?; ` +
    `trap 'rc=$?; git worktree remove --force ${t} >&2 || exit ${INFRA_FAULT_EXIT}; exit "$rc"' EXIT; ` +
    `[ -n "$KOVO_REPO_DIR" ] && ln -s "$KOVO_REPO_DIR/node_modules" ${t}/node_modules && ${run}`
  )
}

/** `cmd` with `KOVO_STATE_DIR` = a scratch state root on the node holding only `file`; it is removed after. */
function withStateFile(
  file: { readonly name: string; readonly text: string },
  cmd: string,
): string {
  const packed = shellQuote(gzipSync(file.text).toString('base64'))
  return (
    `KOVO_STATE_DIR="$(mktemp -d)" || exit ${INFRA_FAULT_EXIT}; export KOVO_STATE_DIR; ` +
    `trap 'rm -rf "$KOVO_STATE_DIR"' EXIT; ` +
    `printf %s ${packed} | base64 -d | gunzip > "$KOVO_STATE_DIR"/${shellQuote(file.name)} || exit ${INFRA_FAULT_EXIT}; ${cmd}`
  )
}

const unframe = (r: RunResult): RunResult => unframeOutput(r, 'remote kernel check')

/** Run one kernel check: remote when `local` is disabled and the remote run is provably identical (module doc). */
export function runKernelCheck(s: KernelCheckSpec): KernelCheckRun {
  try {
    const runHere = () =>
      s.runLocal(s.local, s.cwd, { timeout: s.timeoutMs, killSignal: 'SIGKILL' })
    const command = {
      label: s.label,
      cwd: s.cwd,
      writes: [],
      jobKind: KERNEL_CHECK_JOB_KIND,
      requiredCap: null,
      wait: null,
      jobId: newPoolJobId(),
      timeoutMs: s.timeoutMs,
      env: s.env,
      runLocal: runHere,
      scheduler: s.scheduler,
      say: s.say,
    }
    const registry = registryParked(s.env)
    if (registry.kind === 'unreadable') throw new Error(registry.why)
    if (registry.kind === 'open') {
      const out = runOffloadedPostJobCommand({ ...command, argv: s.local })
      return out.where === 'remote' ? { where: 'remote', result: unframe(out.result) } : out
    }
    if (s.pinLocal !== null) {
      const cmd = JSON.stringify(s.remote.join(' '))
      s.say(`POST_JOB_OFFLOAD host=local cmd=${cmd} reason=pinned_local(${s.pinLocal})`)
      return { where: 'local', result: withLocalPostJobLock(s.label, runHere, s.env) }
    }
    const route = remoteCommand(s)
    if ('reason' in route) return { where: 'unplaced', cause: 'routing', reason: route.reason }
    const argv = framedRemoteArgv(s.stateFile ? withStateFile(s.stateFile, route.cmd) : route.cmd)
    const transport = s.scheduler
    const extraRef = route.extraRef
    // Preserve the shared transport's identity check that disarms SSH in test processes.
    const testTransport =
      transport === spawnPoolScheduler && (underTestRunner() || underTestRunner(s.env, []))
    const scheduler: SchedulerSpawn =
      extraRef === null || testTransport
        ? transport
        : (args, opts) =>
            transport(args[0] === 'remote-exec' ? [...args, '--extra-ref', extraRef] : args, opts)
    const remote = { ...command, argv, scheduler }
    const status = gitOk(s.cwd, ['status', '--porcelain', '--untracked-files=normal'], s.env)
    const head = gitOk(s.cwd, ['rev-parse', '--verify', 'HEAD'], s.env)
    if (!status.ok || !head.ok || !head.out)
      return { where: 'unplaced', cause: 'routing', reason: 'candidate worktree state unreadable' }
    const baseRef = status.out ? snapshotWorktree(s.cwd, s.env) : head.out
    const wait = { ...s, jobKind: KERNEL_CHECK_JOB_KIND }
    const out = offloadWithCapacityWait(wait, held =>
      runOnPoolNodeAtRef({ ...remote, baseRef, wait: held }),
    )
    return out.where === 'remote' ? { where: 'remote', result: unframe(out.result) } : out
  } catch (err) {
    return {
      where: 'unplaced',
      cause: 'routing',
      reason: `kernel check routing failed: ${(err as Error)?.message ?? err}`,
    }
  }
}

/** A kernel check nobody ran (the wait budget spent, or no pool answer): no verdict exists, so no caller may read one. */
export class KernelCheckUnplacedError extends Error {
  readonly reason: string
  constructor(reason: string) {
    super(`kernel check not run (${reason}); failing closed`)
    this.name = 'KernelCheckUnplacedError'
    this.reason = reason
  }
}

/**
 * A run as one RunResult: a `routing` miss folds into status null (a failed check, never a pass); a `capacity` miss
 * throws KernelCheckUnplacedError (an infra fault the caller settles via `settleKernelCheckUnplaced`, never a pass).
 */
export function kernelCheckResult(run: KernelCheckRun): RunResult {
  if (run.where !== 'unplaced') return run.result
  if (run.cause === 'capacity') throw new KernelCheckUnplacedError(run.reason)
  return {
    status: null,
    stdout: '',
    stderr: `kernel check not run (${run.reason}); failing closed`,
  }
}

/** `kernelCheckResult(runKernelCheck(s))`: one check as one RunResult (a spent capacity wait throws). */
export const runKernelCheckResult = (s: KernelCheckSpec): RunResult =>
  kernelCheckResult(runKernelCheck(s))

/** A failed review chain whose kernel check never ran: the infra-fault detail, never `kernel-review-failed`. */
export interface KernelCheckUnplacedFailure {
  readonly ok: false
  readonly detail: typeof KERNEL_CHECK_UNPLACED
  readonly reason: string
}

/** `chain()`, or the `kernel-check-unplaced` failure when one of its kernel checks threw KernelCheckUnplacedError. */
export function settleKernelCheckUnplaced<T>(
  chain: () => T,
  stream: string,
  say: (line: string) => void,
): T | KernelCheckUnplacedFailure {
  try {
    return chain()
  } catch (err) {
    if (!(err instanceof KernelCheckUnplacedError)) throw err
    say(
      `[kovo-dispatch] KERNEL_CHECK_UNPLACED job=${stream} reason=${JSON.stringify(err.reason)} (infra fault, not a verdict)`,
    )
    return { ok: false, detail: KERNEL_CHECK_UNPLACED, reason: err.reason }
  }
}

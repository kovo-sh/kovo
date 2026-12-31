/**
 * Heavy-script offload: the coordinator's own heavy `node scripts/...` children (the hourly C103 recall fuzzer, the
 * daily BL heuristic ratchet, the R3-05 kernel checks) leave a dispatcher host whose compute-pool registry parks
 * `local` (`disabled: true`), through post-job-remote-offload.mts `runOnPoolNodeAtRef` at an existing commit:
 *
 *  - `local` enabled / pool off (post-job-remote-offload `isLocalNodeDisabled` false): the script runs here, held
 *    under the host-wide `withLocalPostJobLock(label)` (concurrency 1), exactly as every other local post-job check.
 *  - `local` disabled: the script runs on a picked pool node (`pool-scheduler.mjs pick --exclude-node local` +
 *    `remote-exec --base-ref <commit>`), never here. An unplaced pick or an unreachable remote is `unplaced` (no local
 *    fallback): the caller fails closed, never reads it as a pass.
 *
 * `remote-exec --json` routes the remote job's stdout to its stderr, so a remote run prints the script's stdout as
 * ONE base64 frame line (`framedRemoteArgv`) that `unframe` decodes back; a missing frame is no verdict (status null).
 */
import {
  isLocalNodeDisabled,
  type RunResult,
  runOnPoolNodeAtRef,
  type SchedulerSpawn,
  type UnplacedCause,
  withLocalPostJobLock,
} from './post-job-remote-offload.mts'
import { shellQuote } from './shell-quote.mts'

type Env = Record<string, string | undefined>
const STDOUT_FRAME = 'KOVO_REMOTE_STDOUT_B64 '

/** `node <args...>` as one POSIX shell command (each arg single-quoted). */
export const nodeShellCommand = (args: readonly string[]): string =>
  ['node', ...args.map(shellQuote)].join(' ')

/** `sh -c` running the shell command `cmd`, then its stdout as one base64 frame line; exits with `cmd`'s code. */
export function framedRemoteArgv(cmd: string): string[] {
  const frame = `printf '%s%s\\n' ${shellQuote(STDOUT_FRAME)} "$(printf '%s' "$out" | base64 | tr -d '\\n')"`
  return ['sh', '-c', `rc=0; out=$(${cmd}) || rc=$?; ${frame}; exit "$rc"`]
}

/** The framed command's own stdout from its frame line; a missing frame is no verdict (status null). */
export function unframe(r: RunResult, what: string): RunResult {
  const line = `${r.stderr}\n${r.stdout}`
    .split('\n')
    .filter(l => l.startsWith(STDOUT_FRAME))
    .pop()
  if (line === undefined)
    return { status: null, stdout: '', stderr: `${r.stderr}\n${what}: no stdout frame` }
  const stdout = Buffer.from(line.slice(STDOUT_FRAME.length).trim(), 'base64').toString('utf8')
  return { status: r.status, stdout, stderr: r.stderr }
}

export interface HeavyScriptRun {
  /** Lock name + telemetry label (`[A-Za-z0-9._-]`). */
  readonly label: string
  /** The git checkout the script runs in (locally), and whose repo ships `baseRef` to the pool node. */
  readonly cwd: string
  /** The existing commit of `cwd`'s repo a remote run checks out (the bytes the local run would read). */
  readonly baseRef: string
  /** Repo-relative node args, script first (`scripts/x.mts --flag`). */
  readonly args: readonly string[]
  /** Repo-relative files the script writes: a remote run copies each back into `cwd`. */
  readonly writes: readonly string[]
  /** pool-profiles job kind the remote pick is billed as. */
  readonly jobKind: string
  /** The remote run's wall budget (also its placement-lease hold); must be > 0. */
  readonly timeoutMs: number
  readonly env: Env
  /** Runs `argv` (`[process.execPath, ...args]`) in `cwd` on this host. */
  readonly runLocal: (argv: readonly string[], cwd: string) => RunResult
  readonly scheduler: SchedulerSpawn
  readonly say: (line: string) => void
}

export type HeavyScriptOutcome =
  | { readonly where: 'local'; readonly result: RunResult }
  | {
      readonly where: 'remote'
      readonly node: string
      readonly host: string
      readonly result: RunResult
    }
  | { readonly where: 'unplaced'; readonly cause: UnplacedCause; readonly reason: string }

/** Run one heavy script here (`local` enabled, locked) or on a pool node (`local` disabled; see the module doc). */
export function runHeavyScript(o: HeavyScriptRun): HeavyScriptOutcome {
  if (!isLocalNodeDisabled(undefined, o.env)) {
    o.say(
      `POST_JOB_OFFLOAD host=local cmd=${JSON.stringify(['node', ...o.args].join(' '))} reason=local_enabled`,
    )
    const argv = [process.execPath, ...o.args]
    return {
      where: 'local',
      result: withLocalPostJobLock(o.label, () => o.runLocal(argv, o.cwd), o.env),
    }
  }
  const out = runOnPoolNodeAtRef({
    label: o.label,
    cwd: o.cwd,
    baseRef: o.baseRef,
    argv: framedRemoteArgv(nodeShellCommand(o.args)),
    writes: o.writes,
    jobKind: o.jobKind,
    requiredCap: null,
    wait: null,
    timeoutMs: o.timeoutMs,
    env: o.env,
    scheduler: o.scheduler,
    say: o.say,
  })
  return out.where === 'remote' ? { ...out, result: unframe(out.result, o.label) } : out
}

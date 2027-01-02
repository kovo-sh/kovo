/**
 * Command line of run-batch (`scripts/run-batch.mjs`): its exit codes, defaults and time limits, the usage text, and
 * argv / `--jobs-file` parsing into validated jobs (`parseArgs`).
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  CODEX_SPILL_SATURATED_MS,
  type HeadroomSpill,
  parseNodeScopeFields,
} from './codex-headroom-spill.mts'
import { DEFAULT_JOB_KIND, JOB_PROFILES } from './pool-profiles.mjs'
import { validateRemoteRepoDir } from './pool-registry.mts'
import {
  DEFAULT_REMOTE_REPO_DIR,
  normalizeExtraRefs,
  validateBranchName,
} from './pool-remote-script.mts'
import { jobPriorityField } from './run-batch-admission.mjs'
import { type BundleJob, resolveRemoteBundleConfig } from './run-batch-remote-bundle.mts'
import { FAILED_TAIL_LINES, HANDOFF_EXIT_CODE } from '../run-batch-report.mts'

export const USAGE_EXIT_CODE = 2
export const KILL_GRACE_MS = 3000
export const TIMEOUT_EXIT_CODE = 124
export const MAX_JOB_TIMEOUT_SEC = 7 * 24 * 3600
/** At batch end, wait at most this long for still-running --on-job-done hooks before exiting. */
export const HOOK_DRAIN_MS = 30_000
export const POOL_MODES = Object.freeze(['auto', 'local', 'remote', 'off'])
export const DEFAULT_POOL_POLL_SEC = 5
/** Reuse one pool probe for launches within this window (inflight accounting covers new jobs). */
export const POOL_PROBE_TTL_MS = 2000
/** Exit code of a job no pool node can ever run (capability missing / every node offline). */
export const POOL_UNAVAILABLE_EXIT_CODE = 69

export const USAGE = `Usage: node scripts/run-batch.mjs [options] --job '<name>=<shell command>' [--job ...] [--jobs-file <json>]

Run jobs in parallel; print ONE summary table when all are done (one coordinator wakeup per batch).

Options:
  --job '<name>=<cmd>'   A job (bash -c <cmd>, cwd = current dir). Repeatable.
  --jobs-file <path>     JSON array of {"name", "cmd", "cwd"?, "kind"?, "remoteCmd"?, "remoteBundle"?,
                         "remoteBranch"?, "remoteBaseRef"?, "remoteExtraRefs"?, "remoteRepoDir"?, "repoDir"?, "lightweight"?, "cpuFloor"?, "priority"?,
                         "nodes"?, "spill"?}.
                         nodes: pool node names the job may run on. spill {afterMs, cmd, kind, nodes, from, to}: once the
                         job's nodes stayed out of headroom > afterMs (kovo-dispatch: ${CODEX_SPILL_SATURATED_MS / 1000}s), run it as cmd/kind on
                         spill.nodes if one admits it (CODEX_HEADROOM_SPILL, lib/codex-headroom-spill.mts).
                         lightweight (thin driver, e.g. kovo-dispatch --mode ops) never waits on pool capacity;
                         cpuFloor (a session resumed on its pinned node) never waits for CPU headroom alone.
                         priority (critical|high|normal|low or p0..p3; default normal): admission order when saturated.
                         remoteCmd (run locally with KOVO_POOL_HOST set) takes precedence on remote nodes;
                         otherwise a remote bundle target dispatches via git bundle over SSH and pulls back
                         resulting branch commits via git bundle on exit 0.
  --remote-repo-dir <d>  Enable git-bundle SSH dispatch for jobs without remoteCmd into this remote repo dir
                         (per-job remoteBundle uses the node's compute-pool repoDir, else KOVO_REMOTE_REPO_DIR,
                         else ${DEFAULT_REMOTE_REPO_DIR}).
  --max-parallel <n>     Hard cap on concurrently running jobs, in every --pool mode (never selects a mode).
  --pool <mode>          auto | local | remote | off. Default: auto, or off under KOVO_POOL_OFF=1
                         (an explicit --pool always wins).
                         Launch pacing follows live + predicted headroom from scripts/pool-scheduler.mjs:
                         a job starts on the node with the highest headroom, and the batch waits while
                         every eligible node is saturated (<15%). A batch with nothing running always
                         starts its next job. local = this host only; remote = remote nodes only (every
                         job needs remoteCmd); auto = local, plus remote nodes for jobs with remoteCmd. A registry
                         that disables local leaves auto remote-only (local-only jobs: LOCAL_DISABLED, exit ${POOL_UNAVAILABLE_EXIT_CODE}).
  --job-kind <kind>      Predicted cost profile for jobs without their own "kind" (default: ${DEFAULT_JOB_KIND}):
                         ${Object.keys(JOB_PROFILES).join(' | ')}.
  --pool-poll-sec <n>    Re-probe interval while the pool is saturated (default: ${DEFAULT_POOL_POLL_SEC}).
  --on-job-done <cmd>    Run \`sh -c <cmd>\` as soon as EACH job finishes (non-blocking; env JOB_NAME,
                         JOB_EXIT, JOB_LOG, JOB_DUR_SEC). Hook output goes to stderr; hook failures never
                         change the batch exit code. The batch waits <= ${HOOK_DRAIN_MS / 1000}s for hooks at the end.
                         Jobs killed by a signal get no hook (they appear in the table).
  --job-timeout-sec <n>  Kill a job still running after n seconds (process group SIGTERM, then SIGKILL
                         after ${KILL_GRACE_MS / 1000}s+, longer to rescue/checkpoint workers); exits ${TIMEOUT_EXIT_CODE}. Default: the
                         kind's hang ceiling (lease-hang-policy.mts), killing only a job with zero log growth.
  --log-dir <dir>        Per-job log dir (default: $KOVO_DISPATCH_LOG_DIR or
                         \${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs).
  -h, --help             Show this help.

Output: table NAME | EXIT | DUR | LAST (status line or last non-empty output line) | LOG,
then the last <= ${FAILED_TAIL_LINES} log lines of each failed job. A job exiting ${HANDOFF_EXIT_CODE} prints
[run-batch] HANDOFF_IMMEDIATE job=<name> exit=${HANDOFF_EXIT_CODE} dur=<dur> log=<log> to stderr right away.
Pool env per job: KOVO_POOL_NODE, KOVO_POOL_HOST (empty locally), KOVO_POOL_REMOTE (0|1), KOVO_POOL_JOB_KIND.
A job no pool node can run exits ${POOL_UNAVAILABLE_EXIT_CODE}; a [run-batch] POOL_REFUSED line before the table
names each node's refusal. Tests pin probes with KOVO_POOL_PROBE_FIXTURE (pool-scheduler.mjs). Pool config: KOVO_COMPUTE_POOL or ~/.config/kovo/compute-pool.json.
Exit: 0 all ok; else first failing exit code; ${HANDOFF_EXIT_CODE} if the only non-zero exits are ${HANDOFF_EXIT_CODE}; ${USAGE_EXIT_CODE} usage error.
SIGTERM/SIGINT kill every job's process group.
`

export class BatchUsageError extends Error {}

/** One job as given (`--job`, or a `--jobs-file` entry): nothing is validated yet. */
type RawJob = Readonly<Record<string, unknown>>
type ParsedJob = BundleJob & {
  readonly lightweight?: true
  readonly cpuFloor?: true
  readonly priority?: string
  readonly nodes?: readonly string[]
  readonly spill?: HeadroomSpill
}
type BatchOptions = {
  readonly jobs: ParsedJob[]
  maxParallel: number
  logDir: string | undefined
  onJobDone: string | undefined
  jobTimeoutSec: number | undefined
  help: boolean
  pool?: string
  jobKind?: string
  poolPollSec?: number
  remoteRepoDir?: string
}

/** `err`'s message, or `err` itself when it has none. */
const errorText = (err: unknown): unknown => (err as Error | undefined)?.message ?? err

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

function addJob(jobs: ParsedJob[], job: RawJob | null | undefined): void {
  if (!job || typeof job.name !== 'string' || !NAME_RE.test(job.name)) {
    throw new BatchUsageError(
      `invalid job name ${JSON.stringify(job?.name)} (use [A-Za-z0-9._-], max 64)`,
    )
  }
  if (typeof job.cmd !== 'string' || !job.cmd.trim())
    throw new BatchUsageError(`job "${job.name}" has an empty command`)
  if (job.cwd !== undefined && (typeof job.cwd !== 'string' || !job.cwd.trim()))
    throw new BatchUsageError(`job "${job.name}" has an invalid cwd`)
  if (jobs.some(j => j.name === job.name))
    throw new BatchUsageError(`duplicate job name "${job.name}"`)
  if (job.kind !== undefined && !Object.hasOwn(JOB_PROFILES, job.kind as string))
    throw new BatchUsageError(`job "${job.name}" has an unknown kind ${JSON.stringify(job.kind)}`)
  if (job.remoteCmd !== undefined && (typeof job.remoteCmd !== 'string' || !job.remoteCmd.trim()))
    throw new BatchUsageError(`job "${job.name}" has an empty remoteCmd`)
  if (job.remoteBundle !== undefined && typeof job.remoteBundle !== 'boolean')
    throw new BatchUsageError(`job "${job.name}" has a non-boolean remoteBundle`)
  if (job.remoteBranch !== undefined) {
    try {
      validateBranchName(job.remoteBranch)
    } catch (err) {
      throw new BatchUsageError(`job "${job.name}": ${errorText(err)}`)
    }
  }
  if (
    job.remoteBaseRef !== undefined &&
    (typeof job.remoteBaseRef !== 'string' || !job.remoteBaseRef.trim())
  ) {
    throw new BatchUsageError(`job "${job.name}" has an invalid remoteBaseRef`)
  }
  if (job.remoteRepoDir !== undefined) {
    try {
      validateRemoteRepoDir(job.remoteRepoDir)
    } catch (err) {
      throw new BatchUsageError(`job "${job.name}": ${errorText(err)}`)
    }
  }
  if (job.lightweight !== undefined && typeof job.lightweight !== 'boolean') {
    throw new BatchUsageError(`job "${job.name}" has a non-boolean lightweight`)
  }
  if (job.cpuFloor !== undefined && typeof job.cpuFloor !== 'boolean')
    throw new BatchUsageError(`job "${job.name}" has a non-boolean cpuFloor`)
  if (job.repoDir !== undefined && (typeof job.repoDir !== 'string' || !job.repoDir.trim())) {
    throw new BatchUsageError(`job "${job.name}" has an invalid repoDir`)
  }
  const named = job as RawJob & { readonly name: string }
  jobs.push({
    name: job.name,
    cmd: job.cmd,
    ...(job.cwd ? { cwd: resolve(job.cwd) } : {}),
    ...(job.kind ? { kind: job.kind as string } : {}),
    ...(job.remoteCmd ? { remoteCmd: job.remoteCmd } : {}),
    ...(job.remoteBundle !== undefined ? { remoteBundle: job.remoteBundle } : {}),
    ...(job.remoteBranch ? { remoteBranch: job.remoteBranch as string } : {}),
    ...(job.remoteBaseRef ? { remoteBaseRef: job.remoteBaseRef } : {}),
    ...(job.remoteExtraRefs !== undefined ? { remoteExtraRefs: extraRefsOf(job) } : {}),
    ...(job.remoteRepoDir ? { remoteRepoDir: job.remoteRepoDir as string } : {}),
    ...(job.repoDir ? { repoDir: resolve(job.repoDir) } : {}),
    ...(job.lightweight ? { lightweight: true } : {}),
    ...(job.cpuFloor ? { cpuFloor: true } : {}),
    ...jobPriorityField(named, BatchUsageError),
    ...parseNodeScopeFields(named, Object.keys(JOB_PROFILES), BatchUsageError),
  })
}

/** `remoteExtraRefs` (kovo-dispatch `--extra-ref`): validated by pool-scheduler's own grammar. */
function extraRefsOf(job: RawJob): string[] {
  try {
    return normalizeExtraRefs(job.remoteExtraRefs)
  } catch (err) {
    throw new BatchUsageError(`job "${job.name}": ${errorText(err)}`)
  }
}

/**
 * Unless `--pool` is explicit, `KOVO_POOL_OFF=1` (verify.yml sets it) defaults to `--pool off`: an
 * unreachable remote pool node would otherwise cost every batch an SSH ConnectTimeout before the first launch.
 */
export function poolOffByEnv(env: Readonly<Record<string, string | undefined>>): boolean {
  return env.KOVO_POOL_OFF === '1'
}

/**
 * Parse argv (without node/script). `readFile` and `env` are injectable; `env` defaults to `{}` so
 * parsing stays pure (main() passes process.env).
 */
export function parseArgs(
  argv: readonly string[],
  {
    readFile = p => readFileSync(p, 'utf8'),
    env = {},
  }: {
    readonly readFile?: (path: string) => string
    readonly env?: Readonly<Record<string, string | undefined>>
  } = {},
): BatchOptions {
  const opts: BatchOptions = {
    jobs: [],
    maxParallel: Infinity,
    logDir: undefined,
    onJobDone: undefined,
    jobTimeoutSec: undefined,
    help: false,
  }
  const value = (i: number, flag: string): string => {
    if (i + 1 >= argv.length) throw new BatchUsageError(`${flag} requires a value`)
    return argv[i + 1]
  }
  for (let i = 0; i < argv.length; i++) {
    let raw = argv[i]
    let inline: string | undefined
    if (raw.startsWith('--') && raw.includes('=') && !raw.startsWith('--job=')) {
      inline = raw.slice(raw.indexOf('=') + 1)
      raw = raw.slice(0, raw.indexOf('='))
    } else if (raw.startsWith('--job=')) {
      inline = raw.slice('--job='.length)
      raw = '--job'
    }
    const take = () => (inline !== undefined ? inline : value(i++, raw))
    switch (raw) {
      case '-h':
      case '--help':
        opts.help = true
        break
      case '--max-parallel': {
        const v = take()
        if (!/^[1-9]\d{0,3}$/.test(v))
          throw new BatchUsageError(`--max-parallel must be a positive integer (got "${v}")`)
        opts.maxParallel = Number(v)
        break
      }
      case '--pool': {
        const v = take()
        if (!POOL_MODES.includes(v))
          throw new BatchUsageError(`--pool must be one of ${POOL_MODES.join('|')} (got "${v}")`)
        opts.pool = v
        break
      }
      case '--job-kind': {
        const v = take()
        if (!Object.hasOwn(JOB_PROFILES, v))
          throw new BatchUsageError(
            `--job-kind must be one of ${Object.keys(JOB_PROFILES).join('|')} (got "${v}")`,
          )
        opts.jobKind = v
        break
      }
      case '--pool-poll-sec': {
        const v = take()
        if (!/^[1-9]\d{0,3}$/.test(v))
          throw new BatchUsageError(`--pool-poll-sec must be an integer 1..9999 (got "${v}")`)
        opts.poolPollSec = Number(v)
        break
      }
      case '--remote-repo-dir': {
        const v = take()
        try {
          validateRemoteRepoDir(v)
        } catch (err) {
          throw new BatchUsageError(`--remote-repo-dir: ${errorText(err)}`)
        }
        opts.remoteRepoDir = v
        break
      }
      case '--log-dir':
        opts.logDir = take()
        break
      case '--on-job-done': {
        const v = take()
        if (!v.trim()) throw new BatchUsageError('--on-job-done requires a non-empty command')
        opts.onJobDone = v
        break
      }
      case '--job-timeout-sec': {
        const v = take()
        if (!/^[1-9]\d{0,6}$/.test(v) || Number(v) > MAX_JOB_TIMEOUT_SEC) {
          throw new BatchUsageError(
            `--job-timeout-sec must be an integer 1..${MAX_JOB_TIMEOUT_SEC} (got "${v}")`,
          )
        }
        opts.jobTimeoutSec = Number(v)
        break
      }
      case '--job': {
        const spec = take()
        const eq = spec.indexOf('=')
        if (eq <= 0) throw new BatchUsageError(`--job expects '<name>=<command>' (got "${spec}")`)
        addJob(opts.jobs, { name: spec.slice(0, eq), cmd: spec.slice(eq + 1) })
        break
      }
      case '--jobs-file': {
        const path = take()
        let list
        try {
          list = JSON.parse(readFile(resolve(path)))
        } catch (err) {
          throw new BatchUsageError(`cannot read --jobs-file ${path}: ${errorText(err)}`)
        }
        if (!Array.isArray(list))
          throw new BatchUsageError(`--jobs-file ${path} must be a JSON array of {name, cmd, cwd?}`)
        for (const job of list) addJob(opts.jobs, job)
        break
      }
      default:
        throw new BatchUsageError(
          raw.startsWith('-') ? `unknown option ${raw}` : `unexpected argument "${raw}"`,
        )
    }
  }
  if (!opts.help && opts.jobs.length === 0)
    throw new BatchUsageError('at least one --job or --jobs-file entry is required')
  opts.pool ??= poolOffByEnv(env) ? 'off' : 'auto'
  if (opts.pool === 'remote') {
    const local = opts.jobs
      .filter(j => !j.remoteCmd && !resolveRemoteBundleConfig(j, opts))
      .map(j => j.name)
    if (local.length) {
      throw new BatchUsageError(
        `--pool remote needs a remoteCmd or remote bundle target (--remote-repo-dir / remoteBundle / remoteBranch) for every job; missing: ${local.join(', ')}`,
      )
    }
  }
  return opts
}

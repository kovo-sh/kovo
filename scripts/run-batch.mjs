#!/usr/bin/env node
/**
 * run-batch: run N shell jobs in parallel and exit ONCE with ONE compact summary table.
 *
 * Built for token-frugal coordinators: a background task wakes its coordinator with the task's
 * stdout, so one wakeup per worker (and every worker's raw output) is expensive. run-batch runs
 * the whole batch as a single task: each job's stdout+stderr goes to its own log file (outside the
 * repo), and the only stdout is a table of name / exit / duration / status line / log path, plus
 * the last <= 10 log lines of each failed job.
 *
 * Status line = the job's last `[<tool>] DONE ...` line (dispatch-worker summary) or
 * `merge-stream: <STATUS> ...` line when present, else its last non-empty output line.
 *
 * Streaming (observers never wait for the slowest sibling):
 *  - `--on-job-done <cmd>` runs `sh -c <cmd>` the moment EACH job finishes (env JOB_NAME, JOB_EXIT,
 *    JOB_LOG, JOB_DUR_SEC), concurrently with the still-running jobs; its output goes to stderr.
 *  - A job exiting 42 (dispatch-worker safety-stop handoff) immediately prints
 *    `[run-batch] HANDOFF_IMMEDIATE job=<name> exit=42 dur=<dur> log=<log>` to stderr.
 *  - `--job-timeout-sec <n>` kills a wedged job's process group (SIGTERM, then SIGKILL) -> exit 124.
 *
 * Load-aware pacing (`--pool auto|local|remote`, default `auto` unless CI or KOVO_POOL_OFF=1):
 * instead of a blind static cap, each launch is one `pool-leases.json` v2 transaction
 * (scripts/lib/run-batch-leases.mjs): `selectNode` over live + predicted headroom with every process's
 * live leases folded in, recording the job's lease atomically (renewed while it runs, released on exit).
 * When every eligible node is saturated the batch waits (admission backpressure) and re-probes every
 * `--pool-poll-sec`; the progress floor (POOL_FLOOR) starts one job only when NO live lease of any
 * process holds an eligible node (wait/re-probe/admit status lines and `lightweight` jobs, which never
 * wait on capacity: scripts/lib/run-batch-admission.mjs). Jobs run with KOVO_POOL_NODE / KOVO_POOL_HOST /
 * KOVO_POOL_REMOTE / KOVO_POOL_JOB_KIND in their env. Remote placement uses either a job's explicit
 * `remoteCmd`, or secret-free git-bundle SSH dispatch via `scripts/pool-scheduler.mjs remote-exec`
 * (pulling back resulting branch commits via git bundle on exit 0) when a remote bundle target is
 * configured (`--remote-repo-dir`, or per-job `remoteBundle`/`remoteBranch`/`remoteRepoDir`).
 * Jobs without `remoteCmd` or a remote bundle target cleanly stay local.
 *
 * Zero dependencies. Exit code: 0 when every job exited 0; otherwise the first failing job's exit
 * code (in completion order); 42 when the only non-zero exits are 42 (dispatch-worker handoffs).
 */

import { closeSync, mkdirSync, openSync, readFileSync, readSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolveLocalPath } from './lib/kovo-paths.mts'
import { parseProgressHeartbeats, timeoutKillGraceMs } from './lib/kovo-dispatch-timeout-rescue.mjs'
import { ProcessGroupSet, signalGroup } from './lib/process-group-reaper.mts'
import { installHangupAsTerm, sweepGroupOnExit } from './lib/dispatch-teardown.mts'
import {
  DEFAULT_JOB_KIND,
  CAPACITY_WAIT_REASONS,
  DEFAULT_REMOTE_REPO_DIR,
  JOB_PROFILES,
  PoolConfigError,
  REMOTE_UNREACHABLE_EXIT_CODE,
  loadPoolConfig,
  normalizeExtraRefs,
  validateBranchName,
  validateRemoteRepoDir,
} from './pool-scheduler.mjs'
import { createInflightLedger, LEDGER_ERROR_REASON } from './lib/run-batch-leases.mjs'
import { armJobDeadline } from './lib/lease-hang-policy.mts'
import { isLocalDisabledRefusal, rehomeLeaseToLocal } from './lib/pool-lease-rehome.mts'
import { createPoolPlanner as createPoolPlannerFor, createPoolProbeCache } from './lib/run-batch-pool-planner.mts'
import { CODEX_SPILL_SATURATED_MS, enterSpill, parseNodeScopeFields, spillDue, spillLine } from './lib/codex-headroom-spill.mts'
import { ADMISSION_WAIT_REASONS, admitPending, createAdmissionBoard, createWaitReporter, jobPriorityField, poolRefusalLine } from './lib/run-batch-admission.mjs'

export { createInflightLedger, createPoolProbeCache } // shared across concurrent batches (kovo-dispatch --dag)

const POOL_SCHEDULER_SCRIPT = fileURLToPath(new URL('./pool-scheduler.mjs', import.meta.url))

export const HANDOFF_EXIT_CODE = 42
export const USAGE_EXIT_CODE = 2
export const FAILED_TAIL_LINES = 10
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
const STATUS_LINE_RE = /^(?:\[[\w.-]+\] DONE\b|merge-stream: [A-Z_]+\b)/

export const USAGE = `Usage: node scripts/run-batch.mjs [options] --job '<name>=<shell command>' [--job ...] [--jobs-file <json>]

Run jobs in parallel; print ONE summary table when all are done (one coordinator wakeup per batch).

Options:
  --job '<name>=<cmd>'   A job (bash -c <cmd>, cwd = current dir). Repeatable.
  --jobs-file <path>     JSON array of {"name", "cmd", "cwd"?, "kind"?, "remoteCmd"?, "remoteBundle"?,
                         "remoteBranch"?, "remoteBaseRef"?, "remoteExtraRefs"?, "remoteRepoDir"?, "repoDir"?, "lightweight"?, "priority"?,
                         "nodes"?, "spill"?}.
                         nodes: pool node names the job may run on. spill {afterMs, cmd, kind, nodes, from, to}: once the
                         job's nodes stayed out of headroom > afterMs (kovo-dispatch: ${CODEX_SPILL_SATURATED_MS / 1000}s), run it as cmd/kind on
                         spill.nodes if one admits it (CODEX_HEADROOM_SPILL, lib/codex-headroom-spill.mts).
                         lightweight (thin driver, e.g. kovo-dispatch --mode ops) never waits on pool capacity.
                         priority (critical|high|normal|low or p0..p3; default normal): admission order when saturated.
                         remoteCmd (run locally with KOVO_POOL_HOST set) takes precedence on remote nodes;
                         otherwise a remote bundle target dispatches via git bundle over SSH and pulls back
                         resulting branch commits via git bundle on exit 0.
  --remote-repo-dir <d>  Enable git-bundle SSH dispatch for jobs without remoteCmd into this remote repo dir
                         (per-job remoteBundle uses the node's compute-pool repoDir, else KOVO_REMOTE_REPO_DIR,
                         else ${DEFAULT_REMOTE_REPO_DIR}).
  --max-parallel <n>     Hard cap on concurrently running jobs, in every --pool mode (never selects a mode).
  --pool <mode>          auto | local | remote | off. Default: auto, or off under CI (CI=true|1) or
                         KOVO_POOL_OFF=1 (an explicit --pool always wins).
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

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

function addJob(jobs, job) {
  if (!job || typeof job.name !== 'string' || !NAME_RE.test(job.name)) {
    throw new BatchUsageError(`invalid job name ${JSON.stringify(job?.name)} (use [A-Za-z0-9._-], max 64)`)
  }
  if (typeof job.cmd !== 'string' || !job.cmd.trim()) throw new BatchUsageError(`job "${job.name}" has an empty command`)
  if (job.cwd !== undefined && (typeof job.cwd !== 'string' || !job.cwd.trim())) throw new BatchUsageError(`job "${job.name}" has an invalid cwd`)
  if (jobs.some((j) => j.name === job.name)) throw new BatchUsageError(`duplicate job name "${job.name}"`)
  if (job.kind !== undefined && !Object.hasOwn(JOB_PROFILES, job.kind)) throw new BatchUsageError(`job "${job.name}" has an unknown kind ${JSON.stringify(job.kind)}`)
  if (job.remoteCmd !== undefined && (typeof job.remoteCmd !== 'string' || !job.remoteCmd.trim())) throw new BatchUsageError(`job "${job.name}" has an empty remoteCmd`)
  if (job.remoteBundle !== undefined && typeof job.remoteBundle !== 'boolean') throw new BatchUsageError(`job "${job.name}" has a non-boolean remoteBundle`)
  if (job.remoteBranch !== undefined) {
    try {
      validateBranchName(job.remoteBranch)
    } catch (err) {
      throw new BatchUsageError(`job "${job.name}": ${err?.message ?? err}`)
    }
  }
  if (job.remoteBaseRef !== undefined && (typeof job.remoteBaseRef !== 'string' || !job.remoteBaseRef.trim())) {
    throw new BatchUsageError(`job "${job.name}" has an invalid remoteBaseRef`)
  }
  if (job.remoteRepoDir !== undefined) {
    try {
      validateRemoteRepoDir(job.remoteRepoDir)
    } catch (err) {
      throw new BatchUsageError(`job "${job.name}": ${err?.message ?? err}`)
    }
  }
  if (job.lightweight !== undefined && typeof job.lightweight !== 'boolean') {
    throw new BatchUsageError(`job "${job.name}" has a non-boolean lightweight`)
  }
  if (job.repoDir !== undefined && (typeof job.repoDir !== 'string' || !job.repoDir.trim())) {
    throw new BatchUsageError(`job "${job.name}" has an invalid repoDir`)
  }
  jobs.push({
    name: job.name,
    cmd: job.cmd,
    ...(job.cwd ? { cwd: resolve(job.cwd) } : {}),
    ...(job.kind ? { kind: job.kind } : {}),
    ...(job.remoteCmd ? { remoteCmd: job.remoteCmd } : {}),
    ...(job.remoteBundle !== undefined ? { remoteBundle: job.remoteBundle } : {}),
    ...(job.remoteBranch ? { remoteBranch: job.remoteBranch } : {}),
    ...(job.remoteBaseRef ? { remoteBaseRef: job.remoteBaseRef } : {}),
    ...(job.remoteExtraRefs !== undefined ? { remoteExtraRefs: extraRefsOf(job) } : {}),
    ...(job.remoteRepoDir ? { remoteRepoDir: job.remoteRepoDir } : {}),
    ...(job.repoDir ? { repoDir: resolve(job.repoDir) } : {}),
    ...(job.lightweight ? { lightweight: true } : {}),
    ...jobPriorityField(job, BatchUsageError),
    ...parseNodeScopeFields(job, Object.keys(JOB_PROFILES), BatchUsageError),
  })
}

/** `remoteExtraRefs` (kovo-dispatch `--extra-ref`): validated by pool-scheduler's own grammar. */
function extraRefsOf(job) {
  try {
    return normalizeExtraRefs(job.remoteExtraRefs)
  } catch (err) {
    throw new BatchUsageError(`job "${job.name}": ${err?.message ?? err}`)
  }
}

/**
 * Resolve git-bundle SSH dispatch configuration for a job. Returns null when `remoteCmd` owns
 * transport or no remote bundle target is configured (job stays local).
 */
export function resolveRemoteBundleConfig(job, opts = {}) {
  if (job.remoteCmd) return null
  if (job.remoteBundle === false) return null
  const configured = Boolean(job.remoteBundle || job.remoteBranch || job.remoteRepoDir || opts.remoteRepoDir)
  if (!configured) return null
  return {
    // Explicit dir only: otherwise remote-exec resolves node repoDir > KOVO_REMOTE_REPO_DIR > default.
    ...(job.remoteRepoDir || opts.remoteRepoDir ? { remoteRepoDir: job.remoteRepoDir || opts.remoteRepoDir } : {}),
    ...(job.remoteBranch ? { branch: job.remoteBranch } : {}),
    baseRef: job.remoteBaseRef ?? 'HEAD',
    ...(job.remoteExtraRefs?.length ? { extraRefs: job.remoteExtraRefs } : {}),
    ...(job.remoteAttach?.length ? { attach: job.remoteAttach } : {}),
    ...(job.repoDir || job.cwd ? { repoDir: job.repoDir ?? job.cwd } : {}),
  }
}

/** Build argv for `node scripts/pool-scheduler.mjs remote-exec ...` for one remote-bundle job. */
export function buildRemoteExecArgs(job, node, bundleCfg) {
  return [
    POOL_SCHEDULER_SCRIPT,
    'remote-exec',
    '--host', node.host ?? node.name,
    '--repo', bundleCfg.repoDir ?? process.cwd(),
    ...(bundleCfg.remoteRepoDir ? ['--remote-repo', bundleCfg.remoteRepoDir] : []),
    '--base-ref', bundleCfg.baseRef ?? 'HEAD',
    ...(bundleCfg.extraRefs ?? []).flatMap((ref) => ['--extra-ref', ref]),
    ...(bundleCfg.attach ?? []).flatMap((path) => ['--attach', path]),
    '--job-name', job.name,
    '--job-kind', job.kind ?? DEFAULT_JOB_KIND,
    '--node-name', node.name,
    ...(bundleCfg.branch ? ['--branch', bundleCfg.branch] : []),
    '--cmd', job.cmd,
  ]
}

/**
 * Unless `--pool` is explicit, CI runners and `KOVO_POOL_OFF=1` default to `--pool off`: an unreachable
 * remote pool node would otherwise cost every batch an SSH ConnectTimeout before the first launch.
 */
export function poolOffByEnv(env) {
  return /^(?:1|true)$/i.test(env.CI ?? '') || env.KOVO_POOL_OFF === '1'
}

/**
 * Parse argv (without node/script). `readFile` and `env` are injectable; `env` defaults to `{}` so
 * parsing stays pure (main() passes process.env).
 */
export function parseArgs(argv, { readFile = (p) => readFileSync(p, 'utf8'), env = {} } = {}) {
  const opts = { jobs: [], maxParallel: Infinity, logDir: undefined, onJobDone: undefined, jobTimeoutSec: undefined, help: false }
  const value = (i, flag) => {
    if (i + 1 >= argv.length) throw new BatchUsageError(`${flag} requires a value`)
    return argv[i + 1]
  }
  for (let i = 0; i < argv.length; i++) {
    let raw = argv[i]
    let inline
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
        if (!/^[1-9]\d{0,3}$/.test(v)) throw new BatchUsageError(`--max-parallel must be a positive integer (got "${v}")`)
        opts.maxParallel = Number(v)
        break
      }
      case '--pool': {
        const v = take()
        if (!POOL_MODES.includes(v)) throw new BatchUsageError(`--pool must be one of ${POOL_MODES.join('|')} (got "${v}")`)
        opts.pool = v
        break
      }
      case '--job-kind': {
        const v = take()
        if (!Object.hasOwn(JOB_PROFILES, v)) throw new BatchUsageError(`--job-kind must be one of ${Object.keys(JOB_PROFILES).join('|')} (got "${v}")`)
        opts.jobKind = v
        break
      }
      case '--pool-poll-sec': {
        const v = take()
        if (!/^[1-9]\d{0,3}$/.test(v)) throw new BatchUsageError(`--pool-poll-sec must be an integer 1..9999 (got "${v}")`)
        opts.poolPollSec = Number(v)
        break
      }
      case '--remote-repo-dir': {
        const v = take()
        try {
          validateRemoteRepoDir(v)
        } catch (err) {
          throw new BatchUsageError(`--remote-repo-dir: ${err?.message ?? err}`)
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
          throw new BatchUsageError(`--job-timeout-sec must be an integer 1..${MAX_JOB_TIMEOUT_SEC} (got "${v}")`)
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
          throw new BatchUsageError(`cannot read --jobs-file ${path}: ${err?.message ?? err}`)
        }
        if (!Array.isArray(list)) throw new BatchUsageError(`--jobs-file ${path} must be a JSON array of {name, cmd, cwd?}`)
        for (const job of list) addJob(opts.jobs, job)
        break
      }
      default:
        throw new BatchUsageError(raw.startsWith('-') ? `unknown option ${raw}` : `unexpected argument "${raw}"`)
    }
  }
  if (!opts.help && opts.jobs.length === 0) throw new BatchUsageError('at least one --job or --jobs-file entry is required')
  opts.pool ??= poolOffByEnv(env) ? 'off' : 'auto'
  if (opts.pool === 'remote') {
    const local = opts.jobs.filter((j) => !j.remoteCmd && !resolveRemoteBundleConfig(j, opts)).map((j) => j.name)
    if (local.length) {
      throw new BatchUsageError(
        `--pool remote needs a remoteCmd or remote bundle target (--remote-repo-dir / remoteBundle / remoteBranch) for every job; missing: ${local.join(', ')}`,
      )
    }
  }
  return opts
}

export function resolveLogDir(opts, env = process.env) {
  if (opts.logDir) return resolve(opts.logDir)
  if (env.KOVO_DISPATCH_LOG_DIR?.trim()) return resolve(env.KOVO_DISPATCH_LOG_DIR.trim())
  return join(resolveLocalPath('state', { node: null, env }), 'worker-logs')
}

/** Batch exit code: first failing code; else 42 if any handoff; else 0. */
export function batchExitCode(jobs) {
  const done = jobs.filter((j) => j.state === 'done').sort((a, b) => a.endedAt - b.endedAt)
  const failed = done.find((j) => j.exit !== 0 && j.exit !== HANDOFF_EXIT_CODE)
  if (failed) return failed.exit
  if (done.some((j) => j.exit === HANDOFF_EXIT_CODE)) return HANDOFF_EXIT_CODE
  return 0
}

/** Read at most the last `maxBytes` of a file as UTF-8 (never loads huge logs whole). */
function readTail(path, maxBytes = 65536) {
  let fd
  try {
    const size = statSync(path).size
    const start = Math.max(0, size - maxBytes)
    const buf = Buffer.alloc(size - start)
    fd = openSync(path, 'r')
    readSync(fd, buf, 0, buf.length, start)
    return buf.toString('utf8')
  } catch {
    return ''
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

function nonEmptyLines(text) {
  return text.split(/\r?\n/).map((l) => l.trimEnd()).filter((l) => l.trim())
}

/** Status line of a log: last `[x] DONE …` / `merge-stream: STATUS …` line, else the last non-empty line. */
export function statusLine(text) {
  const lines = nonEmptyLines(text)
  for (let i = lines.length - 1; i >= 0; i--) if (STATUS_LINE_RE.test(lines[i])) return lines[i]
  return lines.at(-1) ?? ''
}

export function formatDuration(ms) {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`
}

function clip(s, n) {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s
}

/** Render the final summary (header line, aligned table, failed-job tails). */
export function formatTable(jobs, { exitCode, startedAt, now = Date.now(), logDir, reason, pool } = {}) {
  const count = (pred) => jobs.filter(pred).length
  const ok = count((j) => j.state === 'done' && j.exit === 0)
  const handoff = count((j) => j.state === 'done' && j.exit === HANDOFF_EXIT_CODE)
  const failed = count((j) => j.state === 'done' && j.exit !== 0 && j.exit !== HANDOFF_EXIT_CODE)
  const other = (state) => count((j) => j.state === state)
  const header = `[run-batch] ${reason ? `${reason} ` : ''}DONE jobs=${jobs.length} ok=${ok} failed=${failed} handoff=${handoff}` +
    `${other('killed') ? ` killed=${other('killed')}` : ''}${other('running') ? ` running=${other('running')}` : ''}` +
    `${other('pending') ? ` skipped=${other('pending')}` : ''} exit=${exitCode} dur=${formatDuration(now - startedAt)} logs=${logDir}` +
    (pool ? ` pool=${pool} nodes=${poolPlacementSummary(jobs) || '-'}` : '')
  const rows = jobs.map((j) => {
    const exit = j.state === 'done' ? String(j.exit) : j.state === 'pending' ? 'skipped' : j.state
    const dur = j.startedAt ? formatDuration((j.endedAt ?? now) - j.startedAt) : '-'
    return [j.name, exit, dur, clip(j.last || '-', 240), j.logPath ?? '-']
  })
  const head = ['NAME', 'EXIT', 'DUR', 'LAST', 'LOG']
  const widths = head.map((h, c) => (c >= 3 ? 0 : Math.max(h.length, ...rows.map((r) => r[c].length))))
  const fmt = (r) => r.map((cell, c) => (c >= 3 ? cell : cell.padEnd(widths[c]))).join('  ')
  const out = [header, fmt(head), ...rows.map(fmt)]
  for (const j of jobs) {
    if (j.state !== 'done' || j.exit === 0 || j.exit === HANDOFF_EXIT_CODE) continue
    out.push(`--- ${j.name} (exit ${j.exit}) last ${FAILED_TAIL_LINES} lines:`)
    for (const l of nonEmptyLines(j.tail ?? '').slice(-FAILED_TAIL_LINES)) out.push(`  ${clip(l, 240)}`)
  }
  return `${out.join('\n')}\n`
}

/** `local:3,kovo-worker-1:2` (jobs launched per node, pool order of first launch). */
export function poolPlacementSummary(jobs) {
  const counts = new Map()
  for (const j of jobs) if (j.node) counts.set(j.node, (counts.get(j.node) ?? 0) + 1)
  return [...counts].map(([n, c]) => `${n}:${c}`).join(',')
}

function clearJobTimers(job) {
  if (job.timeoutTimer) clearTimeout(job.timeoutTimer)
  if (job.killTimer) clearTimeout(job.killTimer)
  if (job.rehomeTimer) clearTimeout(job.rehomeTimer)
  job.timeoutTimer = job.killTimer = job.rehomeTimer = undefined
}

const killGroup = (job, signal) => signalGroup(job.child?.pid, signal) // ESRCH (already gone) -> false

/** The immediate stderr line for a dispatch-worker handoff (exit 42). */
export function handoffLine(job) {
  return `[run-batch] HANDOFF_IMMEDIATE job=${job.name} exit=${job.exit} dur=${formatDuration((job.endedAt ?? Date.now()) - (job.startedAt ?? Date.now()))} log=${job.logPath}\n`
}

/** Env passed to the --on-job-done hook. */
export function jobDoneEnv(job, env = process.env) {
  const durMs = Math.max(0, (job.endedAt ?? Date.now()) - (job.startedAt ?? job.endedAt ?? Date.now()))
  return {
    ...env,
    JOB_NAME: job.name,
    JOB_EXIT: String(job.exit),
    JOB_LOG: job.logPath ?? '',
    JOB_DUR_SEC: String(Math.round(durMs / 1000)),
    ...(job.node ? { JOB_NODE: job.node } : {}),
  }
}

/** Env added to a pool-placed job. */
export function poolJobEnv(node, kind) {
  return { KOVO_POOL_NODE: node.name, KOVO_POOL_HOST: node.local ? '' : node.host ?? node.name, KOVO_POOL_REMOTE: node.local ? '0' : '1', KOVO_POOL_JOB_KIND: kind }
}

/**
 * Pool planner for one batch (scripts/lib/run-batch-pool-planner.mts): which nodes each job may use, plus a
 * TTL-cached probe of the union. Jobs without remoteCmd or a remote bundle target only see the local node; a registry
 * that parks `local` offers none (deps.localDisabled(env) overrides the registry read).
 */
export function createPoolPlanner(opts, mode, deps = {}) {
  return createPoolPlannerFor(mode, deps, {
    remoteEligible: (job) => Boolean(job.remoteCmd || resolveRemoteBundleConfig(job, opts)),
    pollMs: deps.poolPollMs ?? (opts.poolPollSec ?? DEFAULT_POOL_POLL_SEC) * 1000,
    probeTtlMs: POOL_PROBE_TTL_MS,
  })
}

/**
 * Run the batch. deps: { env, stdout, stderr, now, signalTarget, killGraceMs, hookDrainMs } (signalTarget:
 * EventEmitter receiving 'SIGTERM'/'SIGINT'; defaults to `process`). Resolves `{ exitCode, jobs, table }`.
 * Pool mode (opts.pool auto|local|remote) also takes deps { poolNodes, probePool(nodes), poolPollMs,
 * sshTimeoutMs } (defaults: loadPoolConfig(), pool-scheduler probePool, --pool-poll-sec) and an optional
 * shared `inflightLedger` (createInflightLedger: the pool-leases handle; default: one per batch).
 */
export function runBatch(opts, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const killGraceMs = deps.killGraceMs ?? KILL_GRACE_MS
  const hooks = new Map() // in-flight --on-job-done hook promise -> job name
  const groups = new ProcessGroupSet(killGraceMs) // jobs + hooks: leader exit sweeps same-group stragglers
  const signalTarget = deps.signalTarget ?? process
  const logDir = resolveLogDir(opts, env)
  mkdirSync(logDir, { recursive: true, mode: 0o700 })
  const startedAt = Date.now()
  const stamp = new Date(startedAt).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
  const logPath = (j) => join(logDir, `batch-${stamp}-${process.pid}-${j.name}.log`)
  const jobs = opts.jobs.map((j) => ({ ...j, state: 'pending', pendingSince: startedAt, exit: null, last: '', logPath: logPath(j) }))
  const poolMode = opts.pool && opts.pool !== 'off' ? opts.pool : undefined
  const pool = poolMode ? createPoolPlanner(opts, poolMode, { ...deps, env }) : undefined
  const ledger = pool ? deps.inflightLedger ?? createInflightLedger({ env, stderr, localDisabled: () => pool.localDisabled() }) : undefined
  const board = deps.admissionBoard ?? createAdmissionBoard({ env, stderr }) // P0 > P1 > P2 > P3 admission + age boost

  return new Promise((resolveBatch) => {
    let finished = false
    const finish = async (reason) => {
      if (finished) return
      finished = true
      signalTarget.off?.('SIGTERM', onSigterm)
      signalTarget.off?.('SIGINT', onSigint)
      offLedger?.()
      board.close()
      for (const j of jobs) clearJobTimers(j)
      if (waitTimer) clearTimeout(waitTimer)
      const running = jobs.filter((j) => j.state === 'running')
      if (running.length > 0) {
        for (const j of running) {
          j.killing = true
          killGroup(j, 'SIGTERM')
        }
        await Promise.race([
          Promise.all(running.map((j) => j.closed)),
          new Promise((r) => setTimeout(r, killGraceMs).unref?.()),
        ])
        for (const j of running) {
          if (j.state === 'running') killGroup(j, 'SIGKILL')
          ledger?.remove(j)
          j.state = 'killed'
          j.endedAt ??= Date.now()
          j.last = statusLine(readTail(j.logPath)) || j.last
        }
      }
      if (hooks.size > 0) {
        // Signals only get a short grace for in-flight hooks; a normal end waits up to HOOK_DRAIN_MS.
        const drainMs = reason === 'SIGTERM' || reason === 'SIGINT' ? killGraceMs : deps.hookDrainMs ?? HOOK_DRAIN_MS
        await Promise.race([Promise.all([...hooks.keys()]), new Promise((r) => setTimeout(r, drainMs).unref?.())])
        // A hook still running here is reaped below: say so (its job otherwise just has no result).
        for (const name of hooks.values()) stderr.write(`[run-batch] HOOK_DRAIN_TIMEOUT job=${name} drain_ms=${drainMs} (reaping)\n`)
      }
      await groups.reapAll() // undrained hooks + any grandchild still in a job/hook group: TERM -> grace -> KILL
      let exitCode = batchExitCode(jobs)
      if (reason === 'POOL-ERROR' && exitCode === 0) exitCode = 1
      if (reason === 'SIGTERM') exitCode = 143
      else if (reason === 'SIGINT') exitCode = 130
      const table = formatTable(jobs, { exitCode, startedAt, logDir, pool: poolMode, reason: reason === 'all' ? '' : reason })
      stdout.write(poolRefusalLine(jobs) + table) // exit 69's reasons stay above a truncated table
      resolveBatch({ exitCode, jobs, table, logDir })
    }
    const onSigterm = () => finish('SIGTERM')
    const onSigint = () => finish('SIGINT')
    signalTarget.on?.('SIGTERM', onSigterm)
    signalTarget.on?.('SIGINT', onSigint)

    // ---- pool mode: load-aware placement with admission backpressure ----
    let waitTimer
    let scheduling = false
    let again = false
    const reporter = createWaitReporter({ stderr })
    const running = () => jobs.filter((j) => j.state === 'running')
    const offLedger = ledger?.onRelease(() => {
      if (!reporter.waiting || finished) return
      if (waitTimer) clearTimeout(waitTimer)
      waitTimer = undefined
      pool.invalidate()
      schedulePool()
    })
    const failUnplaceable = (job, decision) => {
      board.drop(job)
      job.state = 'done'
      job.exit = POOL_UNAVAILABLE_EXIT_CODE
      job.startedAt = job.endedAt = Date.now()
      const why = decision.rejected?.map((r) => `${r.node}=${r.reason}`).join(',') || decision.reason
      job.last = `[run-batch] POOL no eligible node for kind=${job.kind} (${why})`
      job.poolRefusal = { reason: decision.reason, rejected: decision.rejected ?? [] }
      job.tail = job.last
      job.closed = Promise.resolve()
      onJobDone(job)
    }
    // REMOTE_FALLBACK_LOCAL: the job restarts on `local` only once its forced lease is recorded, never lease-less. A
    // ledger_error wait re-forces on the poll interval; a permanent refusal (ledger_fault) fails the job unplaceable.
    const placeOnLocal = (job) => {
      job.rehomeTimer = undefined
      if (finished || job.state !== 'running') return
      const { decision } = ledger.place(job, { force: pool.localNode() })
      if (decision.action === 'place') start(job, { node: pool.localNode() })
      else if (decision.reason === LEDGER_ERROR_REASON) job.rehomeTimer = setTimeout(() => placeOnLocal(job), pool.pollMs)
      else failUnplaceable(job, decision)
    }
    // Infra exit (REMOTE_UNREACHABLE_EXIT_CODE) of a remote dispatch: launch_failed before the job started, or
    // node_lost (ssh 255 + failed re-probe) after it. The node is cooled down for this batch and the job retried ONCE:
    // on a healthy headless sibling the job's own placement admits (capability policy, e.g. CODEX-LOCAL-ONLY, holds),
    // else on `local` under --pool auto, else it ends with the infra exit. A second infra exit is final.
    const retryElsewhere = async (job, lost, endInfra) => {
      pool.coolDown(lost.name)
      const from = lost.host ?? lost.name
      const state = await pool.state([job])
      if (finished || job.state !== 'running') return
      const siblings = pool.view(state, job).filter((n) => !n.local && !n.interactive && n.online)
      if (siblings.length > 0) ledger.remove(job) // the lost node's lease goes first: never two leases for one job
      const placed = siblings.length > 0 ? ledger.place(job, { nodes: siblings }).decision : null
      const to = placed?.action === 'place' ? siblings.find((n) => n.name === placed.node) : undefined
      if (to) {
        stderr.write(`[run-batch] REMOTE_RETRY_SIBLING job=${job.name} from=${from} to=${to.host ?? to.name} (node cooled down)\n`)
        start(job, { node: to })
      } else if (poolMode === 'auto') {
        const localDisabled = pool.localDisabled()
        if (!localDisabled) stderr.write(`[run-batch] REMOTE_FALLBACK_LOCAL job=${job.name} host=${from} (ssh unreachable)\n`)
        // Shared with pool-exec's --node auto fallback: release the dead node's lease, then force one on local.
        const r = rehomeLeaseToLocal({ release: () => ledger.remove(job), placeLocal: () => placeOnLocal(job), localDisabled })
        if (!isLocalDisabledRefusal(r)) return
        stderr.write(`[run-batch] REMOTE_FALLBACK_REFUSED job=${job.name} host=${from} reason=${r.reason} (${r.detail})\n`)
        endInfra()
      } else endInfra()
    }
    // CODEX_HEADROOM_SPILL: a job whose own nodes stayed out of headroom past spill.afterMs runs as its spill variant
    // when a spill node admits it; otherwise it keeps waiting unchanged (lib/codex-headroom-spill.mts).
    const spillIfDue = (job, res, state, reserved) => {
      const now = Date.now()
      if (res.decision.action === 'place' || !spillDue(job, CAPACITY_WAIT_REASONS.includes(res.decision.reason), now)) return res
      const { spill, saturatedSince } = job
      const undo = enterSpill(job)
      const spilled = admitPending(ledger, job, pool.view(state, job).filter((n) => !reserved.has(n.name)), board)
      if (spilled.decision.action !== 'place') {
        undo()
        return res
      }
      stderr.write(`[run-batch] ${spillLine(job, spill, now - saturatedSince, spilled.decision.node)}\n`)
      return spilled
    }
    const placePending = async () => {
      const pending = board.order(jobs.filter((j) => j.state === 'pending'))
      if (pending.length === 0) {
        if (running().length === 0) finish('all')
        return
      }
      if (running().length >= opts.maxParallel) return
      const state = await pool.state(pending)
      if (finished) return
      // No head-of-line stall: an unplaceable job RESERVES its eligible nodes; later jobs backfill only the rest.
      const reserved = new Set()
      let blocked
      for (const job of pending) {
        if (finished || job.state !== 'pending') continue
        const live = running()
        if (live.length >= opts.maxParallel) break
        job.kind ??= opts.jobKind ?? DEFAULT_JOB_KIND
        if (pool.refusal(job)) {
          failUnplaceable(job, { reason: pool.refusal(job) }) // local-only job, `local` parked by the registry
          continue
        }
        const eligible = pool.view(state, job)
        const view = eligible.filter((n) => !reserved.has(n.name))
        if (view.length === 0 && eligible.length > 0) continue // every eligible node is reserved ahead of it
        // One pool-leases transaction (all processes' leases folded in); lightweight jobs skip capacity waits.
        const { decision, activeLeases } = spillIfDue(job, admitPending(ledger, job, view, board), state, reserved)
        const node = decision.action === 'place' ? decision.node : undefined
        const full = view.length === eligible.length
        if (!node && full && live.length === 0 && !ADMISSION_WAIT_REASONS.includes(decision.reason)) {
          failUnplaceable(job, decision)
          continue
        }
        if (!node) {
          for (const n of eligible) reserved.add(n.name)
          blocked ??= { job, decision, activeLeases }
          waitTimer ??= setTimeout(() => {
            waitTimer = undefined
            pool.invalidate()
            schedulePool()
          }, pool.pollMs)
          continue
        }
        if (blocked) stderr.write(`[run-batch] POOL_BACKFILL job=${job.name} node=${node} behind=${blocked.job.name}\n`)
        reporter.admit(job, decision)
        start(job, { node: state.nodes.find((n) => n.name === node) }) // a spilled job placed outside `view`
      }
      // The head blocked job's wait streak is reported after backfills so a ledger release still re-runs placement.
      const pendingN = jobs.filter((j) => j.state === 'pending').length
      if (blocked && !finished) reporter.wait(blocked.job, blocked.decision, { ...blocked, pending: pendingN, pollMs: pool.pollMs })
    }
    const schedulePool = async () => {
      if (finished) return
      if (scheduling) {
        again = true
        return
      }
      scheduling = true
      try {
        do {
          again = false
          await placePending()
        } while (again && !finished)
      } catch (err) {
        stderr.write(`[run-batch] POOL-ERROR scheduling failed: ${err?.message ?? err}\n`)
        finish('POOL-ERROR')
      } finally {
        scheduling = false
      }
    }

    const startNext = () => {
      if (finished) return
      if (pool) {
        schedulePool()
        return
      }
      const runningCount = jobs.filter((j) => j.state === 'running').length
      if (runningCount >= opts.maxParallel) return
      const next = board.order(jobs.filter((j) => j.state === 'pending'))[0]
      if (!next) {
        if (runningCount === 0) finish('all')
        return
      }
      start(next)
      startNext()
    }

    const start = (job, { node } = {}) => {
      job.state = 'running'
      job.startedAt ??= Date.now()
      let spawnCmd = 'bash'
      let spawnArgs = ['-c', job.cmd]
      let jobEnv = env
      job.remoteBundleDispatch = false
      if (node) {
        job.node = node.name // its pool-leases lease was recorded by ledger.place() in the same tick
        jobEnv = { ...env, ...poolJobEnv(node, job.kind) }
        if (!node.local) {
          if (job.remoteCmd) {
            spawnArgs = ['-c', job.remoteCmd]
          } else {
            const bundleCfg = resolveRemoteBundleConfig(job, opts)
            if (bundleCfg) {
              spawnCmd = process.execPath
              spawnArgs = buildRemoteExecArgs(job, node, bundleCfg)
              job.remoteBundleDispatch = true
            }
          }
        }
      }
      let fd
      try {
        fd = openSync(job.logPath, 'a', 0o600)
      } catch (err) {
        job.state = 'done'
        job.exit = 1
        job.endedAt = Date.now()
        job.last = `cannot open log: ${err?.code ?? err?.message}`
        job.tail = job.last
        job.closed = Promise.resolve()
        onJobDone(job)
        return
      }
      let resolveClosed
      job.closed = new Promise((r) => {
        resolveClosed = r
      })
      try {
        job.child = groups.spawn(spawnCmd, spawnArgs, { cwd: job.cwd ?? process.cwd(), env: jobEnv, stdio: ['ignore', fd, fd] })
      } catch (err) {
        closeSync(fd)
        job.state = 'done'
        job.exit = 127
        job.endedAt = Date.now()
        job.last = `spawn failed: ${err?.code ?? err?.message}`
        job.tail = job.last
        resolveClosed()
        onJobDone(job)
        return
      }
      closeSync(fd) // the child holds its own copy
      const unsweep = sweepGroupOnExit(job.child.pid) // a dying run-batch still SIGTERMs this group (no orphans)
      job.child.once('close', unsweep)
      if (node) ledger?.bind(job, job.child.pid) // detached: pgid === pid keeps the lease alive past run-batch
      // Explicit --job-timeout-sec, else the job kind's hang-aware ceiling.
      const progress = { readHeartbeats: (p) => parseProgressHeartbeats(readTail(p)), say: (l) => stderr.write(`[run-batch] ${l}\n`) }
      const deadlineKind = job.kind ?? opts.jobKind ?? DEFAULT_JOB_KIND
      armJobDeadline(job, { timeoutSec: opts.jobTimeoutSec, kind: deadlineKind, progress }, () => {
        if (job.state !== 'running' || finished) return
        job.timedOut = true
        killGroup(job, 'SIGTERM') // remote-exec rescues + pulls back a moved HEAD; local workers checkpoint
        job.killTimer = setTimeout(() => {
          if (job.state === 'running') killGroup(job, 'SIGKILL')
        }, timeoutKillGraceMs(job, killGraceMs))
        job.killTimer.unref?.()
      })
      job.child.on('error', (err) => {
        job.spawnError = `spawn failed: ${err?.code ?? err?.message}`
      })
      job.child.on('close', (code, sig) => {
        clearJobTimers(job)
        resolveClosed()
        if (job.state !== 'running') return // killed/detached after finish
        if (finished) return
        if (!job.timedOut && job.remoteBundleDispatch && code === REMOTE_UNREACHABLE_EXIT_CODE && !job.infraRetried && pool) {
          job.infraRetried = true
          const endInfra = () => endJob(job, code, sig)
          retryElsewhere(job, node, endInfra).catch((err) => {
            stderr.write(`[run-batch] REMOTE_RETRY_FAILED job=${job.name} (${err?.message ?? err})\n`)
            if (!finished && job.state === 'running') endInfra()
          })
          return
        }
        endJob(job, code, sig)
      })
    }

    const endJob = (job, code, sig) => {
      job.state = 'done'
      job.endedAt = Date.now()
      job.tail = readTail(job.logPath, 16384)
      if (job.timedOut) {
        job.exit = TIMEOUT_EXIT_CODE
        job.last = `[run-batch] ${job.timeoutReason} (killed)`
        job.tail = `${job.tail}\n${job.last}\n`
      } else {
        job.exit = typeof code === 'number' ? code : 128 + (sig === 'SIGKILL' ? 9 : sig === 'SIGINT' ? 2 : 15)
        job.last = statusLine(job.tail) || job.spawnError || ''
      }
      onJobDone(job)
    }

    const runHook = (job) => {
      let hook
      try {
        const hookOpts = { cwd: process.cwd(), env: jobDoneEnv(job, env), stdio: ['ignore', 'pipe', 'pipe'] }
        hook = groups.spawn('sh', ['-c', opts.onJobDone], hookOpts)
      } catch (err) {
        stderr.write(`[run-batch] on-job-done hook for ${job.name} failed to start: ${err?.code ?? err?.message}\n`)
        return
      }
      const forward = (chunk) => stderr.write(chunk)
      hook.stdout?.on('data', forward)
      hook.stderr?.on('data', forward)
      const done = new Promise((r) => {
        hook.on('error', (err) => {
          stderr.write(`[run-batch] on-job-done hook for ${job.name} failed to start: ${err?.code ?? err?.message}\n`)
          r()
        })
        hook.on('close', (code, sig) => {
          if (code !== 0) stderr.write(`[run-batch] on-job-done hook for ${job.name} exited ${code ?? sig}\n`)
          r()
        })
      })
      hooks.set(done, job.name)
      done.then(() => hooks.delete(done))
    }

    const onJobDone = (job) => {
      ledger?.remove(job)
      if (job.exit === HANDOFF_EXIT_CODE) stderr.write(handoffLine(job))
      if (opts.onJobDone) runHook(job)
      startNext()
    }

    startNext()
  })
}

async function main() {
  let opts
  try {
    opts = parseArgs(process.argv.slice(2), { env: process.env })
  } catch (err) {
    if (err instanceof BatchUsageError) {
      process.stderr.write(`[run-batch] error: ${err.message}\n\n${USAGE}`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
  if (opts.help) {
    process.stdout.write(USAGE)
    return
  }
  if (opts.pool !== 'off') {
    try {
      loadPoolConfig() // fail fast on a malformed KOVO_COMPUTE_POOL / compute-pool.json
    } catch (err) {
      if (!(err instanceof PoolConfigError)) throw err
      process.stderr.write(`[run-batch] error: ${err.message}\n`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
  }
  const { exitCode } = await runBatch(opts)
  process.exitCode = exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  installHangupAsTerm() // SIGHUP runs the SIGTERM teardown: every job group is reaped
  main().catch((err) => {
    process.stderr.write(`[run-batch] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}

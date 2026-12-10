/**
 * Merge train: auto-repair orphaned failed branches (single owner).
 *
 * A `failed` queue entry whose status is GATE_FAILED / CONFLICT_DEFERRED, idle for at least one train sweep
 * interval, with NO live owner (no process holding its per-stream repair claim and no live `kovo-dispatch`
 * whose `--stream` or `--dag`/`--batch` job list names the stream) gets exactly one detached repair dispatch
 * per (branch, sha): `kovo-dispatch.mjs --stream <s> --prompt-file <brief> --auto-merge --auto-repair 1`,
 * routed to `--model opus --allow-kernel --kernel-review` when the branch diff touches a kernel-manifest
 * file (or the diff is unknown: fail closed to the kernel lane), else `--model sol --pool local`.
 *
 * Ownership: the sweeper takes the stream's repair claim (proves no live owner and serializes concurrent
 * sweepers), records `orphanRepairAt` / `orphanRepairSha` under the queue lock, then releases the claim
 * BEFORE spawning so the dispatch's own resume claim succeeds. The sha record — not the claim — is what
 * bounds attempts to one per (branch, sha); a live dispatch is visible in the process table thereafter.
 */
import { spawn } from 'node:child_process'
import {
  closeSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { readDispatchManifest } from './dispatch-title-why.mjs'
import { acquireRepairClaim } from './kovo-dispatch-repair-claim.mts'
import { repairFailureFingerprint } from './kovo-dispatch-repair-brief.mts'
import {
  branchChangedFiles,
  kernelFilesTouched,
  loadKernelManifest,
} from './kovo-dispatch-kernel-review.mjs'
import { queuePath, queueStateDir, readQueue, withQueue } from './merge-train-queue.mjs'

/** Failure statuses an unattended repair dispatch can fix (DROPPED / HELD_DECISION / BLOCKED_KERNEL_REVIEW /
 *  MAIN_RED need a human or the main-red lane). */
export const ORPHAN_REPAIR_STATUSES = Object.freeze(['GATE_FAILED', 'CONFLICT_DEFERRED'])
const LOG_TAIL_LINES = 60
const DISPATCH_SCRIPT_NAME = 'kovo-dispatch.mjs'
const PROC_GONE = new Set(['ENOENT', 'ESRCH', 'EACCES', 'EPERM'])

/** Live processes as `{ pid, argv, cwd }` from /proc (a process that exits mid-scan is skipped). */
export function readProcessTable(procRoot = '/proc') {
  const out = []
  for (const name of readdirSync(procRoot)) {
    if (!/^\d+$/.test(name)) continue
    try {
      const argv = readFileSync(join(procRoot, name, 'cmdline'), 'utf8')
        .split('\0')
        .filter(Boolean)
      if (!argv.some(a => a.endsWith(DISPATCH_SCRIPT_NAME))) continue
      out.push({ pid: Number(name), argv, cwd: readlinkSync(join(procRoot, name, 'cwd')) })
    } catch (err) {
      if (!PROC_GONE.has(err.code)) throw err
    }
  }
  return out
}

function flagValues(argv, names) {
  const vals = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    for (const n of names) {
      if (a === n && i + 1 < argv.length) vals.push(argv[i + 1])
      else if (a.startsWith(`${n}=`)) vals.push(a.slice(n.length + 1))
    }
  }
  return vals
}

/**
 * Streams owned by live `kovo-dispatch` processes: `{ streams: Set, unknown: [pid...] }`. A DAG manifest that
 * cannot be read makes its dispatcher an `unknown` owner (fail closed: the sweep dispatches nothing).
 */
export function liveDispatchStreams(table, { self = process.pid } = {}) {
  const streams = new Set()
  const unknown = []
  for (const p of table) {
    if (p.pid === self) continue
    const at = p.argv.findIndex(a => a.endsWith(DISPATCH_SCRIPT_NAME))
    if (at < 0) continue
    const args = p.argv.slice(at + 1)
    for (const s of flagValues(args, ['--stream'])) streams.add(s)
    for (const file of flagValues(args, ['--dag', '--batch'])) {
      try {
        const { list } = readDispatchManifest(file, {
          cwd: p.cwd,
          readFile: f => readFileSync(f, 'utf8'),
          UsageError: Error,
        })
        if (!Array.isArray(list)) throw new Error('job list is not an array')
        for (const j of list) if (typeof j?.stream === 'string') streams.add(j.stream)
      } catch (err) {
        unknown.push({ pid: p.pid, error: err.message })
      }
    }
  }
  return { streams, unknown }
}

function logTail(logPath) {
  if (!logPath) return ''
  try {
    return readFileSync(logPath, 'utf8').split('\n').slice(-LOG_TAIL_LINES).join('\n').trim()
  } catch (err) {
    return `(merge log unreadable: ${err.code ?? err.message})`
  }
}

/** Repair brief for one orphaned failure record (status, reason, failing tests, conflict files, log tail). */
export function buildOrphanRepairBrief(entry, { tail, kernelFiles }) {
  const summary = entry.failure?.summary || entry.reason || ''
  const fp = repairFailureFingerprint({
    detail: entry.status,
    merge: { line: summary, summary: tail },
  })
  const list = (label, xs) => (xs.length ? [`${label}:`, ...xs.map(x => `- ${x}`), ''] : [])
  return [
    `# Orphan auto-repair: ${entry.branch} (stream ${entry.stream}) @ ${entry.sha}`,
    '',
    `The merge train marked this branch \`${entry.status}\` and no live dispatcher owns the stream.`,
    `Reason: ${summary || '(none recorded)'}`,
    `Failed on main: ${entry.failedMainSha || '(unknown)'}; merge log: ${entry.logPath || '(none)'}`,
    '',
    ...list('Failing checks', fp.checks),
    ...list('Failing tests', fp.tests),
    ...list('Conflict files', fp.conflicts),
    ...list('Kernel files in diff (R3-05 lane)', kernelFiles),
    'Merge log tail:',
    '```',
    tail || '(no log captured)',
    '```',
    '',
    `Rebase/merge \`main\` into ${entry.branch}, fix ONLY what this failure needs (keep the stream's intent and`,
    'file lease), re-run the targeted checks locally, then commit. Do not push or merge.',
  ].join('\n')
}

/** Kernel files touched by `branch` vs main; null when the diff is unavailable. */
function kernelDiff(repo, branch) {
  const changed = branchChangedFiles(repo, branch)
  if (!changed) return null
  return kernelFilesTouched(changed, loadKernelManifest(repo))
}

/** kovo-dispatch argv (after the script path) for one orphan repair. */
export function orphanDispatchArgs({ stream, promptFile, kernel }) {
  const route = kernel
    ? ['--model', 'opus', '--allow-kernel', '--kernel-review']
    : ['--model', 'sol', '--pool', 'local']
  return [
    '--stream',
    stream,
    '--prompt-file',
    promptFile,
    '--auto-merge',
    '--auto-repair',
    '1',
    ...route,
  ]
}

/** Detached `node <repo>/scripts/kovo-dispatch.mjs ...` with output to `logFile`; returns its pid. */
function spawnDetachedDispatch({ repo, args, logFile }) {
  const fd = openSync(logFile, 'a')
  try {
    const child = spawn(process.execPath, [join(repo, 'scripts', DISPATCH_SCRIPT_NAME), ...args], {
      cwd: repo,
      detached: true,
      stdio: ['ignore', fd, fd],
    })
    child.unref()
    return child.pid
  } finally {
    closeSync(fd)
  }
}

/** Test-and-set the (branch, sha) attempt marker under the queue lock; false when no longer eligible. */
function markOrphanRepair(file, entry, at) {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === entry.branch)
    if (!e || e.sha !== entry.sha || e.state !== 'failed' || e.orphanRepairSha === e.sha)
      return false
    Object.assign(e, { orphanRepairAt: at, orphanRepairSha: e.sha })
    return true
  })
}

/** Failed entries eligible by status, age and attempt marker (ownership is checked separately). */
export function orphanCandidates(queue, { intervalMs, nowMs }) {
  return queue.entries.filter(
    e =>
      e.state === 'failed' &&
      ORPHAN_REPAIR_STATUSES.includes(e.status) &&
      e.orphanRepairSha !== e.sha &&
      nowMs - Date.parse(e.updatedAt) >= intervalMs,
  )
}

/**
 * One sweep: dispatch a repair for every unowned orphan. Returns `[{ stream, branch, sha, kernel, pid }]`.
 * `deps` (all injectable for tests): file, env, repo, intervalMs, now, say, processTable, acquireClaim,
 * kernelDiff, spawnDispatch.
 */
export function sweepOrphanRepairs(deps) {
  const { repo, intervalMs, env = process.env, file = queuePath(env) } = deps
  if (!Number.isFinite(intervalMs) || intervalMs < 0)
    throw new Error(
      `sweepOrphanRepairs: intervalMs must be a non-negative number (got ${intervalMs})`,
    )
  const say = deps.say ?? (line => process.stderr.write(`${line}\n`))
  const nowMs = (deps.now ?? Date.now)()
  const queue = readQueue(file)
  const candidates = orphanCandidates(queue, { intervalMs, nowMs })
  if (candidates.length === 0) return []
  const live = liveDispatchStreams((deps.processTable ?? readProcessTable)())
  if (live.unknown.length) {
    const who = live.unknown.map(u => `${u.pid}(${u.error})`).join(',')
    say(`merge-train: ORPHAN_REPAIR_DEFERRED unreadable dispatcher manifest(s): ${who}`)
    return []
  }
  const acquireClaim = deps.acquireClaim ?? (s => acquireRepairClaim(s, { env, say }))
  const diff = deps.kernelDiff ?? (branch => kernelDiff(repo, branch))
  const launch = deps.spawnDispatch ?? spawnDetachedDispatch
  const dir = join(queueStateDir(env), 'orphan-repairs')
  const out = []
  for (const entry of candidates) {
    if (live.streams.has(entry.stream)) continue
    const claim = acquireClaim(entry.stream)
    if (!claim) continue
    let args
    try {
      if (!markOrphanRepair(file, entry, new Date(nowMs).toISOString())) continue
      const kernelFiles = diff(entry.branch)
      const kernel = kernelFiles === null || kernelFiles.length > 0
      mkdirSync(dir, { recursive: true })
      const stem = `${entry.stream}-${entry.sha.slice(0, 12)}`
      const promptFile = resolve(dir, `${stem}.md`)
      const tail = logTail(entry.logPath)
      writeFileSync(
        promptFile,
        buildOrphanRepairBrief(entry, { tail, kernelFiles: kernelFiles ?? [] }),
      )
      args = orphanDispatchArgs({ stream: entry.stream, promptFile, kernel })
      out.push({
        stream: entry.stream,
        branch: entry.branch,
        sha: entry.sha,
        kernel,
        args,
        promptFile,
      })
    } finally {
      claim.release() // before spawn: the dispatch takes the claim itself
    }
    const job = out.at(-1)
    job.pid = launch({ repo, args, logFile: join(dir, `${entry.stream}.log`) })
    const route = job.kernel ? 'opus+kernel' : 'sol/local'
    say(
      `merge-train: ORPHAN_REPAIR stream=${job.stream} branch=${job.branch} sha=${job.sha.slice(0, 12)} ` +
        `status=${entry.status} route=${route} pid=${job.pid}`,
    )
  }
  return out
}

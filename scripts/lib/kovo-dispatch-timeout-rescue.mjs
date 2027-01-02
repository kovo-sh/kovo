/**
 * C29-LATENCY S1: timed-out dispatch runs never lose completed work (extracted helper; no imports back
 * from the dispatch scripts, which all import this module):
 *   - remote SIGTERM rescue (`pool-scheduler remote-exec`): forward SIGTERM to the remote job's process
 *     group (CMD_PID, recorded in `$REMOTE_TMP/cmd.pid`), grant REMOTE_RESCUE_GRACE_MS for the worker to
 *     checkpoint, and pull `out.bundle` back whenever HEAD moved — regardless of the exit code;
 *   - run-batch timeout kill grace sized for that rescue (remote-bundle) or a local worker checkpoint;
 *   - ONE worktree checkpoint primitive (`checkpointWorktree`) for timeout / failure rescue and for the
 *     dirty resume worktree auto-checkpoint that runs BEFORE `localPinReason` placement;
 *   - live `[dispatch-worker] PROGRESS` heartbeats (emitted by dispatch-worker, passed through unbuffered
 *     by worker-exec) and the `handoff-postcommit` tag for exit-42 stops after a commit on a clean tree;
 *   - bounded timeout auto-resume (`runWithTimeoutAutoResume`, wired by the `--dag` runner): a node that timed out
 *     AFTER the rescue kept >= 1 worker commit gets ONE verify-and-finish continuation pass on the same branch.
 */

import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { JOB_PROFILES } from './pool-profiles.mjs'

/** Remote rescue window after a SIGTERM: the remote worker checkpoints and the job script bundles HEAD. */
export const REMOTE_RESCUE_GRACE_MS = 90_000
/** Extra run-batch kill grace on top of the rescue window for the scp + `git fetch` bundle pull-back. */
const REMOTE_RESCUE_PULL_MARGIN_MS = 60_000
/** run-batch kill grace for a timed-out local Claude worker: abort the session, then commit the checkpoint. */
const LOCAL_CHECKPOINT_GRACE_MS = 15_000
/** dispatch-worker heartbeat cadence while a worker session runs. */
const PROGRESS_HEARTBEAT_MS = 60_000
export const PROGRESS_PREFIX = '[dispatch-worker] PROGRESS'
export const HANDOFF_POSTCOMMIT_STATUS = 'handoff-postcommit'
const REMOTE_CMD_PID_FILE = 'cmd.pid'
const REMOTE_TMP_PATH_RE = /^\/[A-Za-z0-9._/@+-]+$/
const PID_WAIT_TRIES = 20
/** Upper bound of the rescue signal script's pid-file wait (0.5s polls) plus slack for the kill itself. */
export const REMOTE_SIGNAL_PID_WAIT_MS = PID_WAIT_TRIES * 500 + 5000

export const timeoutCheckpointSubject = stream => `wip(${stream}): timeout-checkpoint`
const resumeCheckpointSubject = stream => `wip(${stream}): resume-checkpoint before placement`

/** Agent-docs-author trailer value a Neon host checkpoint commit attests (branch-name independent). */
export const AGENT_DOCS_AUTHOR_TRAILER = 'Agent-docs-author: gemini-4-neon'

/**
 * The ONE host checkpoint commit message builder: a job whose model authors agent docs (Gemini Neon) carries the
 * attestation trailer on every host checkpoint (agy implement commit, resume checkpoint); other models never do.
 */
export function checkpointCommitMessage(subject, authorsAgentDocs) {
  return authorsAgentDocs ? `${subject}\n\n${AGENT_DOCS_AUTHOR_TRAILER}` : subject
}

/** First trimmed stderr line of a failed git step (`exit=<code>` when the git runner reports no stderr). */
const gitFailureDetail = r => {
  const line = String(r.stderr ?? '')
    .trim()
    .split('\n')[0]
    .trim()
  return line || `exit=${r.code}`
}

// ---------------------------------------------------------------------------------------------
// Remote SIGTERM rescue (pool-scheduler remote-exec)
// ---------------------------------------------------------------------------------------------

/** Remote job-script line recording the job's process-group leader for the SIGTERM rescue. */
export const REMOTE_CMD_PID_LINE = `printf '%s\\n' "$CMD_PID" > "$REMOTE_TMP/${REMOTE_CMD_PID_FILE}"`

/** POSIX sh run over a second ssh: SIGTERM the remote job's process group (waits briefly for the pid file). */
export function buildRemoteCmdSignalScript(remoteTmp) {
  if (
    typeof remoteTmp !== 'string' ||
    !REMOTE_TMP_PATH_RE.test(remoteTmp) ||
    remoteTmp.includes('..')
  ) {
    throw new TypeError(`invalid remote tmp dir ${JSON.stringify(remoteTmp)}`)
  }
  const pidFile = `${remoteTmp}/${REMOTE_CMD_PID_FILE}`
  return [
    `i=0; while [ ! -s "${pidFile}" ] && [ "$i" -lt ${PID_WAIT_TRIES} ]; do sleep 0.5; i=$((i + 1)); done`,
    `P=$(cat "${pidFile}" 2>/dev/null || true)`,
    'if [ -z "$P" ]; then echo "kovo-rescue: no remote CMD_PID" >&2; exit 3; fi',
    // `kill -s SIG --` (not `kill -SIG --`): dash's builtin rejects `--` after a `-SIG` operand (Illegal number).
    'kill -s TERM -- "-$P" 2>/dev/null || kill -s TERM -- "$P"',
  ].join('\n')
}

function defaultKillGroup(child, say) {
  try {
    process.kill(-child.pid, 'SIGTERM')
  } catch (groupErr) {
    try {
      child.kill('SIGTERM')
    } catch (err) {
      say(
        `[pool-scheduler] REMOTE_RESCUE_KILL_FAILED pid=${child.pid} group=${groupErr?.code} child=${err?.code ?? err?.message}`,
      )
    }
  }
}

/**
 * Local half of the remote SIGTERM rescue. `listen(target)` handles SIGTERM / SIGINT on `target` (the CLI
 * passes `process`); the first signal forwards SIGTERM to the remote CMD_PID via `signalRemote(remoteTmp)`
 * and arms a `graceMs` timer that terminates the (detached) ssh stream child; a second signal kills it now.
 * The caller keeps reading the stream, so the job script's OUT_SHA marker still arrives and the bundle is
 * pulled back. `settle()` disarms the timer once the stream closed.
 */
export function createRemoteRescue({
  signalRemote,
  graceMs = REMOTE_RESCUE_GRACE_MS,
  say = () => {},
  deps = {},
} = {}) {
  const timers = deps.timers ?? globalThis
  const killGroup = deps.killGroup ?? (child => defaultKillGroup(child, say))
  let child = null
  let remoteTmp = null
  let signal = null
  let timer = null
  const killChild = why => {
    if (!child) return
    say(`[pool-scheduler] REMOTE_RESCUE_KILL_STREAM why=${why} pid=${child.pid}`)
    killGroup(child)
  }
  const forward = () => {
    say(
      `[pool-scheduler] REMOTE_RESCUE signal=${signal} grace=${Math.round(graceMs / 1000)}s: SIGTERM -> remote CMD_PID`,
    )
    Promise.resolve()
      .then(() => signalRemote(remoteTmp))
      .then(
        r => {
          if (r && r.code !== 0)
            say(
              `[pool-scheduler] REMOTE_RESCUE_SIGNAL_FAILED code=${r.code} ${String(r.stderr ?? r.error ?? '').trim()}`,
            )
        },
        err => say(`[pool-scheduler] REMOTE_RESCUE_SIGNAL_FAILED error=${err?.message ?? err}`),
      )
    timer = timers.setTimeout(() => {
      timer = null
      killChild('grace-expired')
    }, graceMs)
    timer?.unref?.()
  }
  const trigger = sig => {
    if (signal) return killChild('second-signal')
    signal = sig
    if (child) return forward()
    say(`[pool-scheduler] REMOTE_RESCUE signal=${sig} stage=no-remote-job (nothing to rescue)`)
  }
  return {
    get signal() {
      return signal
    },
    attach(c, tmp) {
      child = c
      remoteTmp = tmp
    },
    settle() {
      if (timer) timers.clearTimeout(timer)
      timer = null
      child = null
    },
    listen(target) {
      if (typeof target?.on !== 'function') return () => {}
      const handlers = { SIGTERM: () => trigger('SIGTERM'), SIGINT: () => trigger('SIGINT') }
      for (const [k, h] of Object.entries(handlers)) target.on(k, h)
      return () => {
        for (const [k, h] of Object.entries(handlers)) target.off?.(k, h)
      }
    },
  }
}

/**
 * remote-exec exit for a job stream: a rescued (signalled) run never reports success; a null code (no status read
 * back) or the transport's `unreachableCode` (ssh / INFRA_FAULT 75) stays `unreachableCode`, never a job verdict.
 */
export function remoteJobExitCode(code, signal, unreachableCode) {
  if (code && code !== unreachableCode) return code
  if (signal) return signal === 'SIGINT' ? 130 : 143
  return code === 0 ? 0 : unreachableCode
}

/** run-batch SIGTERM->SIGKILL grace for a timed-out or cancelled job: room for the remote rescue or a local checkpoint. */
export function timeoutKillGraceMs(job, killGraceMs) {
  if (job?.remoteBundleDispatch)
    return Math.max(killGraceMs, REMOTE_RESCUE_GRACE_MS + REMOTE_RESCUE_PULL_MARGIN_MS)
  if (JOB_PROFILES[job?.kind]?.requiresClaude)
    return Math.max(killGraceMs, LOCAL_CHECKPOINT_GRACE_MS)
  return killGraceMs
}

// ---------------------------------------------------------------------------------------------
// Worktree checkpoints (one primitive: timeout / failure rescue + dirty resume auto-checkpoint)
// ---------------------------------------------------------------------------------------------

/**
 * Worktree checkpoint excludes (`git add -A -- . :(exclude)<p>`). Every pattern STARTS with a wildcard: an exclude
 * whose literal prefix names a gitignored path (the `node_modules` symlinks, `/.kovo/`) makes `git add` exit 1 even
 * though it staged everything else. Covers node_modules at any depth plus every `.kovo*` run-state path (handoff
 * file, tsc buildinfo, scratch) at the repo root and in any subdirectory.
 */
export const WORKTREE_CHECKPOINT_EXCLUDES = Object.freeze([
  '*node_modules',
  '*node_modules/*',
  '[.]kovo*',
  '*/.kovo*',
])

/**
 * Stage everything except `excludes` and commit it as `subject` (`--no-verify`, fallback identity).
 * `git(cwd, args) -> { code, stdout, stderr? }`. -> `{ committed, error, detail }` (error null when nothing to
 * commit; detail = git's first stderr line of the failed step, null on success).
 */
export function checkpointWorktree(wt, { subject, git, excludes = [] }) {
  const add = git(wt, ['add', '-A', '--', '.', ...excludes.map(p => `:(exclude)${p}`)])
  if (add.code !== 0)
    return { committed: false, error: 'git-add-failed', detail: gitFailureDetail(add) }
  if (git(wt, ['diff', '--cached', '--quiet']).code === 0)
    return { committed: false, error: null, detail: null }
  const ident = git(wt, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
  const c = git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', subject])
  return c.code === 0
    ? { committed: true, error: null, detail: null }
    : { committed: false, error: 'git-commit-failed', detail: gitFailureDetail(c) }
}

/**
 * Bring a folder forward when its branch moved on elsewhere (a merge in another worktree, a fetch). The folder still has
 * the files of the commit it was last on, the newest line of its own HEAD log, so a checkpoint would undo what came
 * since. Local edits stay; git refuses when one of them is in a file that changed on the branch. A merge with open
 * conflicts belongs to whoever started it: a commit would end it with the conflict markers in the files.
 */
function readyForCheckpoint(wt, git) {
  const unmerged = git(wt, ['ls-files', '--unmerged']).stdout.trim()
  if (unmerged) {
    const detail = `conflicts are open in ${unmerged.split('\t')[1]?.split('\n')[0]}`
    return { committed: false, error: 'merge-unfinished', detail }
  }
  const last = git(wt, ['log', '-g', '-1', '--format=%H', 'HEAD']).stdout.trim()
  const head = git(wt, ['rev-parse', 'HEAD']).stdout.trim()
  if (!last || last === head) return null
  const moved = git(wt, ['read-tree', '-m', '-u', last, 'HEAD'])
  if (moved.code === 0) return null
  return { committed: false, error: 'branch-moved-elsewhere', detail: gitFailureDetail(moved) }
}

/**
 * Auto-checkpoint every dirty, checked-out `<branchPrefix><stream>` resume worktree BEFORE placement, so a
 * retry on a dirty worktree is not pinned local by `localPinReason`. Never for `--pool local` / dry runs.
 * `claim(stream)` -> `{ claim }` | `{ owner }` (probeRepairClaim): a stream whose repair claim another live
 * process holds is skipped (`RESUME_CHECKPOINT_SKIPPED_OWNED`), never committed into.
 * `isDocsAuthor(model)` (dispatch-agy isGeminiAgentDocsAuthor) picks the agent-docs author trailer per job.
 */
export function checkpointDirtyResumes(
  opts,
  ctx,
  { branchPrefix, git, excludes, claim, isDocsAuthor, say = () => {} },
) {
  if (opts.dryRun || opts.pool === 'local') return []
  const done = []
  for (const job of opts.jobs ?? []) {
    if (job.mode !== 'implement' || job.targetMirror) continue
    const wt = ctx.worktreeByBranch.get(`${branchPrefix}${job.stream}`)
    if (wt === undefined || !ctx.worktreeDirty(wt)) continue
    const probe = claim(job.stream)
    if (!probe.claim) {
      say(
        `[kovo-dispatch] RESUME_CHECKPOINT_SKIPPED_OWNED stream=${job.stream} owner=${probe.owner}`,
      )
      continue
    }
    let r
    try {
      const subject = checkpointCommitMessage(
        resumeCheckpointSubject(job.stream),
        isDocsAuthor(job.model ?? ''),
      )
      r = readyForCheckpoint(wt, git) ?? checkpointWorktree(wt, { subject, git, excludes })
    } finally {
      probe.claim.release()
    }
    say(
      `[kovo-dispatch] RESUME_AUTO_CHECKPOINT job=${job.stream} worktree=${wt} committed=${r.committed ? 1 : 0}${r.error ? ` reason=${r.error} detail=${JSON.stringify(r.detail)}` : ''}`,
    )
    done.push({ stream: job.stream, worktree: wt, ...r })
  }
  return done
}

// ---------------------------------------------------------------------------------------------
// Progress heartbeats + post-commit handoff tag (dispatch-worker) and live passthrough (worker-exec)
// ---------------------------------------------------------------------------------------------

function formatElapsed(ms) {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`
}

/**
 * HEAD / commits-since-start / dirtiness of a worker worktree. `gitOut(cwd, args) -> string | null`,
 * `dirtyLines(wt) -> string[] | null` (null = unreadable -> `dirty: null`, never tagged clean).
 */
export function worktreeProgressFacts({ worktree, startHead, gitOut, dirtyLines }) {
  const head = gitOut(worktree, ['rev-parse', 'HEAD'])
  const moved = Boolean(startHead && head && head !== startHead)
  const count = moved ? Number(gitOut(worktree, ['rev-list', '--count', `${startHead}..HEAD`])) : 0
  const dirty = dirtyLines(worktree)
  return {
    head,
    commits: Number.isInteger(count) ? count : null,
    dirty: dirty === null ? null : dirty.length > 0,
  }
}

export function formatProgressLine({ elapsedMs, head, commits, dirty }) {
  const d = dirty === null || dirty === undefined ? '-' : dirty ? 1 : 0
  return `${PROGRESS_PREFIX} elapsed=${formatElapsed(elapsedMs)} head=${head ? head.slice(0, 8) : '-'} commits=${commits ?? '-'} dirty=${d}\n`
}

/** Inverse of `formatElapsed` (`42s` / `75m03s`) -> ms, null when malformed. */
function parseElapsed(token) {
  if (typeof token !== 'string' || !token.endsWith('s')) return null
  const body = token.slice(0, -1)
  const m = body.indexOf('m')
  const mins = m === -1 ? '0' : body.slice(0, m)
  const secs = m === -1 ? body : body.slice(m + 1)
  if (!/^\d+$/.test(mins) || !/^\d+$/.test(secs)) return null
  return (Number(mins) * 60 + Number(secs)) * 1000
}

/**
 * `formatProgressLine` heartbeats in a log text, in order -> `[{ elapsedMs, head, commits }]` (`commits` null when
 * unknown). Lines without a parseable elapsed time or HEAD are skipped: they are never evidence of progress.
 */
export function parseProgressHeartbeats(text) {
  const out = []
  for (const line of String(text).split('\n')) {
    if (!line.startsWith(`${PROGRESS_PREFIX} `)) continue
    const fields = new Map()
    for (const kv of line
      .slice(PROGRESS_PREFIX.length + 1)
      .trim()
      .split(' ')) {
      const eq = kv.indexOf('=')
      if (eq > 0) fields.set(kv.slice(0, eq), kv.slice(eq + 1))
    }
    const elapsedMs = parseElapsed(fields.get('elapsed'))
    const head = fields.get('head')
    if (elapsedMs === null || !head || head === '-') continue
    const c = fields.get('commits') ?? ''
    out.push({ elapsedMs, head, commits: /^\d+$/.test(c) ? Number(c) : null })
  }
  return out
}

/** Periodic PROGRESS heartbeat (unref'd interval; `stop()` disposes it). */
export function startProgressHeartbeat({
  write,
  probe,
  startedAt,
  intervalMs = PROGRESS_HEARTBEAT_MS,
  now = Date.now,
  timers = globalThis,
}) {
  if (!(intervalMs > 0)) return { stop() {} }
  const timer = timers.setInterval(() => {
    write(formatProgressLine({ elapsedMs: now() - startedAt, ...probe() }))
  }, intervalMs)
  timer?.unref?.()
  return { stop: () => timers.clearInterval(timer) }
}

/** `{ startHead, head, commits }` when an exit-42 stop came after >= 1 commit on a clean tree, else null. */
export function postCommitStop({ startHead, facts }) {
  if (!startHead || !facts?.head || facts.head === startHead || facts.dirty !== false) return null
  return { startHead, head: facts.head, commits: facts.commits }
}

/**
 * Stdout sink for worker-exec: `[dispatch-worker] PROGRESS` lines go to `live` immediately (so run-batch
 * logs and the remote ssh stream see them while the worker runs); everything else is buffered for `text()`.
 */
export function createProgressPassthrough(live) {
  let buffered = ''
  let pending = ''
  return {
    write(chunk) {
      pending += String(chunk)
      let nl
      while ((nl = pending.indexOf('\n')) !== -1) {
        const line = pending.slice(0, nl + 1)
        pending = pending.slice(nl + 1)
        if (line.startsWith(PROGRESS_PREFIX)) live.write(line)
        else buffered += line
      }
      return true
    },
    text: () => buffered + pending,
  }
}

// ---------------------------------------------------------------------------------------------
// Bounded timeout auto-resume (`--dag` nodes): ONE verify-and-finish continuation pass
// ---------------------------------------------------------------------------------------------

/** Per-node manifest opt-out key (`"autoResumeTimeout": false`); the pass is on by default. */
export const AUTO_RESUME_TIMEOUT_KEY = 'autoResumeTimeout'
const AUTO_RESUME_TIMEOUT_ATTEMPT = 'attempt=1/1' // structural: a continuation pass is never itself resumed

/**
 * Pure verdict for a finished first pass -> `{ resume, reason, workerCommits }`. `rescue` is the job log's parsed
 * RESCUE marker (`{ committed }`, null when absent); `commitsSinceStart` counts commits on the branch past its
 * pre-run tip (null = unreadable). The host's own timeout-checkpoint commit (`committed=1`) is never worker
 * progress: only a timeout that kept >= 1 commit the worker authored itself is resumed.
 */
export function timeoutResumeVerdict({ enabled, aborted, timedOut, rescue, commitsSinceStart }) {
  const no = (reason, workerCommits = 0) => ({ resume: false, reason, workerCommits })
  if (!timedOut) return no('not-timeout')
  if (!enabled) return no('disabled')
  if (aborted) return no('aborted')
  if (!rescue) return no('not-rescued')
  if (!Number.isInteger(commitsSinceStart)) return no('commits-unreadable')
  const workerCommits = Math.max(0, commitsSinceStart - (rescue.committed ? 1 : 0))
  if (workerCommits < 1) return no('no-worker-commits', workerCommits)
  return { resume: true, reason: 'timeout-after-commits', workerCommits }
}

/** The focused continuation brief: keep every commit, verify, finish, and hand straight to the landing gates. */
export function buildTimeoutResumePrompt({ stream, branch, since, workerCommits, brief }) {
  return [
    `# Timeout continuation for \`${stream}\` (AUTO_RESUME_TIMEOUT ${AUTO_RESUME_TIMEOUT_ATTEMPT})`,
    '',
    `Your previous pass on \`${branch}\` hit the dispatch wall clock (exit 124) AFTER committing ${workerCommits}`,
    'commit(s). The host rescued them onto the branch. Do NOT restart or redo the work: every commit already on',
    'the branch is preserved and is the starting point of this pass.',
    '',
    '## Verify and finish',
    `1. \`git log --oneline ${since}..HEAD\` and \`git status\`: review what is committed. A trailing`,
    `   \`${timeoutCheckpointSubject(stream)}\` commit holds files that were uncommitted at the timeout: finish them.`,
    '2. Run the validation the original brief requires (typecheck, the tests you touched, the formatter).',
    '3. Fix only what those checks surface, inside the original lease, and commit cleanly on the branch',
    '   (never push / merge / touch main).',
    '4. Exit 0 once green: the host proceeds straight into kernel review / preflight / merge. This is the ONLY',
    '   continuation pass: exit non-zero if you cannot finish.',
    '',
    '## Original brief (reference only; the work is already committed)',
    '',
    brief,
  ].join('\n')
}

/** `refs/heads/<branch>` tip, or null when the branch does not exist (yet). */
function branchTip(repoRoot, branch, git) {
  if (!branch) return null
  const r = git(repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${branch}^{commit}`])
  return r.code === 0 && String(r.stdout ?? '').trim() ? String(r.stdout).trim() : null
}

function commitsSince(repoRoot, branch, since, git) {
  if (!branch || !since) return null
  const r = git(repoRoot, ['rev-list', '--count', `${since}..refs/heads/${branch}`])
  const n = String(r.stdout ?? '').trim()
  return r.code === 0 && /^\d+$/.test(n) ? Number(n) : null
}

/**
 * Run one implement DAG node (`planFor(opts)` + `execute(plan, opts)` -> `{ exitCode, rows }`) and, when the
 * first pass timed out after keeping >= 1 worker commit (`timeoutResumeVerdict`), dispatch exactly ONE
 * continuation pass on the same stream / branch with the verify-and-finish brief. The continuation's own
 * outcome (merged, failed, timed out again) is final: it is never resumed. `isTimeout(row)` / `rescueOf(row)`
 * are injected (run-batch exit code, parsed RESCUE marker) so this module never imports the dispatch scripts.
 * -> `{ plan, exitCode, rows }` (`plan`: the node's first plan).
 */
export async function runWithTimeoutAutoResume(nodeOpts, deps) {
  const { planFor, execute, git, isTimeout, rescueOf, enabled, isAborted, say, env } = deps
  const plan = planFor(nodeOpts)
  const pj = plan.jobs?.[0]
  const since = branchTip(plan.repoRoot, pj?.branch, git) ?? pj?.baseSha ?? null
  const first = await execute(plan, nodeOpts)
  const row = first.rows[0]
  const timedOut = Boolean(pj?.mode === 'implement' && row && isTimeout(row))
  const verdict = timeoutResumeVerdict({
    enabled,
    aborted: isAborted(),
    timedOut,
    rescue: timedOut ? rescueOf(row) : null,
    commitsSinceStart: timedOut ? commitsSince(plan.repoRoot, pj.branch, since, git) : null,
  })
  if (!timedOut) return { plan, ...first }
  const at = `job=${pj.stream} branch=${pj.branch} worker_commits=${verdict.workerCommits}`
  if (!verdict.resume) {
    say(`[kovo-dispatch] AUTO_RESUME_TIMEOUT_SKIP ${at} reason=${verdict.reason}`)
    return { plan, ...first }
  }
  say(
    `[kovo-dispatch] AUTO_RESUME_TIMEOUT ${at} ${AUTO_RESUME_TIMEOUT_ATTEMPT} since=${since.slice(0, 8)}`,
  )
  const job = nodeOpts.jobs[0]
  const prompt = buildTimeoutResumePrompt({
    stream: pj.stream,
    branch: pj.branch,
    since,
    workerCommits: verdict.workerCommits,
    brief: readFileSync(job.promptFile, 'utf8'),
  })
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-timeout-resume-'))
  try {
    const promptFile = join(tmp, 'continuation.md')
    writeGeneratedBrief(promptFile, prompt)
    const resumeOpts = { ...nodeOpts, jobs: [{ ...job, promptFile }] }
    const next = await execute(planFor(resumeOpts), resumeOpts)
    const r = next.rows[0]
    const why = !r ? 'no-result' : isTimeout(r) ? 'timeout-again' : `exit-${r.exit}`
    say(
      `[kovo-dispatch] AUTO_RESUME_TIMEOUT_DONE job=${pj.stream} ${AUTO_RESUME_TIMEOUT_ATTEMPT} exit=${r?.exit ?? '-'}` +
        (r?.exit === 0 ? '' : ` stop=${why} (no further continuation)`),
    )
    return { plan, ...next }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

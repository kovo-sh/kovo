/**
 * The remote post-job session (post-job-placement.mts `runPostJobSession`): `pool-scheduler.mjs remote-exec` of one
 * dispatch-worker session on a placed pool node (the `bash -c` frame it runs, the decoding of the scheduler result back
 * into the session's own spawnSync-shaped result) and the pull-back of its commits onto agents/<stream>. A leaf:
 * post-job-placement.mts imports it through `RemoteSessionPort`, never the reverse.
 */
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { cappedRunSh } from './child-mem-cap.mts'
import { KOVO_TMPDIR_SHELL_PRELUDE, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { casDeleteBranch, type GitRun } from './git-branch-cas.mts'
import { CANONICAL_LAYOUT } from './pool-registry.mts'

/** A spawnSync-shaped run result (`null` status = killed by a signal / spawn error). */
export interface SpawnResult {
  readonly status: number | null
  readonly stdout?: unknown
  readonly stderr?: unknown
  /** The session itself exited 0, but its commits could not be put on the branch: why, and the ref that keeps them. */
  readonly pullBackFault?: string
}
/**
 * Sourced by remote Claude sessions on a pool node (kovo-dispatch buildJobCommand shares it). A shell word expanded on
 * the executing node, so it is the canonical state layout with `~` as `$HOME` (never this host's resolved state dir).
 */
export const ANTHROPIC_ENV_FILE = `${CANONICAL_LAYOUT.state.replace(/^~(?=\/)/, '$HOME')}/anthropic-env.sh`
/** Loads that login into a session's shell on the node; a node without the file keeps its own `/login`. */
export const ANTHROPIC_ENV_SH = `if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi`
/** Shell words bound on the executing node (never re-quoted): its worktree and the materialized prompt. */
const REMOTE_WORKTREE = '"$PWD"'
const REMOTE_PROMPT = '"$KOVO_POST_JOB_PROMPT"'
/**
 * `remote-exec --json` sends the node's whole output to the scheduler's stderr (its stdout is the JSON result), so
 * the session's stdout crosses it as ONE base64 line on the node's stderr (line-buffered by the scheduler, hence never
 * split) after the session exits; `remoteSessionResult` decodes it back into `stdout` (local-run parity).
 */
const REMOTE_STDOUT_FRAME = 'KOVO_POST_JOB_STDOUT_B64 '
const SHA_RE = /^[0-9a-f]{40}$/

const text = (v: unknown): string => (v == null ? '' : String(v))
const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/** Last stdout line as a JSON object (the pool-scheduler `--json` result), else null. */
export function lastJsonLine(stdout: unknown): Record<string, unknown> | null {
  const last = text(stdout).trim().split('\n').pop() ?? ''
  try {
    const v: unknown = JSON.parse(last)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
  } catch {
    return null // no / partial JSON: the caller reads it as "no decision" (local) or a failed run
  }
}

/** `fallbackLocal` reason of a pool-scheduler remote-exec / remote-gate `--json` result, else null. */
export function remoteFallbackReason(r: SpawnResult): string | null {
  const res = lastJsonLine(r.stdout)
  return res?.fallbackLocal === true ? text(res.reason) || 'unreachable' : null
}

/** The session parts the remote command needs (post-job-placement `PostJobSessionSpec`). */
interface RemoteSessionSource {
  readonly prompt: string
  readonly argv: (at: { worktree: string; promptFile: string }) => string[]
}

/**
 * The `bash -c` command a pool node runs: prompt materialized under its KOVO_TMPDIR, worker in its worktree. The
 * worktree is the job's own commit, whose launcher may cap nothing: the memory cap is part of this command instead.
 */
function remoteSessionCommand(spec: RemoteSessionSource): string {
  const argv = spec.argv({ worktree: REMOTE_WORKTREE, promptFile: REMOTE_PROMPT })
  const words = argv.map(a => (a === REMOTE_WORKTREE || a === REMOTE_PROMPT ? a : shellQuote(a)))
  const b64 = Buffer.from(spec.prompt, 'utf8').toString('base64')
  return [
    KOVO_TMPDIR_SHELL_PRELUDE,
    ANTHROPIC_ENV_SH,
    'KOVO_POST_JOB_PROMPT="$(mktemp "$KOVO_TMPDIR/kovo-post-job-XXXXXX")"',
    'KOVO_POST_JOB_OUT="$(mktemp "$KOVO_TMPDIR/kovo-post-job-out-XXXXXX")"',
    `trap 'rm -f "$KOVO_POST_JOB_PROMPT" "$KOVO_POST_JOB_OUT"' EXIT`,
    `printf '%s' ${shellQuote(b64)} | base64 -d > "$KOVO_POST_JOB_PROMPT"`,
    cappedRunSh(),
    `kovo_mem_capped post-job node ${words.join(' ')} > "$KOVO_POST_JOB_OUT"`,
    'kovo_post_job_rc=$?',
    `printf '${REMOTE_STDOUT_FRAME}%s\\n' "$(base64 < "$KOVO_POST_JOB_OUT" | tr -d '\\n')" >&2`,
    'exit "$kovo_post_job_rc"',
  ].join('\n')
}

/**
 * The scheduler result re-shaped as the session's own: `stdout` = the decoded REMOTE_STDOUT_FRAME (the last one: it
 * is written after the session exits), `stderr` = the node's output without it. A clean exit with no frame fails
 * closed: callers read verdicts from `stdout` and must never see an empty one in place of the session's.
 */
function remoteSessionResult(r: SpawnResult): SpawnResult {
  const err = text(r.stderr)
  const at = err.lastIndexOf(REMOTE_STDOUT_FRAME)
  if (at < 0) {
    if (r.status !== 0) return { status: r.status, stdout: '', stderr: err }
    return { status: 1, stdout: '', stderr: `${err}\nremote session stdout frame missing` }
  }
  const end = err.indexOf('\n', at)
  const b64 = err.slice(at + REMOTE_STDOUT_FRAME.length, end < 0 ? err.length : end)
  const stdout = Buffer.from(b64, 'base64').toString('utf8')
  return {
    status: r.status,
    stdout,
    stderr: err.slice(0, at) + (end < 0 ? '' : err.slice(end + 1)),
  }
}

/** The placement context one remote session runs through (post-job-placement's ctx, narrowed). */
export interface RemoteSessionPort {
  readonly repoRoot: string
  /** The pool job kind the session is billed as. */
  readonly jobKind: string
  /** `node <dispatcher pool-scheduler.mjs> ...args`. */
  readonly scheduler: (args: readonly string[]) => SpawnResult
  /** `git -C <cwd> ...args`: how the run ended (git-branch-cas `GitRun`; the scratch-ref CAS delete reads its codes). */
  readonly git: (cwd: string, args: readonly string[]) => GitRun
  /** One operator log line (a kept scratch ref after a CAS miss). */
  readonly say: (line: string) => void
}
/** The job-done fields a session reads (post-job-placement `PostJobRef`). */
interface SessionJob {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
}
/** `fellBack`: the remote was unreachable before anything ran (the caller decides the fallback). */
type RemoteSession = { readonly fellBack: string } | { readonly result: SpawnResult }

/**
 * Put the local worktree on the job's branch; null = it is. A resume detaches the worktree for its remote run, and the
 * re-attach can be refused. A detached one is only moved when that loses nothing: no edits, and a HEAD the branch holds.
 */
function attachWorktree(job: SessionJob, port: RemoteSessionPort): string | null {
  const git = (...args: string[]) => port.git(job.localWorktree, args)
  const ref = `refs/heads/${job.branch}`
  const on = git('symbolic-ref', '-q', 'HEAD')
  if (outOf(on) === ref) return null
  const notOn = `worktree ${job.localWorktree} is not on ${job.branch}`
  // Exit 1 is git's answer for a detached HEAD; another branch or a fault is left alone.
  if (on.kind !== 'exited' || on.code !== 1) return notOn
  const status = git('status', '--porcelain')
  if (status.kind !== 'exited' || status.code !== 0) return `${notOn}: git status failed`
  if (status.stdout.trim()) return `${notOn}: detached with uncommitted edits`
  const held = git('merge-base', '--is-ancestor', 'HEAD', ref)
  if (held.kind !== 'exited' || held.code !== 0)
    return `${notOn}: detached at a commit the branch does not hold`
  const co = git('checkout', '-q', job.branch)
  return co.kind === 'exited' && co.code === 0 ? null : `${notOn}: git checkout: ${whyOf(co)}`
}

/** What a failed git run said on stderr, without its hints (git ends a refusal with a bare `Aborting`), or its fault. */
const whyOf = (r: GitRun): string => {
  if (r.kind !== 'exited') return r.detail
  const lines = r.stderr.split('\n').map(l => l.trim())
  return lines.filter(l => l && !l.startsWith('hint:')).join(' | ') || `exit ${r.code}`
}

/**
 * Fast-forward agents/<stream> (checked out in the local worktree) onto the pulled-back sha; null = done, also when the
 * branch already holds that sha. The run's own
 * scratch ref is removed only while it still points at the fetched `sha` (compare-and-swap): a moved ref or a faulted
 * delete keeps it and logs one line, and a failed fast-forward keeps it as the recovery ref the error names.
 */
function fastForwardPulled(
  job: SessionJob,
  sha: string,
  scratch: string,
  port: RemoteSessionPort,
): string | null {
  const ref = `refs/heads/${job.branch}`
  const has = port.git(port.repoRoot, ['merge-base', '--is-ancestor', sha, ref])
  if (has.kind !== 'exited' || has.code !== 0) {
    const off = attachWorktree(job, port)
    if (off !== null) return `${off} (kept on ${scratch})`
    const ff = port.git(job.localWorktree, ['merge', '--ff-only', '--quiet', sha])
    if (ff.kind !== 'exited' || ff.code !== 0)
      return `git merge --ff-only ${sha.slice(0, 12)}: ${whyOf(ff)} (kept on ${scratch})`
  }
  const del = casDeleteBranch(args => port.git(port.repoRoot, args), scratch, sha)
  if (del.kind === 'moved')
    port.say(
      `[kovo-dispatch] POST_JOB_SCRATCH_KEPT ref=${scratch} moved=${del.tip.slice(0, 12)} fetched=${sha.slice(0, 12)}`,
    )
  else if (del.kind === 'infra_fault')
    port.say(
      `[kovo-dispatch] POST_JOB_SCRATCH_KEPT ref=${scratch} fault=${del.fault}: ${del.detail}`,
    )
  return null
}

/**
 * The run-scoped pull-back ref: the scheduler force-fetches the session's result into it, so it must never be a ref
 * an earlier run on the same stream still owns (a kept recovery ref after a failed fast-forward).
 */
const scratchRef = (stream: string): string =>
  `kovo-post-job/${stream}/${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`

/** A run's trimmed stdout when it exited 0, else '' (never a ref name or sha). */
const outOf = (r: GitRun): string => (r.kind === 'exited' && r.code === 0 ? r.stdout.trim() : '')

/** Run `spec` on the placed node `p` (remote-exec of the branch head) and pull its commits back. */
export function runRemoteSession(
  job: SessionJob,
  spec: RemoteSessionSource,
  p: { readonly host: string; readonly node: string },
  port: RemoteSessionPort,
): RemoteSession {
  const ref = `refs/heads/${job.branch}^{commit}`
  const head = outOf(port.git(port.repoRoot, ['rev-parse', '--verify', '--quiet', ref]))
  if (!SHA_RE.test(head))
    return { result: { status: 1, stdout: '', stderr: `cannot resolve ${job.branch}` } }
  const scratch = scratchRef(job.stream)
  const args = ['remote-exec', '--host', p.host, '--node-name', p.node, '--repo', port.repoRoot]
  args.push('--base-ref', head, '--job-name', `post-job-${job.stream}`, '--job-kind', port.jobKind)
  // The command is a 0600 file (remote-exec ships it on ssh stdin), never an argv string: it inlines the prompt, and a
  // long repair prompt would fail execve with E2BIG (Linux MAX_ARG_STRLEN, 128 KiB) before the session starts.
  const cmdDir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-post-job-cmd-'))
  const cmdFile = join(cmdDir, 'cmd.sh')
  let r: SpawnResult
  try {
    writeFileSync(cmdFile, remoteSessionCommand(spec), { mode: 0o600 })
    r = port.scheduler([...args, '--branch', scratch, '--cmd-file', cmdFile, '--json'])
  } finally {
    rmSync(cmdDir, { recursive: true, force: true })
  }
  const fellBack = remoteFallbackReason(r)
  if (fellBack !== null) return { fellBack }
  const res = lastJsonLine(r.stdout)
  const pulled =
    typeof res?.resultSha === 'string' && SHA_RE.test(res.resultSha) ? res.resultSha : null
  // A failed run's pulled-back commits land too (as a failed local session's would); its exit still fails closed.
  const ffError = pulled ? fastForwardPulled(job, pulled, scratch, port) : null
  const session = remoteSessionResult(r)
  if (ffError === null) return { result: session }
  const stderr = `${text(session.stderr)}\npull-back: ${ffError}`
  const failed = { status: 1, stdout: session.stdout, stderr }
  // Only a clean session is a pull-back failure; one that failed by itself stays a failed session.
  return { result: session.status === 0 ? { ...failed, pullBackFault: ffError } : failed }
}

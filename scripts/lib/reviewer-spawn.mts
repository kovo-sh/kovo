/**
 * Spawn-time binary resolution + self-describing spawn failures for the Opus diff reviewer and its drivers.
 *
 * A bare command (the local reviewer's `claude`) is resolved against the CHILD env's PATH at spawn time, through
 * every symlink, to the real executable (the Claude native installer's `~/.local/bin/claude` is a symlink into
 * `~/.local/share/claude/versions/`, which the auto-updater rewrites under running reviews). A PATH hit that is a
 * dangling symlink is named in the failure reason instead of collapsing into a bare `spawn-error: ENOENT`, and every
 * spawn failure carries the failing `cmd`, the resolved binary, and the `cwd` (with whether each still exists).
 * Also home of the detached process-group spawn of the review driver (`runReviewDriver`) and of the one reviewer
 * env (`consumerUnitEnv`): the post-merge review child's PATH comes from the standing consumer's systemd unit, never from
 * whichever lander / operator shell happened to start it.
 */
import { spawn, spawnSync } from 'node:child_process'
import {
  accessSync,
  constants,
  existsSync,
  lstatSync,
  readlinkSync,
  realpathSync,
  statSync,
} from 'node:fs'
import { delimiter, isAbsolute, join, resolve } from 'node:path'

export type SpawnCommand =
  | { readonly ok: true; readonly path: string }
  | { readonly ok: false; readonly reason: string }

const errCode = (err: unknown): string =>
  String((err as NodeJS.ErrnoException)?.code ?? (err as Error)?.message ?? err)

/** One PATH candidate: the real executable file, or why it is not one (`null` = nothing there at all). */
function probeCandidate(candidate: string): SpawnCommand | null {
  let link: string | null = null
  try {
    if (lstatSync(candidate).isSymbolicLink()) link = readlinkSync(candidate)
  } catch (err) {
    if (
      (err as NodeJS.ErrnoException).code === 'ENOENT' ||
      (err as NodeJS.ErrnoException).code === 'ENOTDIR'
    )
      return null
    return { ok: false, reason: `${candidate}: ${errCode(err)}` }
  }
  try {
    const real = realpathSync(candidate)
    if (!statSync(real).isFile())
      return { ok: false, reason: `${candidate} -> ${real} is not a file` }
    accessSync(real, constants.X_OK)
    return { ok: true, path: real }
  } catch (err) {
    const via = link === null ? candidate : `${candidate} -> ${link} (dangling symlink)`
    return { ok: false, reason: `${via}: ${errCode(err)}` }
  }
}

/**
 * Resolve `cmd` to the absolute real path the child will exec, at spawn time. A path-like `cmd` resolves against
 * `cwd`; a bare name walks `env.PATH` (the child's PATH, as libuv's execvp would). Never falls back to the bare name:
 * a miss is `{ ok: false }` naming the PATH and every unusable hit (dangling symlink, not executable).
 */
export function resolveSpawnCommand(
  cmd: string,
  env: NodeJS.ProcessEnv,
  cwd: string,
): SpawnCommand {
  if (cmd.includes('/')) {
    const abs = isAbsolute(cmd) ? cmd : resolve(cwd, cmd)
    return probeCandidate(abs) ?? { ok: false, reason: `${abs}: ENOENT` }
  }
  const dirs = String(env.PATH ?? '')
    .split(delimiter)
    .filter(Boolean)
  const misses: string[] = []
  for (const dir of dirs) {
    const hit = probeCandidate(join(isAbsolute(dir) ? dir : resolve(cwd, dir), cmd))
    if (hit?.ok) return hit
    if (hit) misses.push(hit.reason)
  }
  const tried = misses.length ? `; unusable: ${misses.join('; ')}` : ''
  return {
    ok: false,
    reason: `${cmd} not found on PATH=${dirs.join(delimiter) || '(empty)'}${tried}`,
  }
}

const existence = (p: string): string => (existsSync(p) ? p : `${p} (missing)`)

/** `spawn-error: <code> cmd=<cmd> [resolved=<path>] cwd=<cwd>`: the failure names its own binary and worktree. */
export function describeSpawnFailure(
  err: unknown,
  at: { cmd: string; resolved: string | null; cwd: string },
): string {
  const resolved =
    at.resolved !== null && at.resolved !== at.cmd ? ` resolved=${existence(at.resolved)}` : ''
  return `spawn-error: ${errCode(err)} cmd=${at.cmd}${resolved} cwd=${existence(at.cwd)}`
}

/** Pre-spawn resolution miss, in the same `spawn-error: ENOENT ...` shape as a failed spawn. */
export function unresolvedSpawnReason(cmd: string, reason: string, cwd: string): string {
  return `spawn-error: ENOENT cmd=${cmd} cwd=${existence(cwd)} (${reason})`
}

/** Grace between SIGTERM and SIGKILL for reviewer groups (CLI) and for merge-batch's review-driver backstop. */
export const REVIEWER_KILL_GRACE_MS = 2_000
export const DRIVER_KILL_GRACE_MS = REVIEWER_KILL_GRACE_MS + 3_000

/** Signal a whole process group (pgid = leader pid); an already-gone group (ESRCH) is not an error. */
export function signalGroup(pid: number, signal: NodeJS.Signals): void {
  try {
    process.kill(-pid, signal)
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ESRCH') throw err
  }
}

/** `transportError`: the driver never ran (spawn failure), so a re-run may succeed where this one could not. */
export type DriverResult =
  | { code: number | null; out: string; reason?: string; transportError?: undefined }
  | { code: null; out: ''; reason: string; transportError: true }

/**
 * Spawn `node <args>` (the review driver) as its own process group. On `backstopMs` the whole group gets SIGTERM,
 * then SIGKILL after `graceMs` (an aborted `signal` does the same at once); resolves `{ code, out, reason? }` only
 * once the child has CLOSED, so the caller may delete the driver's worktree afterwards.
 */
export function runReviewDriver(
  args: string[],
  o: {
    cwd: string
    env: NodeJS.ProcessEnv
    backstopMs: number
    signal?: AbortSignal | null
    graceMs?: number
  },
): Promise<DriverResult> {
  const { cwd, env, backstopMs, signal = null, graceMs = DRIVER_KILL_GRACE_MS } = o
  return new Promise(done => {
    let out = ''
    let reason = ''
    let killTimer: NodeJS.Timeout | undefined
    const child = spawn(process.execPath, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'inherit'],
      detached: true,
    })
    const stop = (why: string) => {
      if (reason || !child.pid) return
      reason = why
      signalGroup(child.pid, 'SIGTERM')
      killTimer = setTimeout(() => signalGroup(child.pid!, 'SIGKILL'), graceMs)
    }
    const guard = setTimeout(() => stop('review process exceeded its timeout grace'), backstopMs)
    const onAbort = () => stop(String(signal?.reason ?? 'review driver aborted'))
    if (signal?.aborted) onAbort()
    else signal?.addEventListener('abort', onAbort, { once: true })
    const settle = (r: DriverResult) => {
      clearTimeout(guard)
      clearTimeout(killTimer)
      signal?.removeEventListener('abort', onAbort)
      done(r)
    }
    child.stdout.on('data', (c: Buffer) => {
      out += c
    })
    child.on('error', err => {
      const failure = describeSpawnFailure(err, { cmd: process.execPath, resolved: null, cwd })
      settle({ code: null, out: '', reason: failure, transportError: true })
    })
    child.on('close', code => settle(reason ? { code: null, out: '', reason } : { code, out }))
  })
}

/** The standing merge-train consumer: its unit's configured `Environment=PATH` is the post-merge reviewer's PATH. */
export const REVIEW_HOST_UNIT = 'kovo-merge-queue-daemon.service'

/** Words of a `systemctl show` Environment= value: space-separated, `"..."`-quoted with backslash escapes. */
function environmentWords(value: string): string[] {
  const words: string[] = []
  let cur: string | null = null
  let quoted = false
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!
    if (ch === '\\' && i + 1 < value.length) {
      i += 1
      cur = (cur ?? '') + value[i]
    } else if (ch === '"') {
      quoted = !quoted
      cur ??= ''
    } else if (!quoted && (ch === ' ' || ch === '\t')) {
      if (cur !== null) words.push(cur)
      cur = null
    } else cur = (cur ?? '') + ch
  }
  if (cur !== null) words.push(cur)
  return words
}

/**
 * An env resolution, not a verdict: `unresolved` (systemctl failed / killed, unit not loaded, no PATH) only makes the
 * review DEGRADED_ASYNC (inconclusive, re-run by --replay-errors), never PASS / BLOCK.
 */
export type ConsumerUnitEnv =
  | { readonly kind: 'unit-path'; readonly env: NodeJS.ProcessEnv }
  | { readonly kind: 'unresolved'; readonly reason: string }

/**
 * The reviewer env of a post-merge review: `base` with PATH replaced by the standing consumer unit's configured
 * `Environment=PATH` (`systemctl --user show REVIEW_HOST_UNIT`). Who landed the batch (daemon, merge-stream.sh, an
 * operator shell with a foreign PATH) or replayed it never changes where `claude` resolves. Fails closed with a
 * self-describing reason when the unit is not loaded or sets no PATH: there is no fallback to the caller's PATH.
 */
export function consumerUnitEnv(base: NodeJS.ProcessEnv): ConsumerUnitEnv {
  const argv = ['--user', 'show', REVIEW_HOST_UNIT, '--property=LoadState,Environment']
  const what = `reviewer-env: systemctl ${argv.join(' ')}`
  const r = spawnSync('systemctl', argv, { env: base, encoding: 'utf8' })
  if (r.error)
    return { kind: 'unresolved', reason: `${what}: ${errCode(r.error)} (PATH=${base.PATH ?? ''})` }
  if (r.status !== 0)
    return {
      kind: 'unresolved',
      reason: `${what} exited ${r.status ?? r.signal}: ${String(r.stderr).trim()}`,
    }
  const props = new Map<string, string>()
  for (const line of String(r.stdout).split('\n')) {
    const at = line.indexOf('=')
    if (at > 0) props.set(line.slice(0, at), line.slice(at + 1))
  }
  const unitPath = environmentWords(props.get('Environment') ?? '')
    .filter(w => w.startsWith('PATH='))
    .map(w => w.slice('PATH='.length))
    .pop()
  const loadState = props.get('LoadState') ?? '(none)'
  if (loadState !== 'loaded' || !unitPath)
    return {
      kind: 'unresolved',
      reason:
        `reviewer-env: ${REVIEW_HOST_UNIT} LoadState=${loadState} ` +
        `${unitPath ? '' : 'sets no Environment=PATH '}(the reviewer PATH comes only from that unit)`,
    }
  return { kind: 'unit-path', env: { ...base, PATH: unitPath } }
}

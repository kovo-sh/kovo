/**
 * The one post-merge review child starter (QA 9978a2f6e): the first run (post-merge-review.mts
 * `startPostMergeReview`), the auto-replay (post-merge-review-auto-replay.mts) and the operator `--replay-errors`
 * pass (check-post-merge-review.mts) all spawn `node post-merge-review.mts run ...` through
 * `spawnScopedReviewChild`; so does the P0
 * fix-forward supervisor (post-merge-p0-dispatch.mts). The child runs in its own transient systemd scope
 * `kovo-pmr-<reviewId>-<attempt>` (a fresh attempt suffix per spawn: a rerun or replay of the same range never
 * collides with a unit systemd still holds, QA 6f19eae57; the `kovo-pmr-` prefix stays for the failover stop) in the
 * dispatcher's worker slice (worker-memcap config + probe), so a consumer stop or restart never takes it down with
 * the consumer's cgroup. Without usable user systemd (memcap disabled, e.g. hermetic `node --test`, or no user
 * manager) it runs unscoped and every such spawn is announced (`POST_MERGE_REVIEW_UNSCOPED`). No new caps: the scope
 * only changes cgroup ownership.
 *
 * A spawn or scope failure is reviewer infra, never a review outcome: it comes back as a typed `transport_failed`
 * failure (sync: `spawn_failed`; async child `error` event: `onSpawnError`), which auto-replay re-dispatches. An
 * awaited scoped child also carries a start witness (`startWitness`): a preload (`--import`
 * post-merge-review-start-marker.mts) writes a marker file once node runs, so a systemd-run exit before node ever
 * started (a refused unit) is told apart from the review child's own exit code and classified as transport.
 *
 * `spawnScopedChild` is the same starter for the merge train's other long-lived children (orphan-repair dispatch,
 * docs fast lane, pool sync): each names its own unit prefix and unscoped line. `systemd-run --scope` execs the command
 * in place, so the returned child's pid is the command's own pid, scoped or not.
 */
import type { ChildProcess, spawn, StdioOptions } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { closeSync, existsSync, mkdirSync, openSync, rmSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { assertNever } from './merge-infra-verdict.mts'
import { describeSpawnFailure } from './reviewer-spawn.mts'
import { withSessionBus } from './session-bus-env.mts'

export type SystemRun = (
  cmd: string,
  args: string[],
) => { status: number | null; error?: Error; stdout?: string; stderr?: string }

/** The slice of scripts/lib/worker-memcap.mjs (dispatcher scopes) the review child's scope reuses. */
interface MemCapLib {
  resolveMemCapConfig(
    o: Record<string, never>,
    env: NodeJS.ProcessEnv,
  ): { enabled: boolean; reason: string | null; slice: string }
  probeSystemdScope(o: {
    config: { slice: string }
    run: SystemRun
    platform: NodeJS.Platform
    apply: boolean
  }): { available: boolean; reason: string | null }
  makeSystemRunner(env: NodeJS.ProcessEnv): SystemRun
}
const memcap = (await import(
  pathToFileURL(join(resolve(dirname(fileURLToPath(import.meta.url))), 'worker-memcap.mjs')).href
)) as MemCapLib

/** Host probes for the review child's scope (tests inject a fake runner + env). */
export interface ScopeProbe {
  env: NodeJS.ProcessEnv
  run: SystemRun
  platform: NodeJS.Platform
}

/** The production probe: memcap config from `env`, the real `systemd-run` / `systemctl` runner. */
export function defaultScopeProbe(env: NodeJS.ProcessEnv): ScopeProbe {
  return { env, run: memcap.makeSystemRunner(env), platform: process.platform }
}

/** Where the review child runs: its own transient scope, or a plain detached child (memcap disabled / unavailable). */
export type ReviewScope =
  | { readonly kind: 'scoped'; readonly argv: readonly string[] }
  | { readonly kind: 'disabled' | 'unavailable'; readonly reason: string }

/** One spawn attempt's unit suffix: base36 ms + 24 random bits, so two attempts of one reviewId never share a unit. */
const attemptSuffix = (): string => `${Date.now().toString(36)}-${randomBytes(3).toString('hex')}`

function reviewScopePrefix(unit: string, probe: ScopeProbe): ReviewScope {
  const config = memcap.resolveMemCapConfig({}, probe.env)
  if (!config.enabled) return { kind: 'disabled', reason: String(config.reason) }
  const p = memcap.probeSystemdScope({
    config,
    run: probe.run,
    platform: probe.platform,
    apply: false,
  })
  if (!p.available) return { kind: 'unavailable', reason: String(p.reason) }
  const scope = ['--user', '--scope', '--quiet', '--collect', `--unit=${unit}`]
  return { kind: 'scoped', argv: ['systemd-run', ...scope, `--slice=${config.slice}`, '--'] }
}

/** A review child that never started: reviewer infra, so always the replayable `transport_failed` class. */
export interface ReviewSpawnFailure {
  readonly errorClass: 'transport_failed'
  readonly reason: string
}

/** Env var naming the start-marker file the preload writes (post-merge-review-start-marker.mts). */
const START_MARKER_ENV = 'KOVO_PMR_START_MARKER'
const START_MARKER_MODULE = new URL('./post-merge-review-start-marker.mts', import.meta.url).href

/**
 * Did node itself start? `started`: node ran (an unscoped spawn IS node; a scoped one wrote its marker).
 * `not_started`: the scoped child exited without node ever running (systemd-run refused the unit).
 * `unobserved`: a detached scoped child (fire-and-forget: nobody awaits its exit, so nothing is armed).
 * Read it only after the child's `close`; it consumes the marker file.
 */
export type ReviewChildStart = 'started' | 'not_started' | 'unobserved'

export type ScopedSpawnResult =
  | {
      readonly kind: 'started'
      readonly child: ChildProcess
      readonly scope: ReviewScope
      readonly startWitness: () => ReviewChildStart
    }
  | ({ readonly kind: 'spawn_failed' } & ReviewSpawnFailure)

/** Host seams of a scoped spawn a caller may inject (tests); omitted ones are the real spawn / systemd probe. */
export interface ScopedSpawnSeams {
  readonly spawnChild?: typeof spawn
  readonly scopeProbe?: ScopeProbe
}

/** Whose child it is: its unit is `<unitPrefix>-<id>-<attempt>`; an unscoped spawn is announced as `<unscopedTag> id=…`. */
export interface ScopedChildName {
  readonly unitPrefix: string
  readonly id: string
  readonly unscopedTag: string
}

/** Child stdout + stderr: appended to a log file, or discarded (the child keeps its own log). */
export type ScopedChildOutput =
  | { readonly kind: 'append'; readonly logPath: string }
  | { readonly kind: 'discard' }

interface ScopedSpawnBase {
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  /** true: own process group + unref'd (fire-and-forget); false: the caller awaits the child's `close`. */
  readonly detached: boolean
  readonly spawnChild: typeof spawn
  readonly scopeProbe: ScopeProbe
  readonly say: (line: string) => void
  /** The child's async `error` event (spawn failed after `spawnChild` returned). */
  readonly onSpawnError: (failure: ReviewSpawnFailure) => void
}
export interface ScopedSpawnDeps extends ScopedSpawnBase {
  /** Child stdout + stderr are appended here. */
  readonly logPath: string
}
export interface ScopedChildDeps extends ScopedSpawnBase {
  readonly output: ScopedChildOutput
}

/** Spawn `node <nodeArgs...>` as review child `reviewId` in its own `kovo-pmr-<reviewId>-<attempt>` scope (module doc). */
export function spawnScopedReviewChild(
  reviewId: string,
  nodeArgs: readonly string[],
  { logPath, ...deps }: ScopedSpawnDeps,
): ScopedSpawnResult {
  const name = {
    unitPrefix: 'kovo-pmr',
    id: reviewId,
    unscopedTag: 'POST_MERGE_REVIEW_UNSCOPED',
  }
  return spawnScopedChild(name, nodeArgs, { ...deps, output: { kind: 'append', logPath } })
}

/** A systemd unit name word: a branch's `/` (and anything else outside the unit alphabet) becomes `_`. */
const unitWord = (s: string): string => s.replace(/[^\w.-]+/g, '_')

/** The child's stdio, opened for the spawn and closed in the parent right after it. */
function openOutput(output: ScopedChildOutput): { stdio: StdioOptions; close: () => void } {
  switch (output.kind) {
    case 'discard':
      return { stdio: 'ignore', close: () => {} }
    case 'append': {
      mkdirSync(dirname(output.logPath), { recursive: true })
      const fd = openSync(output.logPath, 'a', 0o600)
      return { stdio: ['ignore', fd, fd], close: () => closeSync(fd) }
    }
    default:
      return assertNever(output)
  }
}

/** Spawn `node <nodeArgs...>` in its own transient scope `<unitPrefix>-<id>-<attempt>` (module doc). */
export function spawnScopedChild(
  name: ScopedChildName,
  nodeArgs: readonly string[],
  deps: ScopedChildDeps,
): ScopedSpawnResult {
  let cmd = process.execPath
  try {
    const suffix = attemptSuffix()
    const scope = reviewScopePrefix(
      `${name.unitPrefix}-${unitWord(name.id)}-${suffix}`,
      deps.scopeProbe,
    )
    // Every unscoped spawn is announced (disabled AND unavailable): that child dies with the caller's cgroup.
    if (scope.kind !== 'scoped')
      deps.say(`${name.unscopedTag} id=${name.id} kind=${scope.kind} reason=${scope.reason}`)
    // Armed only for an awaited scoped child: unscoped, the spawned process is node; detached, nobody reads it.
    const marker =
      scope.kind === 'scoped' && !deps.detached && deps.output.kind === 'append'
        ? `${deps.output.logPath}.${suffix}.started`
        : null
    const nodeArgv = marker
      ? [process.execPath, '--import', START_MARKER_MODULE, ...nodeArgs]
      : [process.execPath, ...nodeArgs]
    const argv = scope.kind === 'scoped' ? [...scope.argv, ...nodeArgv] : nodeArgv
    const env = withSessionBus(marker ? { ...deps.env, [START_MARKER_ENV]: marker } : deps.env)
    cmd = argv[0]!
    const { stdio, close } = openOutput(deps.output)
    let child: ChildProcess
    try {
      child = deps.spawnChild(cmd, argv.slice(1), {
        cwd: deps.cwd,
        env,
        detached: deps.detached,
        stdio,
      })
    } finally {
      close()
    }
    child.on('error', err =>
      deps.onSpawnError({
        errorClass: 'transport_failed',
        reason: describeSpawnFailure(err, { cmd, resolved: null, cwd: deps.cwd }),
      }),
    )
    if (deps.detached) child.unref()
    const startWitness = (): ReviewChildStart => {
      if (scope.kind !== 'scoped') return 'started'
      if (marker === null) return 'unobserved'
      const seen = existsSync(marker)
      rmSync(marker, { force: true })
      return seen ? 'started' : 'not_started'
    }
    return { kind: 'started', child, scope, startWitness }
  } catch (err) {
    const reason = `spawn-error: ${String((err as Error)?.message ?? err)} cmd=${cmd}`
    return { kind: 'spawn_failed', errorClass: 'transport_failed', reason }
  }
}

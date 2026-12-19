/**
 * The one post-merge review child starter (QA 9978a2f6e): the first run (post-merge-review.mts
 * `startPostMergeReview`), the auto-replay (post-merge-review-auto-replay.mts) and the operator `--replay-errors`
 * pass (check-post-merge-review.mts) all spawn `node post-merge-review.mts run ...` through
 * `spawnScopedReviewChild`; so do the kernel post-review child (kernel-post-merge-review.mts) and the P0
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
 */
import type { ChildProcess, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { closeSync, existsSync, mkdirSync, openSync, rmSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { describeSpawnFailure } from './reviewer-spawn.mts'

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

export interface ScopedSpawnDeps {
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  /** Child stdout + stderr are appended here. */
  readonly logPath: string
  /** true: own process group + unref'd (fire-and-forget); false: the caller awaits the child's `close`. */
  readonly detached: boolean
  readonly spawnChild: typeof spawn
  readonly scopeProbe: ScopeProbe
  readonly say: (line: string) => void
  /** The child's async `error` event (spawn failed after `spawnChild` returned). */
  readonly onSpawnError: (failure: ReviewSpawnFailure) => void
}

/** Spawn `node <nodeArgs...>` as review child `reviewId` in its own `kovo-pmr-<reviewId>-<attempt>` scope (module doc). */
export function spawnScopedReviewChild(
  reviewId: string,
  nodeArgs: readonly string[],
  deps: ScopedSpawnDeps,
): ScopedSpawnResult {
  let cmd = process.execPath
  try {
    const suffix = attemptSuffix()
    const scope = reviewScopePrefix(`kovo-pmr-${reviewId}-${suffix}`, deps.scopeProbe)
    // Every unscoped spawn is announced (disabled AND unavailable): that child dies with the caller's cgroup.
    if (scope.kind !== 'scoped')
      deps.say(
        `POST_MERGE_REVIEW_UNSCOPED id=${reviewId} kind=${scope.kind} reason=${scope.reason}`,
      )
    // Armed only for an awaited scoped child: unscoped, the spawned process is node; detached, nobody reads it.
    const marker =
      scope.kind === 'scoped' && !deps.detached ? `${deps.logPath}.${suffix}.started` : null
    const nodeArgv = marker
      ? [process.execPath, '--import', START_MARKER_MODULE, ...nodeArgs]
      : [process.execPath, ...nodeArgs]
    const argv = scope.kind === 'scoped' ? [...scope.argv, ...nodeArgv] : nodeArgv
    const env = marker ? { ...deps.env, [START_MARKER_ENV]: marker } : deps.env
    cmd = argv[0]!
    mkdirSync(dirname(deps.logPath), { recursive: true })
    const fd = openSync(deps.logPath, 'a', 0o600)
    let child: ChildProcess
    try {
      child = deps.spawnChild(cmd, argv.slice(1), {
        cwd: deps.cwd,
        env,
        detached: deps.detached,
        stdio: ['ignore', fd, fd],
      })
    } finally {
      closeSync(fd)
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

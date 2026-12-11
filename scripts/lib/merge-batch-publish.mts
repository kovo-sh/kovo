/**
 * Per-landing publication for scripts/merge-batch.mjs (split out of the 800-line merge train).
 *
 * With `--push`, every landing (plain batch pass, lone rolling passer, rolling group, bisect half) reaches origin
 * as soon as it lands, not when the whole solo fan-out ends:
 *   - `createLandingPublisher().land()` sequences one landing: the flocked `prepare` stage (red-lock re-check, base
 *     CAS, fast-forward feasibility, PASS stamp; base untouched) -> `pushLanding()` -> the `follow` stage that moves
 *     the local base after origin. Every fail-closed check runs before origin moves; once origin accepted the
 *     landing it is landed (a local follow failure only warns that local <base> lags origin).
 *   - `pushLanding()` pushes the gated landing commit as a plain fast-forward of origin's <base> (never force)
 *     BEFORE the local CAS fast-forward, so a rejected push never leaves a local-only landing. A rejection where
 *     origin really moved (fetched origin tip not contained in the landing) is `rejected`: merge-batch re-gates
 *     the group on top of that origin tip through its moved-base path (`solve`). Any other push failure (offline,
 *     auth) is `failed`: the landing stays local, warns, and the end-of-run push retries it.
 *   - `createLandingPublisher().landed()` runs after the local fast-forward: logs `LANDING_PUSHED`, starts the
 *     async pool sync (`sync-remote-main.mjs --async`), and settles the landed tickets (`onLanded`) so dispatcher
 *     waits see `landed` within one gate of the pass.
 *   - `finish()` is the end-of-run housekeeping: a catch-up push only for unpushed landings, one pool sync when the
 *     final base was not synced yet, and the opt-in post-landing hooks (`runPostLandingHooks`).
 * Every hook child runs under a registered timeout (`LANDING_GIT_TIMEOUT_MS` for push / fetch,
 * `WARM_FARM_SYNC_TIMEOUT_MS` for the warm-farm sync): merge-batch holds the merge + queue locks while it publishes,
 * so a stalled remote must fail the hook loudly (`timed out after <n>ms`) instead of wedging the merge train.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import type { FastForwardResult, LandingStage } from './merge-batch-landing.mts'

const SCRIPTS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')

/** Bound on one landing `git push` / `git fetch` (merge-queue-daemon `pushBase` uses the same 120s). */
export const LANDING_GIT_TIMEOUT_MS = 120_000
/** Bound on one `sync-warm-farm.sh` run (bundle streamed over ssh to the warm-farm host). */
export const WARM_FARM_SYNC_TIMEOUT_MS = 10 * 60_000

export interface HookResult {
  readonly status: number | null
  readonly stdout?: string
  readonly stderr?: string
  /** Spawn failure or timeout (`ETIMEDOUT`): the child never reported a status. */
  readonly error?: Error
}
/** Child-process seam for push / fetch / warm-farm hooks (merge-batch `deps.runHook`); `timeoutMs` is required. */
export type RunHook = (
  cmd: string,
  args: readonly string[],
  o: { readonly cwd: string; readonly timeoutMs: number },
) => HookResult

export const defaultRunHook: RunHook = (cmd, args, { cwd, timeoutMs }) =>
  spawnSync(cmd, args, {
    cwd,
    timeout: timeoutMs,
    env: ensureKovoTmpEnv(),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })

const lastLine = (s: unknown) =>
  String(s || '')
    .trim()
    .split('\n')
    .slice(-1)[0] || ''

/** A hook child that never reported a status: `timed out after <n>ms` / `spawn failed: …`; null when it exited. */
function hookAbort(r: HookResult, timeoutMs: number): string | null {
  if (!r.error) return null
  const code = (r.error as NodeJS.ErrnoException).code
  return code === 'ETIMEDOUT'
    ? `timed out after ${timeoutMs}ms`
    : `spawn failed: ${r.error.message}`
}

export type PushOutcome =
  | { readonly kind: 'pushed' }
  | { readonly kind: 'rejected'; readonly originTip: string }
  | { readonly kind: 'failed'; readonly reason: string }

export interface PushIo {
  readonly run: RunHook
  /** Per-child bound for the push and its follow-up fetch (`LANDING_GIT_TIMEOUT_MS` in merge-batch). */
  readonly timeoutMs: number
  readonly revParse: (ref: string) => string
  readonly isAncestor: (a: string, b: string) => boolean
}

/**
 * Plain fast-forward push of `sha` to origin's <base> (never force). On failure, fetch origin's <base>: an origin
 * tip the landing does not contain is `rejected` (another writer landed); anything else is `failed`.
 */
export function pushLanding(repo: string, base: string, sha: string, io: PushIo): PushOutcome {
  const o = { cwd: repo, timeoutMs: io.timeoutMs }
  const p = io.run('git', ['push', 'origin', `${sha}:refs/heads/${base}`], o)
  if (p.status === 0) return { kind: 'pushed' }
  const pushWhy = hookAbort(p, io.timeoutMs) ?? `rc=${p.status}: ${lastLine(p.stderr)}`
  const why = `git push origin ${base} ${pushWhy}`
  const tracking = `refs/remotes/origin/${base}`
  const f = io.run('git', ['fetch', '--quiet', 'origin', `+refs/heads/${base}:${tracking}`], o)
  if (f.status !== 0) {
    const fetchWhy = hookAbort(f, io.timeoutMs) ?? `failed: ${lastLine(f.stderr)}`
    return { kind: 'failed', reason: `${why}; fetch ${fetchWhy}` }
  }
  const originTip = io.revParse(tracking)
  if (!originTip || io.isAncestor(originTip, sha)) return { kind: 'failed', reason: why }
  return { kind: 'rejected', originTip }
}

/** The structured LANDING_PUSHED telemetry line (one per landing pushed to origin). */
export function formatLandingPushedLine(s: { group: number; sha: string; msSincePass: number }) {
  return `LANDING_PUSHED group=${s.group} sha=${s.sha} ms_since_pass=${s.msSincePass}`
}

/** Detached `sync-remote-main.mjs --async` (pool nodes pick up <base>); a spawn failure only warns. */
export function spawnRemoteSync(repo: string, warn: (m: string) => void) {
  const sync = join(repo, 'scripts', 'sync-remote-main.mjs')
  if (!existsSync(sync)) return
  try {
    spawn(process.execPath, [sync, '--async'], {
      cwd: repo,
      detached: true,
      stdio: 'ignore',
    }).unref()
  } catch (err) {
    warn(`sync-remote-main not started: ${err instanceof Error ? err.message : String(err)}`)
  }
}

export interface HookOpts {
  readonly repo: string
  readonly base: string
  readonly push?: boolean
  readonly syncWarmFarm?: boolean
}
export interface HookDeps {
  readonly runHook?: RunHook
  /** Catch-up push bound (default `LANDING_GIT_TIMEOUT_MS`; the publisher passes its own `timeoutMs`). */
  readonly gitTimeoutMs?: number
  readonly warn?: (m: string) => void
  readonly info?: (m: string) => void
}
export interface HookOutcome {
  push?: 'ok' | 'failed'
  sync?: 'ok' | 'offline' | 'failed'
}

/**
 * Opt-in post-landing hooks (only after <base> fast-forwarded on a PASS gate; never on --dry-run). Both
 * are non-fatal — the landing already happened — so a rejected push or an offline warm-farm host
 * (sync-warm-farm.sh exit 75) only warns. Returns `{ push?: 'ok'|'failed', sync?: 'ok'|'offline'|'failed' }`.
 * deps.runHook(cmd, args, { cwd }) => { status, stderr } is the test seam.
 */
export function runPostLandingHooks(opts: HookOpts, deps: HookDeps = {}): HookOutcome {
  const run = deps.runHook || defaultRunHook
  const warn = deps.warn || ((m: string) => process.stderr.write(`merge-batch: warning: ${m}\n`))
  const out: HookOutcome = {}
  if (opts.push) {
    const timeoutMs = deps.gitTimeoutMs ?? LANDING_GIT_TIMEOUT_MS
    const p = run('git', ['push', 'origin', opts.base], { cwd: opts.repo, timeoutMs })
    out.push = p.status === 0 ? 'ok' : 'failed'
    const abort = hookAbort(p, timeoutMs)
    const why = abort ? `(${abort})` : `(rc=${p.status}): ${lastLine(p.stderr)}`
    if (p.status !== 0)
      warn(`--push: git push origin ${opts.base} failed ${why}; landed locally — push manually`)
  }
  if (opts.syncWarmFarm) {
    const bin = process.env.KOVO_SYNC_WARM_FARM_BIN || join(SCRIPTS_DIR, 'sync-warm-farm.sh')
    const r = run('bash', [bin, '--ref', opts.base], {
      cwd: opts.repo,
      timeoutMs: WARM_FARM_SYNC_TIMEOUT_MS,
    })
    out.sync = r.status === 0 ? 'ok' : r.status === 75 ? 'offline' : 'failed'
    const line = lastLine(r.stdout)
    if (line) (deps.info || ((m: string) => process.stderr.write(`${m}\n`)))(line) // `sync-warm-farm: SYNCED ...`
    if (out.sync === 'offline')
      warn('--sync-warm-farm: warm-farm host unreachable; skipped (local merge unaffected)')
    else if (out.sync === 'failed')
      warn(
        `--sync-warm-farm: sync-warm-farm.sh ${hookAbort(r, WARM_FARM_SYNC_TIMEOUT_MS) ?? `exited ${r.status}`}; local merge unaffected`,
      )
  }
  return out
}

/** One landing, as merge-batch hands it over: its ordinal, gated commit, ticket branches and gate-pass time. */
export interface Landing {
  readonly group: number
  readonly sha: string
  readonly branches: readonly string[]
  readonly passedAt: number
}

export interface PublisherIo extends PushIo {
  readonly repo: string
  readonly base: string
  /** --push in effect (never on --dry-run). */
  readonly push: boolean
  readonly now: () => number
  readonly say: (line: string) => void
  readonly warn: (m: string) => void
  /** Pool sync of the local <base> (default `spawnRemoteSync`; a no-op under `deps.skipSync`). */
  readonly startSync: () => void
  /** Settle these landed tickets now (merge-train consumer: queue `markLanded`); a no-op outside the train. */
  readonly onLanded: (l: { readonly branches: readonly string[]; readonly sha: string }) => void
}

export type LandOutcome =
  /** `localLag`: origin accepted the landing but the local `follow` fast-forward failed (local <base> lags). */
  | { readonly kind: 'landed'; readonly localLag: string }
  | { readonly kind: 'rejected'; readonly originTip: string }
  /** A fail-closed landing check refused; nothing was published and the base is untouched. */
  | { readonly kind: 'refused'; readonly ff: Exclude<FastForwardResult, { ok: true }> }

export function createLandingPublisher(io: PublisherIo) {
  let pushedSha = ''
  let syncedSha = ''
  return {
    /** One landing: `prepare` -> push -> `follow` with --push, else the single `full` flocked fast-forward. */
    land(l: Landing, ff: (stage: LandingStage) => FastForwardResult): LandOutcome {
      const pre = ff(io.push ? 'prepare' : 'full')
      if (!pre.ok) return { kind: 'refused', ff: pre }
      const pushed = this.push(l)
      if (pushed?.kind === 'rejected') return { kind: 'rejected', originTip: pushed.originTip }
      if (pushed) {
        const r = ff(pushed.kind === 'pushed' ? 'follow' : 'full')
        if (!r.ok && pushed.kind !== 'pushed') return { kind: 'refused', ff: r }
        const lag = r.ok
          ? ''
          : r.status === 'BASE_MOVED'
            ? `${io.base} moved to ${r.current}`
            : r.reason
        if (lag)
          io.warn(
            `--push: ${l.sha.slice(0, 8)} is on origin but local ${io.base} did not follow (${lag})`,
          )
        this.landed(l, pushed)
        return { kind: 'landed', localLag: lag }
      }
      this.landed(l, null)
      return { kind: 'landed', localLag: '' }
    },
    /** Before the local fast-forward: publish the landing to origin (null when --push is off). */
    push(l: Landing): PushOutcome | null {
      if (!io.push) return null
      const r = pushLanding(io.repo, io.base, l.sha, io)
      if (r.kind === 'failed')
        io.warn(
          `--push: ${r.reason}; landing ${l.sha.slice(0, 8)} stays local until the end-of-run push`,
        )
      if (r.kind === 'rejected')
        io.say(
          `LANDING_PUSH_REJECTED group=${l.group} sha=${l.sha} origin=${r.originTip} (re-gating on origin)`,
        )
      return r
    },
    /** After the local fast-forward landed `l`: telemetry, pool sync, early ticket settlement. */
    landed(l: Landing, pushed: PushOutcome | null) {
      if (pushed?.kind === 'pushed') {
        pushedSha = l.sha
        io.say(
          formatLandingPushedLine({
            group: l.group,
            sha: l.sha,
            msSincePass: io.now() - l.passedAt,
          }),
        )
        io.startSync()
        syncedSha = l.sha
      }
      // Final once it reached origin (or when nothing is pushed at all); a failed push settles at cycle end.
      if (!io.push || pushed?.kind === 'pushed') io.onLanded({ branches: l.branches, sha: l.sha })
    },
    /** End-of-run housekeeping over the final landed base. */
    finish(finalSha: string, opts: HookOpts, deps: HookDeps): HookOutcome {
      if (syncedSha !== finalSha) io.startSync()
      // Nothing to catch up when the final local base is contained in the last pushed landing (a lagging follow).
      const catchUp =
        io.push && pushedSha !== finalSha && !(pushedSha && io.isAncestor(finalSha, pushedSha))
      const out = runPostLandingHooks(
        { ...opts, push: catchUp },
        { ...deps, gitTimeoutMs: io.timeoutMs },
      )
      return io.push && !catchUp ? { push: 'ok', ...out } : out // every landing already reached origin
    },
  }
}

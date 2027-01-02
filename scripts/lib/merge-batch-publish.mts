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
 *     the group on top of that origin tip through its moved-base path (`solve`). Any other push failure (push
 *     protection, non-fast-forward, auth / offline / timeout) is `failed`: a typed landing incident
 *     (lib/merge-batch-push-incident.mts) — through the fault-kind table (merge-infra-verdict.mts faultClass) push
 *     protection is a content `violation` (spends a re-queue attempt); any other refusal is an `infra_fault` (MergeOutcome:
 *     FF_FAILED row that never spends a re-queue attempt, local <base> untouched), printed once as
 *     `LANDING_PUSH_BLOCKED reason=<class>`, ledgered for `merge-queue-daemon.mjs --status`, and every later
 *     landing of the run is refused the same way without a push. Local landings never stack up behind a refusing origin.
 *     Every push goes through public-push.mts, which reads the new commits for private content first: a finding is the
 *     incident `private_content` (content, like push protection), a check that could not run `push_guard_fault` (an
 *     outage of this host, dated like a transport outage, that never spends an attempt however long it lasts).
 *     Push protection is a verdict on one landing's content (`content_refused`), not on origin: merge-batch splits a
 *     refused group (bisect), and a landing made only of refused members still pushes behind the incident.
 *     A transport incident keeps the outage's start (`at` of its first transport refusal, never re-stamped by later
 *     runs; a carried incident of another reason never dates it, and any push that reaches origin clears it); once the
 *     outage outlives the registered `landingPushOutageMaxMs`, every refused landing is `LANDING_PUSH_OUTAGE_EXHAUSTED`:
 *     a violation that spends a re-queue attempt (said once, ledgered on the incident) instead of a free re-queue.
 *   - `createLandingPublisher().landed()` runs after the local fast-forward: logs `LANDING_PUSHED`, starts the
 *     async pool sync (`sync-remote-main.mjs --async`), and settles the landed tickets (`onLanded`) so dispatcher
 *     waits see `landed` within one gate of the pass.
 *   - `finish()` is the end-of-run housekeeping: a catch-up push only for unpushed landings (skipped while blocked;
 *     a failed catch-up push is an incident too), one pool sync when the final base was not synced yet, and the
 *     opt-in post-landing hooks (`runPostLandingHooks`).
 * Every hook child runs under a registered timeout (`LANDING_GIT_TIMEOUT_MS` for push / fetch,
 * `WARM_FARM_SYNC_TIMEOUT_MS` for the warm-farm sync): merge-batch holds the merge + queue locks while it publishes,
 * so a stalled remote must fail the hook loudly (`timed out after <n>ms`) instead of wedging the merge train.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import {
  type FaultKind,
  type FaultOutcome,
  assertNever,
  faultOutcome,
} from './merge-infra-verdict.mts'
import type { FastForwardResult, LandingStage } from './merge-batch-landing.mts'
import {
  defaultScopeProbe,
  type ScopedSpawnSeams,
  spawnScopedChild,
} from './post-merge-review-spawn.mts'
import {
  type IncidentReason,
  type LandingPushIncident,
  type PushBlockReason,
  classifyPushFailure,
  clearLandingPushIncident,
  formatLandingPushBlockedLine,
  readLandingPushIncident,
  recordLandingPushIncident,
} from './merge-batch-push-incident.mts'
import { pushPublic } from './public-push.mts'
import { gitOutput } from './public-push-commits.mts'

const SCRIPTS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')

/** Bound on one landing `git push` / `git fetch`. */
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
  | { readonly kind: 'failed'; readonly reason: string; readonly block: PushBlockReason }

export interface PushIo {
  readonly run: RunHook
  /** Gate state dir: holds the landing push incident ledger (`LANDING_PUSH_INCIDENT_FILE`). */
  readonly stateDir: string
  /** Per-child bound for the push and its follow-up fetch (`LANDING_GIT_TIMEOUT_MS` in merge-batch). */
  readonly timeoutMs: number
  readonly revParse: (ref: string) => string
  readonly isAncestor: (a: string, b: string) => boolean
}

/**
 * Plain fast-forward push of `sha` to origin's <base> (never force). On failure, fetch origin's <base>: a tip that IS
 * the landing is `pushed` (origin accepted the ref update before the child timed out / exited non-zero: the landing is
 * on origin); a tip the landing does not contain is `rejected` (another writer landed); anything else is `failed`.
 */
export function pushLanding(repo: string, base: string, sha: string, io: PushIo): PushOutcome {
  const o = { cwd: repo, timeoutMs: io.timeoutMs }
  const { run, stateDir } = io
  const push = pushPublic({ ...o, repo, branch: base, sha, stateDir, run, env: process.env })
  if (push.kind === 'refused') return { kind: 'failed', reason: push.reason, block: push.block }
  const p = push.result
  if (p.status === 0) return { kind: 'pushed' }
  const pushWhy = hookAbort(p, io.timeoutMs) ?? `rc=${p.status}: ${lastLine(p.stderr)}`
  const why = `git push origin ${base} ${pushWhy}`
  const block = classifyPushFailure(`${p.stdout ?? ''}\n${p.stderr ?? ''}`)
  const tracking = `refs/remotes/origin/${base}`
  const f = io.run('git', ['fetch', '--quiet', 'origin', `+refs/heads/${base}:${tracking}`], o)
  if (f.status !== 0) {
    const fetchWhy = hookAbort(f, io.timeoutMs) ?? `failed: ${lastLine(f.stderr)}`
    return { kind: 'failed', reason: `${why}; fetch ${fetchWhy}`, block }
  }
  const originTip = io.revParse(tracking)
  if (originTip === sha) {
    clearLandingPushIncident(stateDir) // the push went through after all
    return { kind: 'pushed' }
  }
  if (!originTip || io.isAncestor(originTip, sha)) return { kind: 'failed', reason: why, block }
  return { kind: 'rejected', originTip }
}

/** The structured LANDING_PUSHED telemetry line (one per landing pushed to origin). */
export function formatLandingPushedLine(s: { group: number; sha: string; msSincePass: number }) {
  return `LANDING_PUSHED group=${s.group} sha=${s.sha} ms_since_pass=${s.msSincePass}`
}

/**
 * Detached `sync-remote-main.mjs --async` (pool nodes pick up <base>) in its own `kovo-remote-sync-` scope, which the
 * sync it re-spawns inherits (post-merge-review-spawn.mts); a spawn failure only warns.
 */
export function spawnRemoteSync(
  repo: string,
  warn: (m: string) => void,
  { spawnChild = spawn, scopeProbe = defaultScopeProbe(process.env) }: ScopedSpawnSeams = {},
) {
  const sync = join(repo, 'scripts', 'sync-remote-main.mjs')
  if (!existsSync(sync)) return
  const failed = (reason: string) => warn(`sync-remote-main not started: ${reason}`)
  const name = { unitPrefix: 'kovo-remote-sync', id: 'main', unscopedTag: 'REMOTE_SYNC_UNSCOPED' }
  const r = spawnScopedChild(name, [sync, '--async'], {
    cwd: repo,
    env: process.env,
    output: { kind: 'discard' }, // the async sync keeps its own sync-remote.log
    detached: true,
    spawnChild,
    scopeProbe,
    say: warn,
    onSpawnError: f => failed(f.reason),
  })
  if (r.kind === 'spawn_failed') failed(r.reason)
}

export interface HookOpts {
  readonly repo: string
  readonly base: string
  /** Gate state dir of the push incident ledger. */
  readonly stateDir: string
  readonly push?: boolean
  readonly syncWarmFarm?: boolean
}
export interface HookDeps {
  readonly runHook?: RunHook
  /** Catch-up push bound (default `LANDING_GIT_TIMEOUT_MS`; the publisher passes its own `timeoutMs`). */
  readonly gitTimeoutMs?: number
  readonly warn?: (m: string) => void
  readonly info?: (m: string) => void
  /** A failed push (default: a warning); the landing publisher turns it into a landing incident. */
  readonly onPushFailed?: (f: { readonly block: PushBlockReason; readonly detail: string }) => void
}
export interface HookOutcome {
  push?: 'ok' | 'failed'
  sync?: 'ok' | 'offline' | 'failed'
}

/** Pushes the local <base> to origin; null: origin has it. */
function catchUpPush(
  { repo, base, stateDir }: HookOpts,
  run: RunHook,
  timeoutMs: number,
): { readonly block: PushBlockReason; readonly detail: string } | null {
  const failed = `git push origin ${base} failed`
  const sha = gitOutput(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${base}^{commit}`])
  if (sha === null)
    return { block: 'push_guard_fault', detail: `${failed}: no local branch ${base}` }
  const push = pushPublic({ repo, branch: base, sha, stateDir, run, timeoutMs, env: process.env })
  if (push.kind === 'refused') return { block: push.block, detail: `${failed}: ${push.reason}` }
  const p = push.result
  if (p.status === 0) return null
  const abort = hookAbort(p, timeoutMs)
  const why = abort ? `(${abort})` : `(rc=${p.status}): ${lastLine(p.stderr)}`
  const block = classifyPushFailure(`${p.stdout ?? ''}\n${p.stderr ?? ''}`)
  return { block, detail: `${failed} ${why}` }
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
    const failure = catchUpPush(opts, run, timeoutMs)
    out.push = failure ? 'failed' : 'ok'
    if (failure && deps.onPushFailed) deps.onPushFailed(failure)
    else if (failure) warn(`--push: ${failure.detail}; landed locally, not on origin`)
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
  /**
   * Push protection refused THIS landing's content: a verdict on whichever member carries it, never on the whole
   * group (merge-batch isolates a multi-member landing; a lone member is FF_FAILED and spends its attempt).
   */
  | { readonly kind: 'content_refused'; readonly note: string }
  /**
   * Origin did not take the landing for a reason that is the same for every member, as a MergeOutcome through the
   * fault-kind table (merge-infra-verdict faultClass): an outage past `landingPushOutageMaxMs` is a `violation`
   * (LANDING_PUSH_OUTAGE_EXHAUSTED: spends an attempt); an unreachable / non-fast-forward origin, or a landing refused
   * behind an earlier incident of the run, is an `infra_fault` (retried).
   */
  | { readonly kind: 'not_published'; readonly outcome: FaultOutcome }

/** Push incident class -> fault kind (the table decides content vs retriable). */
export function pushFaultKind(reason: IncidentReason): FaultKind {
  switch (reason) {
    case 'push_protection':
    case 'private_content':
      return 'push_protection'
    case 'push_guard_fault':
    case 'non_fast_forward':
    case 'transport':
    case 'ledger_unreadable':
      return 'remote'
    default:
      return assertNever(reason)
  }
}

/** Greppable line (and incident-ledger `detail` prefix) of an origin outage past `landingPushOutageMaxMs`. */
export const LANDING_PUSH_OUTAGE_EXHAUSTED = 'LANDING_PUSH_OUTAGE_EXHAUSTED'

export function createLandingPublisher(io: PublisherIo) {
  let pushedSha = ''
  let syncedSha = ''
  /** This run's incident: once set, every later landing is refused without a push. */
  let blocked: LandingPushIncident | null = null
  /**
   * Members of landings push protection refused this run (a content verdict, never origin-wide): a later landing made
   * only of them (merge-batch's split of the refused group) still pushes for its own verdict behind that incident.
   */
  const contentRefused = new Set<string>()
  /** An incident ledgered by an earlier run: the next landing that reaches origin resolves it. */
  let carried = readLandingPushIncident(io.stateDir)
  /** Registered bound on one origin outage as a free `environment` re-queue (run-safety-budgets merge-gate leaf). */
  const outageMaxMs = resolveMergeGateHangBudget('landingPushOutageMaxMs', process.env)
  /** An incident is on the ledger (carried in, or ledgered by this run): the next push that reaches origin clears it. */
  let ledgered = carried !== null
  /**
   * An outage (of the transport, or of the private-content check) started at its first refusal: a carried incident of
   * the same reason and base (never re-stamped by a later run), else now. A carried incident of another reason (e.g.
   * `push_protection`) never dates it.
   */
  const outageStart = (reason: PushBlockReason): string =>
    (reason === 'transport' || reason === 'push_guard_fault') &&
    carried &&
    carried.reason === reason &&
    carried.base === io.base &&
    Number.isFinite(Date.parse(carried.at))
      ? carried.at
      : new Date(io.now()).toISOString()
  const ledger = (i: LandingPushIncident) => {
    try {
      recordLandingPushIncident(io.stateDir, i)
      ledgered = true
    } catch (err) {
      io.warn(
        `landing push incident not ledgered (${err instanceof Error ? err.message : String(err)}); landings halted`,
      )
    }
  }
  /**
   * An outage of origin past `outageMaxMs` stops being a free re-queue: the landing is a violation (spends a re-queue
   * attempt, so tickets end terminal instead of cycling through gates forever), said once and ledgered on the incident.
   * A check of ours that gave no verdict never ends like that: it says nothing about any branch.
   */
  const exhausted = (i: LandingPushIncident): LandingPushIncident | null => {
    const ageMs = io.now() - Date.parse(i.at)
    if (i.reason === 'push_guard_fault' || !(ageMs >= outageMaxMs)) return null
    const line = `${LANDING_PUSH_OUTAGE_EXHAUSTED} reason=${i.reason} base=${i.base} since=${i.at} ceiling_ms=${outageMaxMs}`
    if (!i.detail.startsWith(LANDING_PUSH_OUTAGE_EXHAUSTED)) {
      io.say(line)
      blocked = { ...i, detail: `${line}: ${i.detail}` }
      ledger(blocked)
    }
    return blocked ?? i
  }
  /** `own`: this landing's push was refused (its class decides); else it is refused behind an earlier incident. */
  const refusal = (i: LandingPushIncident, own: boolean): LandOutcome => {
    // Origin answered and refused this content: a verdict on the landing's members, whatever an earlier outage's age.
    if (own && pushFaultKind(i.reason) === 'push_protection') {
      for (const b of i.branches) contentRefused.add(b)
      return { kind: 'content_refused', note: `${formatLandingPushBlockedLine(i)}: ${i.detail}` }
    }
    const spent = exhausted(i)
    if (spent) {
      const note = `${formatLandingPushBlockedLine(spent)}: ${spent.detail}`
      return { kind: 'not_published', outcome: { kind: 'violation', note } }
    }
    const kind = own ? pushFaultKind(i.reason) : 'remote'
    const detail = `${formatLandingPushBlockedLine(i)}: ${i.detail}`
    return { kind: 'not_published', outcome: faultOutcome(kind, detail) }
  }
  const block = (l: Pick<Landing, 'sha' | 'branches'>, reason: PushBlockReason, detail: string) => {
    const i: LandingPushIncident = {
      reason,
      base: io.base,
      sha: l.sha,
      branches: l.branches,
      detail,
      at: outageStart(reason),
    }
    blocked = i
    io.say(formatLandingPushBlockedLine(i))
    ledger(i)
    return i
  }
  const reLandsRefusedContent = (i: LandingPushIncident, l: Landing) =>
    pushFaultKind(i.reason) === 'push_protection' &&
    l.branches.length > 0 &&
    l.branches.every(b => contentRefused.has(b))
  return {
    /** One landing: `prepare` -> push -> `follow` with --push, else the single `full` flocked fast-forward. */
    land(l: Landing, ff: (stage: LandingStage) => FastForwardResult): LandOutcome {
      // Never a second landing behind a refusing origin, except a split re-landing of content push protection refused.
      if (blocked && !reLandsRefusedContent(blocked, l)) return refusal(blocked, false)
      const pre = ff(io.push ? 'prepare' : 'full')
      if (!pre.ok) return { kind: 'refused', ff: pre }
      const pushed = this.push(l)
      if (pushed?.kind === 'rejected') return { kind: 'rejected', originTip: pushed.originTip }
      if (pushed?.kind === 'failed')
        return refusal(blocked ?? block(l, pushed.block, pushed.reason), true)
      if (pushed) {
        const r = ff('follow')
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
      if (r.kind === 'failed') block(l, r.block, r.reason)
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
        if (ledgered) {
          const open = carried ?? blocked
          io.say(
            `LANDING_PUSH_UNBLOCKED reason=${open?.reason ?? '-'} sha=${l.sha} (landing reached origin)`,
          )
          carried = null
          ledgered = false
        }
        io.startSync()
        syncedSha = l.sha
      }
      // Final once it reached origin, or when nothing is pushed at all.
      if (!io.push || pushed?.kind === 'pushed') io.onLanded({ branches: l.branches, sha: l.sha })
    },
    /** End-of-run housekeeping over the final landed base. */
    finish(finalSha: string, opts: Omit<HookOpts, 'stateDir'>, deps: HookDeps): HookOutcome {
      if (syncedSha !== finalSha) io.startSync()
      // Nothing to catch up when the final local base is contained in the last pushed landing (a lagging follow);
      // never push past an open incident of this run.
      const catchUp =
        io.push &&
        !blocked &&
        pushedSha !== finalSha &&
        !(pushedSha && io.isAncestor(finalSha, pushedSha))
      const onPushFailed = (f: { block: PushBlockReason; detail: string }) =>
        void block({ sha: finalSha, branches: [] }, f.block, f.detail)
      const out = runPostLandingHooks(
        { ...opts, stateDir: io.stateDir, push: catchUp },
        { ...deps, gitTimeoutMs: io.timeoutMs, onPushFailed },
      )
      if (blocked) return { ...out, push: 'failed' }
      return io.push && !catchUp ? { push: 'ok', ...out } : out // every landing already reached origin
    },
  }
}

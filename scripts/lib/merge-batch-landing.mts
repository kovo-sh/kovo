/**
 * Landing primitives for scripts/merge-batch.mjs (split out of the 800+ line merge train):
 *
 *   - fastForward(): the CAS fast-forward of refs/heads/<base> AND the `refs/notes/merge-gate` PASS stamp, both
 *     under ONE repo-wide flock (.git/kovo-ref-update.lock, shared with merge-stream.sh). The stamp is written
 *     first; a refused stamp (e.g. a concurrent writer holding refs/notes/merge-gate) is an explicit
 *     `FF_FAILED` with a `stamp_failed:` reason and the base ref is never touched.
 *   - runLandingChecks(): merge-stream.sh parity lanes run on the gated tip before it lands — the Docker
 *     boundary fidelity lane (`run_docker_fidelity`, sourced from the trusted merge-stream.sh beside this
 *     module, its single definition) and the `--integration` early Layer-1 flip gate
 *     (scripts/lib/merge-early-layer1.sh). With this host's `local` node disabled in the compute-pool registry, the
 *     Layer-1 legs never build or run here: `runEarlyLayer1OnPool` (this module's `early-layer1-pool` CLI, launched by
 *     merge-early-layer1.sh) runs them on a leased pool node at the tip and pulls back their exit codes + TAP for
 *     this host to `--rescore`; no node / no artifacts is a typed `unavailable` -> landing `GATE_UNAVAILABLE`
 *     (`fault: 'infra'`, retried, never blame, never a local fallback), as is a lease lapsed mid-run.
 *   - announceMainLanding(): once a landing moved `main` (merge-batch's `landed` outcome: origin accepted the push, or
 *     the local base moved), one schema-v1 `main-landings.jsonl` event per landed ticket via main-landing-bus.mts
 *     `publishMainLanding` (append + detached subscribers). Fail-open: a bus error is logged, never a merge fault.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  keepLaneLog,
  laneLogField,
  LOAD_DOCKER_LANE_SH,
  poolSuiteFailures,
} from './docker-landing-lane.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { registryParked } from './host-parked.mts'
import { hostPackagesMissing } from './link-worktree-deps.mts'
import {
  FAILED_LIST,
  type KnownRedSuite,
  type LaneSuites,
  openSuiteRecords,
  RECORDS_ENV,
  type SuiteRecord,
  WHOLE_MARK,
} from './merge-batch-known-red-container.mts'
import {
  type LandingPriority,
  type MainLandingEvent,
  type MainLandingPaths,
  type PublishOptions,
  type PublishReport,
  publishMainLanding,
  streamOfBranch,
} from './main-landing-bus.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import { assertNever, exitStatus } from './merge-infra-verdict.mts'
import { endJobWait, newJobWait, noteWaitAnswer, waitArgs } from './pool-critical-waiter.mts'
import { runTrainChild } from './merge-train-kernel-review-child.mts'
import { scheduleFullSweepAfterLanding } from './post-merge-full-sweep-owe.mts'
import { type SchedulerSpawn, spawnPoolScheduler } from './post-job-remote-offload.mts'

const SCRIPTS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')
export const DEFAULT_GATE_CMD = 'bash scripts/worker-gate.sh'
const FALLBACK_ID = {
  GIT_AUTHOR_NAME: 'kovo-merge-batch',
  GIT_AUTHOR_EMAIL: 'merge-batch@kovo.local',
  GIT_COMMITTER_NAME: 'kovo-merge-batch',
  GIT_COMMITTER_EMAIL: 'merge-batch@kovo.local',
}

interface GitResult {
  ok: boolean
  out: string
  err: string
}

export interface RedLockSnapshot {
  ino: string
  content: string
}

export type FastForwardResult =
  | { ok: true }
  | { ok: false; status: 'BASE_MOVED'; current: string }
  | { ok: false; status: 'BLOCKED_RED_MAIN' | 'FF_FAILED'; reason: string }

export interface LandingCheckRequest {
  repo: string
  baseSha: string
  tipSha: string
  /** Branch names landing in this tip (an `agents/c*-cutover` ref is an integration promotion). */
  refs: readonly string[]
  integration: boolean
  /** merge-batch state dir; the early Layer-1 run logs under `<stateDir>/merge-logs`. */
  stateDir: string
  /** The tip can no longer land: end the lanes (null: they run to their end). */
  stop: AbortSignal | null
}

/**
 * `infra`: the lanes never produced a verdict (tip worktree, lane loader, spawn) — transient, never branch blame.
 * `lane`: a lane failed on the tip; `logPath` holds its output for the MAIN_RED classifier. `suites`: what its container
 * suites said (absent: unknown, so the failure is never known to be main's own).
 * `known_red`: a lane failed, but only on cases of container suites that fail on the base too, and the rest of the check
 * passed (merge-batch-known-red-container.mts). Only the landing step treats it otherwise than `lane`.
 */
export type LandingCheckResult =
  | { ok: true; reason: '' }
  | { ok: false; fault: 'infra'; reason: string; logPath: string }
  | { ok: false; fault: 'lane'; reason: string; logPath: string; suites?: LaneSuites }
  | {
      ok: false
      fault: 'known_red'
      reason: string
      logPath: string
      known: readonly KnownRedSuite[]
    }

function git(cwd: string, args: readonly string[]): GitResult {
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(),
    maxBuffer: 16 << 20,
  })
  return {
    ok: r.status === 0,
    out: (r.stdout || '').trim(),
    err: (r.stderr || '').trim().split('\n').slice(-1)[0] || '',
  }
}

/** The gate command every merge-batch gate run, gate-cache key and merge-gate stamp digest is bound to. */
export function mergeGateCmd(env: NodeJS.ProcessEnv = process.env): string {
  return env.KOVO_MERGE_BATCH_GATE_CMD || DEFAULT_GATE_CMD
}

/**
 * The train git env: every merge-train git write runs with `rerere.enabled=false`, so a resolution git rerere
 * recorded for an unrelated merge (operator config `rerere.enabled` + `rerere.autoupdate`) is never replayed or
 * auto-staged — a train merge either merges cleanly or leaves its conflicts unmerged for the fail-closed resolver.
 * Returns the `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` vars to overlay on `base`, appended
 * after any entries `base` already carries ({} when its last `rerere.enabled` entry is already `false`). A
 * malformed `GIT_CONFIG_COUNT` throws: git itself would reject every command run with it.
 */
export function trainGitEnv(base: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const raw = base.GIT_CONFIG_COUNT ?? ''
  if (raw !== '' && !/^\d+$/.test(raw))
    throw new Error(`malformed GIT_CONFIG_COUNT ${JSON.stringify(raw)}`)
  const count = raw === '' ? 0 : Number(raw)
  let rerere: string | undefined
  for (let i = 0; i < count; i++) {
    if (base[`GIT_CONFIG_KEY_${i}`]?.toLowerCase() === 'rerere.enabled')
      rerere = base[`GIT_CONFIG_VALUE_${i}`]
  }
  if (rerere === 'false') return {}
  return {
    GIT_CONFIG_COUNT: String(count + 1),
    [`GIT_CONFIG_KEY_${count}`]: 'rerere.enabled',
    [`GIT_CONFIG_VALUE_${count}`]: 'false',
  }
}

/**
 * Env overlay for every merge-train git write (preflight worktree merge, buildTip commits, notes, landing checks):
 * the train git env (`trainGitEnv`, rerere off) plus commit identity — the merge-batch fallback identity only when
 * neither the env nor git config has one.
 */
export function identityEnv(repo: string, base: NodeJS.ProcessEnv): Record<string, string> {
  // `base` is the env the overlay is spread onto: the GIT_CONFIG_KEY_<n> index is computed against IT, never
  // against an unrelated process.env (a mismatched base would skip KEY_i or leave a later rerere entry on).
  const hasName = !!(base.GIT_COMMITTER_NAME || git(repo, ['config', '--get', 'user.name']).out)
  const hasEmail = !!(base.GIT_COMMITTER_EMAIL || git(repo, ['config', '--get', 'user.email']).out)
  return { ...trainGitEnv(base), ...(hasName && hasEmail ? {} : FALLBACK_ID) }
}

/**
 * Commit-date overlay of one merge-train tip build: every commit it composes (merge commits, regen / manifest /
 * generated-reset folds) carries the newest committer date of its inputs (`shas`: the base + the batch's branch SHAs),
 * never the wall clock. Identical inputs then build the identical tip SHA, so a speculative verdict's tip IS the tip
 * the landing pass rebuilds (its post-gate checks bind to it). An unreadable input fails closed (throws).
 */
export function tipDateEnv(repo: string, shas: readonly string[]): Record<string, string> {
  const r = git(repo, ['show', '-s', '--format=%ct', ...shas, '--'])
  const secs = r.out.split('\n').filter(Boolean)
  if (!r.ok || !secs.length || secs.some(s => !/^\d+$/.test(s)))
    throw new Error(
      `tip commit dates unreadable (git show -s --format=%ct): ${r.err || r.out || 'no output'}`,
    )
  const date = `@${Math.max(...secs.map(Number))} +0000`
  return { GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date }
}

const REF_UPDATE_SH = `set -u
base_ref="$1"; old="$2"; new="$3"; label="$4"; red_lock="\${5:-}"; waived_ino="\${6:-}"; waived_body="\${7:-}"; note="$8"; stage="$9"
if [ -n "$red_lock" ] && [ -e "$red_lock" ]; then
  ino="$(ls -di -- "$red_lock" 2>/dev/null | awk '{print $1}')"
  if [ -z "$waived_ino" ] || [ "$ino" != "$waived_ino" ] || ! printf '%s' "$waived_body" | cmp -s - "$red_lock"; then
    echo "BLOCKED_RED_MAIN $red_lock"; exit 5
  fi
fi
cur="$(git rev-parse --verify --quiet "refs/heads/$base_ref^{commit}")" || { echo "FF_FAILED base ref missing"; exit 4; }
[ "$cur" = "$old" ] || { echo "BASE_MOVED $cur"; exit 3; }
wt=""; path=""
while IFS= read -r line; do
  case "$line" in "worktree "*) path="\${line#worktree }";; "branch refs/heads/$base_ref") wt="$path"; break;; esac
done <<EOF
$(git worktree list --porcelain)
EOF
if [ -n "$wt" ] && ! err="$(git -C "$wt" read-tree -n -m -u "$old" "$new" 2>&1 >/dev/null)"; then
  echo "FF_FAILED base worktree $wt blocks the fast-forward: $(printf '%s' "$err" | tr '\\n' ' ' | tail -c 300)"; exit 4
fi
if ! err="$(git notes --ref=refs/notes/merge-gate add -f -m "$note" "$new" 2>&1 >/dev/null)"; then
  echo "STAMP_FAILED $(printf '%s' "$err" | tail -n 1)"; exit 6
fi
[ "$stage" = prepare ] && { echo OK; exit 0; }
if [ -n "$wt" ]; then err="$(git -C "$wt" merge --ff-only --quiet "$new" 2>&1 >/dev/null)" ||
  { echo "FF_FAILED merge --ff-only in $wt: $(printf '%s' "$err" | tr '\\n' ' ' | tail -c 300)"; exit 4; }
else git update-ref -m "merge-batch: Fast-forward $label" "refs/heads/$base_ref" "$new" "$old" || { echo "FF_FAILED update-ref refused"; exit 4; }; fi
echo OK`

/**
 * `full`: the whole landing below. With --push the landing splits around the push so every fail-closed check
 * precedes publication: `prepare` runs the red-lock / CAS / fast-forward-feasibility checks and the PASS stamp, then
 * stops (base untouched); `follow` (origin already accepted the landing) only CAS-moves the local base after it —
 * a red lock that appears once the landing is published can no longer veto it, only split origin from local.
 */
export type LandingStage = 'full' | 'prepare' | 'follow'

/**
 * Stamp `merge-gate: PASS <sha256(old|new|tree|gate cmd)> <tree>` on `newSha`, then CAS fast-forward
 * refs/heads/<base> from `oldSha`, all under a short repo-wide flock (.git/kovo-ref-update.lock).
 * `redLockFile` (optional): refuse with BLOCKED_RED_MAIN when it exists, checked under that same flock —
 * unless it still is exactly the `waived` snapshot (same inode + content) that --clear-red-lock observed at preflight.
 * A base worktree whose local files would block `merge --ff-only` refuses before the stamp (FF_FAILED).
 * Sweep custody of a FAST_IMPACT_P0- / SCOPED_GATE-marked `newSha` (post-merge-full-sweep.mts
 * `scheduleFullSweepAfterLanding`) is ledgered only once the tip is published: on entry to `follow` (origin already
 * accepted it, whether or not the local base follows) or after a passing `full`; `prepare` (and so a rejected or failed
 * push) ledgers nothing. No landing
 * spawns a runner: the GitHub Verify run on main settles it (ci-heal-sweep-settle.mts).
 */
export function fastForward(
  repo: string,
  base: string,
  oldSha: string,
  newSha: string,
  label: string,
  redLockFile = '',
  waived: RedLockSnapshot | null = null,
  stage: LandingStage = 'full',
): FastForwardResult {
  if (stage === 'follow') scheduleFullSweepAfterLanding(repo, base, newSha)
  const common = git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  const tree = git(repo, ['rev-parse', '--verify', `${newSha}^{tree}`])
  if (!common.ok || !tree.ok)
    return { ok: false, status: 'FF_FAILED', reason: `stamp_failed: cannot resolve ${newSha} tree` }
  const digest = createHash('sha256')
    .update(`${oldSha}|${newSha}|${tree.out}|${mergeGateCmd()}`)
    .digest('hex')
  const lock = join(common.out, 'kovo-ref-update.lock')
  const shArgs = [
    '-c',
    REF_UPDATE_SH,
    'merge-batch-ff',
    base,
    oldSha,
    newSha,
    label,
    stage === 'follow' ? '' : redLockFile,
    waived?.ino || '',
    waived?.content ?? '',
    `merge-gate: PASS ${digest} ${tree.out}`,
    stage,
  ]
  const env = ensureKovoTmpEnv({ ...process.env, ...identityEnv(repo, process.env) })
  const hasFlock = spawnSync('flock', ['--version'], { encoding: 'utf8' }).status === 0
  const r = hasFlock
    ? spawnSync('flock', ['-w', '10', lock, 'bash', ...shArgs], {
        cwd: repo,
        encoding: 'utf8',
        env,
      })
    : spawnSync('bash', shArgs, { cwd: repo, encoding: 'utf8', env })
  const line = (r.stdout || '').trim().split('\n').pop() || (r.stderr || '').trim()
  if (r.status === 0) {
    if (stage === 'full') scheduleFullSweepAfterLanding(repo, base, newSha)
    return { ok: true }
  }
  if (r.status === 3) return { ok: false, status: 'BASE_MOVED', current: line.split(' ')[1] || '' }
  if (r.status === 5)
    return {
      ok: false,
      status: 'BLOCKED_RED_MAIN',
      reason: 'main-red.lock appeared before the fast-forward',
    }
  if (r.status === 6)
    return {
      ok: false,
      status: 'FF_FAILED',
      reason: `stamp_failed: ${line.replace(/^STAMP_FAILED /, '')}; ${base} untouched`,
    }
  return { ok: false, status: 'FF_FAILED', reason: line || `ref update exited ${r.status}` }
}

const LANDING_SH = `set -u
ms="$1"; l1="$2"; wt="$3"; base="$4"; tip="$5"; INTEGRATION_PROMOTION="$6"; shift 6
${LOAD_DOCKER_LANE_SH}
# shellcheck source=merge-early-layer1.sh
source "$l1" && declare -F early_layer1_collect >/dev/null || { echo "BROKEN cannot load $l1"; exit 3; }
say() { printf '%s\\n' "$*" >&2; }
WORKTREE_DIR="$wt"
trap early_layer1_abort EXIT
for ref in "$@"; do early_layer1_start "$base" "$tip" "$ref"; done
df_rc=0; run_docker_fidelity "$wt" "$base" "$tip" landing || df_rc=$?
# A Docker lane without a pass settles the check: the trap ends Layer 1, which then has no result on this tip.
(( df_rc == 0 || DOCKER_LANE_WHOLE == 0 )) || [[ -n "$EARLY_L1_PID" ]] || : >"$${RECORDS_ENV}/${WHOLE_MARK}"
l1_rc=0; (( df_rc != 0 )) || early_layer1_collect || l1_rc=$?
(( df_rc != 75 )) || { echo "UNAVAILABLE docker boundary fidelity host fault (no verdict)"; exit 75; }
(( df_rc == 0 )) || for suite in "\${DOCKER_FAILED_SUITES[@]}"; do say "FAIL $suite"; echo "$suite" >>"$${RECORDS_ENV}/${FAILED_LIST}"; done
(( df_rc == 0 )) || { echo "FAILED docker landing suites (\${DOCKER_FAILED_SUITES[*]:-none ran}) exited $df_rc"; exit 4; }
(( l1_rc == 0 )) || [[ "$EARLY_L1_STATUS" != GATE_UNAVAILABLE ]] || { echo "UNAVAILABLE $EARLY_L1_REASON"; exit 75; }
(( l1_rc == 0 )) || { echo "FAILED \${EARLY_L1_REASON}"; exit 4; }
echo OK`

/**
 * merge-stream.sh parity lanes on the gated tip, in a detached tip worktree, before the base moves: the Docker
 * boundary fidelity lane (fail-closed on a Docker host with a fresh image; notice-only otherwise) and, for an
 * integration promotion (`integration`, or a `refs` entry matching `agents/c*-cutover`) touching engine/budgets,
 * the early Layer-1 flip gate. Resolves `{ ok, reason }`; any lane failure or a broken lane loader is `ok: false`.
 * An aborted `stop` ends every process of the lanes, on the pool nodes too (`runTrainChild`), and rejects: a stopped lane
 * is no verdict, so nothing about it is logged or kept.
 * `settled`: container suites that already have a result on this tip; they do not run again. `heard` gets the record of each
 * suite that ended, while the others still run.
 */
export async function runLandingChecks(
  req: LandingCheckRequest,
  settled: readonly string[] = [],
  heard: (r: SuiteRecord) => void = () => {},
): Promise<LandingCheckResult> {
  const { repo, baseSha, tipSha, refs, integration, stateDir, stop } = req
  stop?.throwIfAborted()
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-landing-'))
  rmSync(wt, { recursive: true, force: true })
  const added = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, tipSha])
  if (!added.ok) {
    const reason = `landing checks: cannot check out ${tipSha.slice(0, 8)} (${added.err})`
    return { ok: false, fault: 'infra', reason, logPath: '' }
  }
  const records = openSuiteRecords(settled)
  try {
    for (const rel of ['node_modules', 'worker/node_modules']) {
      const src = join(repo, rel)
      if (existsSync(src) && existsSync(dirname(join(wt, rel))) && !existsSync(join(wt, rel)))
        symlinkSync(realpathSync(src), join(wt, rel))
    }
    const argv = [
      'bash',
      '-c',
      LANDING_SH,
      'merge-batch-landing',
      join(SCRIPTS_DIR, 'merge-stream.sh'),
      join(SCRIPTS_DIR, 'lib', 'merge-early-layer1.sh'),
      wt,
      baseSha,
      tipSha,
      integration ? '1' : '0',
      ...refs,
    ]
    let log = ''
    const { exit, stdout } = await runTrainChild({
      argv,
      cwd: wt,
      env: {
        ...process.env,
        STATE_DIR: stateDir,
        [RECORDS_ENV]: records.dir,
        LOCAL_GATE_DISABLED: layer1LocalDisabled(repo) ? '1' : '0',
      },
      say: line => {
        process.stderr.write(`${line}\n`)
        log += `${line}\n`
        records.news().forEach(heard) // a suite runner prints a line after it left its record
      },
      stop,
    })
    log += stdout
    const code = exitStatus(exit)
    const last =
      exit.kind === 'spawn_error'
        ? `BROKEN could not start: ${exit.message}`
        : stdout.trim().split('\n').pop() || ''
    if (code === 0 && last === 'OK') return { ok: true, reason: '' }
    const kept = keepLaneLog(stateDir, `landing-${tipSha.slice(0, 12)}`, log)
    const lost = kept.kind === 'kept' ? '' : ` (${laneLogField(kept)})`
    const why = code === 4 ? poolSuiteFailures(log).map(l => `: ${l}`) : []
    // Exit 4 = a lane FAILED on the tip; anything else (BROKEN loader, UNAVAILABLE pool Layer 1, spawn error,
    // signal) produced no verdict.
    const failed = {
      reason: `landing checks: ${last.replace(/^(FAILED|BROKEN|UNAVAILABLE) /, '') || `exited ${code}`}${why.join('')}${lost}`,
      logPath: kept.kind === 'kept' ? kept.path : '',
    }
    return code === 4 && last.startsWith('FAILED ')
      ? { ok: false, fault: 'lane', ...failed, suites: records.read() }
      : { ok: false, fault: 'infra', ...failed }
  } finally {
    records.drop()
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

/**
 * Whether the early Layer-1 legs must leave this host: host-parked.mts `registryParked`, or `repo` has no node_modules to
 * build with. An unreadable / malformed registry fails closed (disabled: no local build or Playwright run).
 */
function layer1LocalDisabled(repo: string): boolean {
  const registry = registryParked(process.env)
  if (registry.kind === 'unreadable')
    process.stderr.write(
      `merge-batch: compute-pool registry unreadable (${registry.why.split('\n')[0]}); no local Layer 1\n`,
    )
  return registry.kind !== 'open' || hostPackagesMissing(repo)
}

/** The remote Layer-1 artifacts (`exit-codes` + layer-1 TAP: all `--rescore` reads) as one base64 tar line. */
export const EARLY_L1_ARTIFACTS_FRAME = 'KOVO_EARLY_L1_ARTIFACTS_B64 '
const EARLY_L1_JOB_KIND = 'merge-gate'
/** pool-scheduler `pick` / `release` CLI transport ceiling. */
const SCHEDULER_TIMEOUT_MS = 20_000

/**
 * The remote shell command, run in the job's worktree at the tip: the Layer-1 legs (their output -> stderr; the
 * remote verdict is never used: its backstops would read the node's ledgers), then the artifacts frame on stdout.
 * Always exits 0: a run that left no `exit-codes` prints no frame (no verdict), never a failure. Pure.
 */
export function remoteLayer1Cmd(): string {
  const art = '.kovo/early-layer1'
  const pick = `find exit-codes layer1 -maxdepth 1 -type f \\( -name exit-codes -o -name '*.tap' \\) -print0`
  const tar = `cd ${art} && ${pick} | tar --null -T - -czf - | base64 | tr -d '\\n'`
  return [
    `bash scripts/verify-flip-gates.sh --layer1 --artifacts ${art} >&2 || true`,
    `[ -f ${art}/exit-codes ] || exit 0`,
    `printf '%s%s\\n' '${EARLY_L1_ARTIFACTS_FRAME}' "$(${tar})"`,
    'exit 0',
  ].join('; ')
}

export interface RemoteLayer1Job {
  readonly host: string
  readonly nodeName: string
  readonly cmd: string
  readonly repoDir: string
  readonly baseRef: string
  readonly jobName: string
  readonly jobKind: string
  readonly stdout: { write(chunk: string | Uint8Array): unknown }
  readonly stderr: { write(chunk: string | Uint8Array): unknown }
  /** pool-scheduler runRemoteJob deps: `signalTarget: process` forwards an abort SIGTERM to the remote job. */
  readonly deps: { readonly signalTarget: NodeJS.EventEmitter }
}
export interface RemoteLayer1Result {
  readonly ok: boolean
  readonly exitCode: number
  readonly reason?: string
  readonly error?: string
}
export interface PoolLayer1Io {
  /** `node scripts/pool-scheduler.mjs <args>` (pick / release). */
  readonly scheduler: SchedulerSpawn
  /** pool-scheduler.mjs `runRemoteJob`: the tip bundled + checked out in a remote worktree. */
  readonly runRemoteJob: (job: RemoteLayer1Job) => Promise<RemoteLayer1Result>
  /** Placement-lease renewal for the heartbeat (merge-gate-placement `startLeaseHeartbeat`). */
  readonly renewLease: (leaseId: string) => unknown
  readonly say: (line: string) => void
}
export interface PoolLayer1Request {
  readonly repo: string
  readonly tipSha: string
  /** Where the pulled-back artifacts are extracted (the host `--rescore`s this dir). */
  readonly artDir: string
}
/** `ran`: the remote legs finished and `artDir` holds their `exit-codes` + TAP; `unavailable`: no verdict exists. */
export type PoolLayer1Run =
  | { readonly kind: 'ran'; readonly node: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

interface PickDecision {
  readonly action: 'place' | 'wait'
  readonly host: string
  readonly leaseId: string
  readonly node: string
  readonly reason: string
  readonly waitSince?: number
}
const placementLib = () =>
  import(new URL('./merge-gate-placement.mjs', import.meta.url).href) as Promise<{
    parsePickDecision(stdout: unknown): PickDecision
    pickWithBoundedWait(pickOnce: () => PickDecision, o: { tag: string }): Promise<PickDecision>
    startLeaseHeartbeat(
      id: string,
      o: { renew: (id: string) => unknown; tag: string; log: (m: string) => void },
    ): () => void
  }>

/** The real pool transport: pool-scheduler.mjs (`runRemoteJob`, pick / release) + pool-leases renewal. */
export async function defaultPoolLayer1Io(): Promise<PoolLayer1Io> {
  const sched = (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as {
    runRemoteJob: PoolLayer1Io['runRemoteJob']
  }
  const leases = (await import(new URL('./pool-leases.mjs', import.meta.url).href)) as {
    renewPlacementLease: (id: string) => unknown
  }
  return {
    scheduler: spawnPoolScheduler,
    runRemoteJob: sched.runRemoteJob,
    renewLease: leases.renewPlacementLease,
    say: line => process.stderr.write(`${line}\n`),
  }
}

/**
 * Re-verify a held placement lease before its job's result is acted on: one more renew must still
 * find it live (the ledger prunes expired / dead-owner leases on every transaction, so a lapsed
 * lease never comes back). '' = still ours; else why ownership is lost or unprovable. The
 * heartbeat only logs a lapse, so this read is the fail-closed one.
 */
function leaseOwnershipLoss(leaseId: string, renew: (id: string) => unknown): string {
  if (!leaseId) return '' // a lease-less placement (ledger off) holds nothing that could lapse
  try {
    return renew(leaseId) ? '' : 'expired or pruned (not_found)'
  } catch (err) {
    return `ownership unverifiable (${String((err as Error)?.message ?? err).split('\n')[0]})`
  }
}

/**
 * Run the early Layer-1 legs on a leased pool node (never `local`) at `tipSha` and extract the artifacts frame into
 * `artDir`. Fail closed: no placement, an unreachable / faulted remote, a missing frame, an
 * unextractable tar, or a placement lease that lapsed while the legs ran (another holder may own
 * the slot) is `unavailable` (no verdict; the landing retries as an infra fault). The lease is
 * heartbeated while the legs run, re-verified before the result is read, and always released.
 */
export async function runEarlyLayer1OnPool(
  req: PoolLayer1Request,
  io: PoolLayer1Io,
): Promise<PoolLayer1Run> {
  const unavailable = (reason: string): PoolLayer1Run => ({ kind: 'unavailable', reason })
  const lib = await placementLib()
  const sched = (args: readonly string[]) =>
    io.scheduler(args, { cwd: req.repo, env: process.env, timeoutMs: SCHEDULER_TIMEOUT_MS })
  const pickArgs = ['pick', '--job', EARLY_L1_JOB_KIND, '--exclude-node', 'local']
  pickArgs.push('--lease-pid', String(process.pid), '--json')
  const wait = newJobWait(EARLY_L1_JOB_KIND, true)
  const pickOnce = () => {
    const d = lib.parsePickDecision(sched([...pickArgs, ...waitArgs(wait)]).stdout)
    noteWaitAnswer(wait, d)
    return d
  }
  const pick = await lib
    .pickWithBoundedWait(pickOnce, { tag: 'early-layer1' })
    .finally(() => endJobWait(wait))
  const release = () => {
    if (pick.leaseId && sched(['release', '--lease-id', pick.leaseId, '--json']).status !== 0)
      io.say(`early-layer1: pool lease ${pick.leaseId} release failed (expires by TTL)`)
  }
  if (pick.action !== 'place' || !pick.host || pick.node === 'local') {
    release()
    return unavailable(`no pool node placed (${pick.reason || pick.action})`)
  }
  const node = pick.node || pick.host
  io.say(`early-layer1: Layer-1 legs placed on ${node} at ${req.tipSha.slice(0, 12)}`)
  const stop = lib.startLeaseHeartbeat(pick.leaseId, {
    renew: io.renewLease,
    tag: 'early-layer1',
    log: io.say,
  })
  const chunks: string[] = []
  let res: RemoteLayer1Result
  let lostLease = ''
  try {
    res = await io.runRemoteJob({
      host: pick.host,
      nodeName: node,
      cmd: remoteLayer1Cmd(),
      repoDir: req.repo,
      baseRef: req.tipSha,
      jobName: `early-layer1-${req.tipSha.slice(0, 12)}`,
      jobKind: EARLY_L1_JOB_KIND,
      stdout: { write: c => chunks.push(typeof c === 'string' ? c : Buffer.from(c).toString()) },
      stderr: process.stderr,
      deps: { signalTarget: process },
    })
    lostLease = leaseOwnershipLoss(pick.leaseId, io.renewLease)
  } catch (err) {
    return unavailable(`remote @${node}: ${String((err as Error)?.message ?? err)}`)
  } finally {
    stop()
    release()
  }
  if (!res.ok)
    return unavailable(
      `remote @${node} exit ${res.exitCode} ${res.reason ?? ''} ${res.error ?? ''}`,
    )
  if (lostLease) {
    io.say(`early-layer1: LEASE_LOST lease=${pick.leaseId} node=${node} (${lostLease}); no verdict`)
    return unavailable(
      `remote @${node}: pool lease ${pick.leaseId} ${lostLease} before the result was read`,
    )
  }
  const frame = chunks
    .join('')
    .split('\n')
    .filter(l => l.startsWith(EARLY_L1_ARTIFACTS_FRAME))
    .pop()
  const b64 = frame?.slice(EARLY_L1_ARTIFACTS_FRAME.length).trim() ?? ''
  if (!b64) return unavailable(`remote @${node}: the Layer-1 legs left no exit-codes`)
  mkdirSync(req.artDir, { recursive: true })
  const x = spawnSync('tar', ['-xzf', '-', '--no-same-owner', '-C', req.artDir], {
    input: Buffer.from(b64, 'base64'),
    encoding: 'utf8',
  })
  if (x.status !== 0 || !existsSync(join(req.artDir, 'exit-codes')))
    return unavailable(`remote @${node}: artifacts unextractable (${(x.stderr || '').trim()})`)
  return { kind: 'ran', node }
}

/** A ticket whose commits a landing published: its branch, landed head and train lane (`normal` off the train). */
export interface LandedTicket {
  readonly name: string
  readonly sha: string
  readonly priority: TicketPriority
}

export interface MainLandingRequest {
  readonly repo: string
  readonly base: string
  /** The base before / after the landing (`newSha` is the landed tip; every event of one landing shares it). */
  readonly oldSha: string
  readonly newSha: string
  readonly tickets: readonly LandedTicket[]
  readonly mergedAt: string
}

export type MainLandingAnnouncement =
  | { readonly kind: 'published'; readonly reports: readonly PublishReport[] }
  | { readonly kind: 'not_main'; readonly base: string }
  | { readonly kind: 'unpublished'; readonly reason: string }

/** Train lane -> bus priority (merge-train-priority.mts: p0..p3 alias critical..low; `normal` is the bus default). */
const BUS_PRIORITY: Readonly<Record<TicketPriority, LandingPriority>> = {
  critical: 'p0',
  high: 'p1',
  normal: 'normal',
  low: 'p3',
}
const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'

function gitLines(repo: string, args: readonly string[]): string[] {
  const r = git(repo, args)
  if (!r.ok) throw new Error(`git ${args.join(' ')}: ${r.err || 'failed'}`)
  return r.out.split('\n').filter(l => l.length > 0)
}

/** Kernel-manifest files of the landed tree (the landed manifest, never this checkout's copy). */
function landedKernelFiles(repo: string, sha: string): ReadonlySet<string> {
  const raw: unknown = JSON.parse(gitLines(repo, ['show', `${sha}:${KERNEL_MANIFEST}`]).join('\n'))
  const files = typeof raw === 'object' && raw !== null ? (raw as { files?: unknown }).files : null
  if (!Array.isArray(files) || !files.every(f => typeof f === 'string'))
    throw new Error(`${KERNEL_MANIFEST}@${sha.slice(0, 12)} has no files[] string list`)
  return new Set(files)
}

/**
 * One event per ticket: its landing commit is the oldest first-parent commit of oldSha..newSha containing its head
 * (its merge commit, or the head itself for a fast-forward), and its changedFiles are that commit's diff against the
 * previous ticket's landing commit (oldSha first). Tickets folded into one commit share it.
 */
function landingEvents(req: MainLandingRequest): MainLandingEvent[] {
  const chain = gitLines(req.repo, [
    'rev-list',
    '--first-parent',
    '--reverse',
    `${req.oldSha}..${req.newSha}`,
  ])
  const kernel = landedKernelFiles(req.repo, req.newSha)
  const contains = (commit: string, sha: string) =>
    git(req.repo, ['merge-base', '--is-ancestor', sha, commit]).ok
  const placed = req.tickets.map(t => {
    const at = contains(req.oldSha, t.sha) ? -1 : chain.findIndex(c => contains(c, t.sha))
    if (at < 0) throw new Error(`${t.name}@${t.sha.slice(0, 12)} is not in the landed range`)
    return { t, at }
  })
  const landingAts = [...new Set(placed.map(p => p.at))].sort((a, b) => a - b)
  return placed.map(({ t, at }): MainLandingEvent => {
    const prior = landingAts[landingAts.indexOf(at) - 1]
    const from = prior === undefined ? req.oldSha : (chain[prior] as string)
    const sha = chain[at] as string
    const changedFiles = gitLines(req.repo, ['diff', '--name-only', '--no-renames', from, sha])
    return {
      schemaVersion: 1,
      sha,
      branch: t.name,
      stream: streamOfBranch(t.name),
      priority: BUS_PRIORITY[t.priority],
      changedFiles,
      touchesKernel: changedFiles.some(f => kernel.has(f)),
      mergedAt: req.mergedAt,
      batchId: req.newSha,
    }
  })
}

/**
 * GENERALIZED-LANDING-BUS: publish a landing that moved `main` to main-landings.jsonl + its detached subscribers.
 * `paths` (log, hooks, hooks-state) are required: the caller builds them from its run's state dir
 * (`mainLandingPathsIn`), so a temp-state merge run never writes the host log or fires the host's subscribers.
 * Fail-open: the landing already happened, so a git / manifest / bus error is logged (`MAIN_LANDING_UNPUBLISHED`)
 * and returned, never thrown; nothing here waits on a subscriber.
 */
export function announceMainLanding(
  req: MainLandingRequest,
  paths: MainLandingPaths,
  opts: Pick<PublishOptions, 'subscribers' | 'now' | 'log'> = {},
): MainLandingAnnouncement {
  if (req.base !== 'main') return { kind: 'not_main', base: req.base }
  try {
    const publish = { ...opts, ...paths }
    return {
      kind: 'published',
      reports: landingEvents(req).map(e => publishMainLanding(e, publish)),
    }
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err)
    process.stderr.write(
      `MAIN_LANDING_UNPUBLISHED sha=${req.newSha} reason=${JSON.stringify(reason)}\n`,
    )
    return { kind: 'unpublished', reason }
  }
}

/**
 * CLI (merge-early-layer1.sh, `local` disabled): `node merge-batch-landing.mts early-layer1-pool <repo> <tip> <art>`.
 * Exit 0: `<art>` holds the remote legs' artifacts (the caller `--rescore`s them); 75 + `EARLY_L1_UNAVAILABLE <why>`
 * on stderr: no verdict (GATE_UNAVAILABLE); 2: usage.
 */
async function earlyLayer1PoolCli(argv: readonly string[]): Promise<number> {
  const [cmd, repo, tipSha, artDir] = argv
  if (cmd !== 'early-layer1-pool' || !repo || !tipSha || !artDir || argv.length !== 4) {
    process.stderr.write(
      'usage: merge-batch-landing.mts early-layer1-pool <repo> <tip-sha> <art-dir>\n',
    )
    return 2
  }
  const run = await runEarlyLayer1OnPool(
    { repo, tipSha, artDir: resolve(artDir) },
    await defaultPoolLayer1Io(),
  ).catch((err: unknown): PoolLayer1Run => ({
    kind: 'unavailable',
    reason: `pool runner fault: ${String((err as Error)?.message ?? err)}`,
  }))
  switch (run.kind) {
    case 'ran':
      process.stderr.write(
        `early-layer1: artifacts from ${run.node} in ${artDir}; rescoring here\n`,
      )
      return 0
    case 'unavailable':
      process.stderr.write(`EARLY_L1_UNAVAILABLE ${run.reason.replace(/\s+/g, ' ').trim()}\n`)
      return 75
    default:
      return assertNever(run)
  }
}

if (import.meta.main) {
  process.exitCode = await earlyLayer1PoolCli(process.argv.slice(2))
}

/** Check the exact merged tree before enqueue. Git and trailer guards run on the coordinator; the placed check runs
 * the compiler beside the gate's static ratchets AND (PRE-ENQUEUE-TESTS a, default on) the impacted fast suites
 * (fanned out when possible), so a branch that fails on its own bounces to its owner before it can break a merge-train
 * batch. A failing suite is a `fast-test` branch failure; an infra fault stays an infra verdict (deferred to the merge
 * gate). Verdict reuse across gates is per unit (the gate unit cache, gate-unit-cache.mts), never a tree receipt.
 * KOVO_PRE_ENQUEUE_RUN_TESTS=0 (forwarded to the placed node) is the only opt-out: `static-only`, where a
 * confirmation-kernel-lane branch still runs its impacted kernel / path-parity + fast kernel guard suites
 * (`kernel-guard:`, KERNEL-REFACTOR-SPEED-AB b). A pinned list runs exactly that list. */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runEnqueueAutofix } from './enqueue-autofix.mts'
import type { FormattedHead } from './pre-gate-oxfmt-sha.mts'
import {
  exitStatus,
  foldInfraVerdict,
  INFRA_FAULT_EXIT,
  type InfraFault,
  type InfraVerdict,
  spawnSyncExit,
} from './merge-infra-verdict.mts'
import { PRE_ENQUEUE_REMOTE_TIMEOUT_MS, parseShardTestList } from './gate-batch-dispatch.mts'
import { shellQuote } from './shell-quote.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import { forkDiff } from './fork-diff.mts'
import { LOCAL_BUILDINFO } from './incremental-tsc.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  logPostJobFallback,
  POST_JOB_KIND,
  poolTakes,
  postJobGateSpec,
  remoteFallbackReason,
  withPostJobPlacement,
  type PostJobDeps,
  type PostJobPlacement,
} from './post-job-placement.mts'
import {
  runCommitTrailerGuards,
  trailerGuardPhase,
  type CommitTrailerReason,
} from './pre-enqueue-trailer-guards.mts'
import { memoCheckMergedTree, treeScope } from './pre-enqueue-tree-memo.mts'
import {
  CHECKS_PASSED_MARKER,
  remoteTreeVerdict,
  RESULT_MARKER,
  TREE_CLI_EXITS,
} from './pre-enqueue-tree-result.mts'
import type { BlockingStep } from './pool-lease-hold.mts'
import { startUnplacedFanout, tryPreEnqueueFanout } from './pre-enqueue-sharded.mts'
import {
  needsDockerWorker,
  settledWithoutWorker,
  unplacedVerdict,
} from './pre-enqueue-mac-checks.mts'
import {
  formatPhaseFields,
  planTimed,
  type PreEnqueuePhaseMs,
  type SettledPhaseMs,
  type SetupClock,
  setupClock,
  withSetupMs,
} from './pre-enqueue-phase-ms.mts'
import { preEnqueueShardCliMode, runPreEnqueueShardCli } from './pre-enqueue-shard-cli.mts'
import { preEnqueueContractFailure } from './pre-enqueue-guard-suites.mts'
import { localHeavyDeferral } from './pre-enqueue-static-ratchets.mts'
import {
  gateFailureShellArgs,
  gateFailureSource,
  OWN_STATE,
  resolveSentGateFailures,
} from './pre-enqueue-gate-failures.mts'
import {
  formatProviderSecretFinding,
  PROVIDER_SECRET_LABEL,
  providerSecretFindings,
} from '../check-provider-secrets.mts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'
import {
  deferredResult,
  preEnqueueDeferral,
  recordPreEnqueueVerdict,
  skippedResult,
} from './pre-enqueue-deferral.mts'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { preEnqueueMergedCommit, trainNormalizedCommit } from './pre-enqueue-merged-commit.mts'
import { findStaleReverts, formatStaleRevert } from './stale-revert-guard.mts'
import { forcedFullPrefix } from './forced-full-gate.mts'
import { laneExecCmd } from './gate-priority-lane.mts'
import { preEnqueueCpuLane } from './pool-scheduler-priority.mts'
import { preEnqueueRefail } from './pre-enqueue-refail.mts'
import { failureFields } from './pre-enqueue-failure-fields.mts'
import { type SlowTest, slowTestLines, slowTestsField } from './pre-enqueue-slow-tests.mts'
import type { SuiteCases } from './tests-only-failures.mts'
import { thenDockerSuites } from './pre-enqueue-docker-suites.mts'

export { parseTreeResult } from './pre-enqueue-tree-result.mts'
export { PRE_ENQUEUE_TSC_TIMEOUT_MS } from './pre-enqueue-tree-check.mts'
export { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './gate-batch-dispatch.mts'
export { mergedCommit } from './pre-enqueue-merged-commit.mts'
const MAIN_REF = 'refs/heads/main'
/** This module, run by the pool node inside its checkout of the merged commit (`tree` mode). */
const TREE_SCRIPT = 'scripts/lib/pre-enqueue-check.mts'
const SHA_RE = /^[0-9a-f]{40}$/
/** The impacted fast suites run by default; `0` is the only opt-out (static-only). */
export const PRE_ENQUEUE_RUN_TESTS_ENV = 'KOVO_PRE_ENQUEUE_RUN_TESTS'
/** Failure-body prefix of the compact contract-suite fix-up diagnostics (`preEnqueueContractFailure`). */
const CONTRACT_FAIL_TAG = 'PRE_ENQUEUE_CONTRACT_FAIL'
/** Summary-line tags (`formatPreEnqueueLine`) and the dispatcher's log prefix: the perf digest matches these. */
export const PRE_ENQUEUE_LINE_TAG = {
  check: 'PRE_ENQUEUE_CHECK',
  fail: 'PRE_ENQUEUE_FAIL',
} as const
export const DISPATCH_LOG_PREFIX = '[kovo-dispatch] '
const runsTests = (env: Env): boolean => env[PRE_ENQUEUE_RUN_TESTS_ENV] !== '0'
/** `node-runtime`: the gate runner (scripts/run-fast-tests.sh, which selects the mise.toml-pinned node itself) still
 * ran off the pin on a host that has the pinned install (infra, never auto-repaired). */
export type PreEnqueueFailReason =
  | 'tsc'
  | 'fast-test'
  | 'conflict'
  | 'node-runtime'
  | 'host-deps'
  | 'provider-secret'
  | 'unwired'
  | 'static'
  | 'stale-revert'
  | 'parity-pin' // pre-enqueue-pin-signature-guard.mts: an FP corpus case without its pin signature
  | 'docker-suite' // pre-enqueue-docker-suites.mts: a Docker or VM suite the landing would run
  | 'proof-gt-replay' // pre-enqueue-proof-gt-replay.mts: a kernel-lane branch's cassette replay --fail-on-fp
  | 'cutover-deferral' // proof-gt-enqueue-gates.mts (job-done, before R3-05): no gate phase
  | 'prove-flip-not-met'
  | CommitTrailerReason
export interface PreEnqueueStats {
  elapsedMs: number
  /** Fast tests handed to the runner (0 when skipped). */
  selected: number
  /** Selected build-artifact consumers left to the merge gate: always 0 (a selected consumer runs after one build). */
  deferredBuild: number
  /** Selector mode + reason, or the skip reason. */
  selection: string
  sharded?: number
  /** Per-phase wall ms (pre-enqueue-phase-ms.mts); absent on a skip, a deferral, or a pre-check refusal. */
  phasesMs?: PreEnqueuePhaseMs | SettledPhaseMs
  /**
   * The `refs/heads/main` commit the check merged the head with (runPrepared, read once at its start): the main its
   * verdict was computed against, ledgered as the verdict's anchor (pre-enqueue-deferral.mts). Absent when no main
   * was resolved (a skip, or a deferral raised before the check reached the refs).
   */
  testedMain?: string
  /** Files whose run used more than half of its limit (pre-enqueue-slow-tests.mts). A settled check keeps only the
   *  test files the branch changes. A warning: no verdict, exit code or ticket reads it. */
  slowTests?: SlowTest[]
  /** Case counts per finished test file: what the fan-out reads of a tests-only machine (tests-only-failures.mts).
   *  Dropped from a settled check. */
  suites?: SuiteCases[]
  /** How long test shards ran before the check's worker was placed (pre-enqueue-mac-first.mts); absent: none waited. */
  testsBeforePrimaryMs?: number
  /** Where the type check and static checks ran (pre-enqueue-mac-checks.mts); absent: no tests-only machine is in the
   *  pool, or they gave no verdict. */
  checksNodeOs?: 'darwin' | 'linux'
  /** How long it had work that waited for a tests-only machine (pre-enqueue-mac-wait.mts); absent: none in the pool, or
   *  the check was no fan-out. */
  macWaitMs?: number
  /** Linux lease time it used on all its workers, landing Docker suites not counted; absent: the pool never placed it. */
  linuxLeaseMs?: number
  /** It got a Linux worker; absent as `linuxLeaseMs` is. */
  neededWorker?: boolean
}
export type PreEnqueueResult =
  /** `ran`: the fast suites the runner passed (the fan-out's exact-cover check; absent / [] = none). */
  | ({ ok: true; skipped?: string; tsc: string; ran?: string[] } & PreEnqueueStats)
  /** A pass whose container suites were never asked (a pinned test list, a run without tests): not a whole check. */
  | ({
      ok: true
      skipped?: string
      tsc: string
      ran?: string[]
      containersNotRun: true
    } & PreEnqueueStats)
  /** A deferral of the container suites only: all else passed (pre-enqueue-deferral.mts `containersLeftResult`). */
  | ({
      ok: true
      skipped: string
      tsc: string
      ran?: string[]
      left: 'containers'
    } & PreEnqueueStats)
  | ({ ok: false } & PreEnqueueFailure & PreEnqueueStats)
export interface PreEnqueueFailure {
  reason: PreEnqueueFailReason
  detail: string
  /** Failing files: fast-test files, files with tsc errors, or conflicting paths (empty for trailers / static checks). */
  failedFiles: string[]
  /** The first error line of the failing step (a failing test case / tsc error / the conflict). */
  firstError: string
  /** `log=<path>` (docker-landing-lane.mts `laneLogField`): the full output of a check that keeps it. */
  log?: string
}
export interface PreEnqueueInput {
  /** Checkout owning the refs (the coordinator repo, or any worktree of it). */
  repoRoot: string
  branch: string
  /** Branch head to check (default `refs/heads/<branch>`). */
  sha?: string | null
  skip: boolean
  /** Warm `.kovo/tsc.tsbuildinfo` to copy into the scratch worktree (default `<repoRoot>/.kovo/...`). */
  warmBuildInfo?: string | null
  /** Fixed test list replacing the graph selection (host-local; the R3-05 pin-only review delta). */
  tests?: readonly string[]
}
type Env = Record<string, string | undefined>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type GitOut = { code: number; stdout: string; stderr?: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitOut
export interface PreEnqueueDeps {
  git?: Git
  spawnSync?: SpawnText
  env?: Env
  now?: () => number
}
export interface PreEnqueueJob {
  stream: string
  branch: string | null
  localWorktree?: string | null
  noPreEnqueueCheck?: boolean
  /** The dispatch `--pool` (`local` pins post-job work to the dispatcher host). */
  postJobPool?: string
  /** `PreEnqueueInput.tests` (kovo-dispatch-kernel-overlap's pin-only fast check). */
  pinnedTests?: readonly string[]
}
/** worker-gate.sh phase labels (merge-gate-phases.mts maps them to the `tsc` / `fast-test` reasons). No gate phase:
 * `host-deps` (pre-enqueue-host-deps.mts) is a host fault like an off-pin `node-runtime`; the Proof-GT enqueue gates
 * (proof-gt-enqueue-gates.mts) run before any gate phase. */
type NoPhaseReason =
  | 'conflict'
  | 'node-runtime'
  | 'host-deps'
  | 'cutover-deferral'
  | 'prove-flip-not-met'
const PHASE_LABEL: Record<Exclude<PreEnqueueFailReason, NoPhaseReason>, string> = {
  tsc: 'typecheck',
  'fast-test': 'fast behavioral suites (pre-enqueue impacted tests)',
  'provider-secret': `static: ${PROVIDER_SECRET_LABEL}`,
  // worker-gate.sh's own phase label for check-unwired; any other registry check is one `static:` phase.
  unwired: 'unwired-export ratchet',
  static: 'static: worker-gate static ratchets (pre-enqueue)',
  'stale-revert': 'static: superseded-content revert guard (pre-enqueue)',
  'parity-pin': 'static: parity FP pin-signature guard (pre-enqueue)',
  'proof-gt-replay': 'static: Proof-GT cassette replay --fail-on-fp (pre-enqueue)',
  'docker-suite': 'docker landing suites (pre-enqueue)',
  'contract-change': trailerGuardPhase('contract-change'),
  'verdict-flip': trailerGuardPhase('verdict-flip'),
}
const hasGatePhase = (r: PreEnqueueFailReason): r is Exclude<PreEnqueueFailReason, NoPhaseReason> =>
  Object.hasOwn(PHASE_LABEL, r)

const defaultGit: Git = (cwd, args, timeout) => {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout,
    killSignal: 'SIGKILL',
    maxBuffer: 32 << 20,
  })
  const stderr = (r.stderr ?? '').trim() || (r.error ? `git: ${r.error.message}` : '')
  // No exit status (spawn error, ENOBUFS, timeout, kill) is its shell status (127 / 124 / 128+n), never git's exit 1.
  return { code: exitStatus(spawnSyncExit(r)), stdout: (r.stdout ?? '').trim(), stderr }
}

const deferToMergeGate = (fault: InfraFault, detail: string, stats: Stats): PreEnqueueResult =>
  deferredResult(fault, detail, stats(0, 0, '').elapsedMs)

/** Refs of one check: `main` / `tip` SHAs, the branch's own changes, and the detached merged commit. */
interface Prepared {
  main: string
  tip: string
  changedFiles: string[]
  /** The branch's fork point from main, which `changedFiles` were diffed against. */
  forkBase: string
  merged: string
}
type Stats = (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats

/**
 * Resolve the refs and build the merged commit on THIS host (cheap git only), then hand the merged tree to
 * `checkPrepared`. Skips and merge conflicts settle here. Throws when the refs cannot be resolved.
 */
function runPrepared(
  { repoRoot, branch, sha, skip }: PreEnqueueInput,
  deps: PreEnqueueDeps,
  checkPrepared: (prep: Prepared, stats: Stats, setup: SetupClock) => PreEnqueueResult,
): PreEnqueueResult {
  const git = deps.git ?? defaultGit
  const now = deps.now ?? Date.now
  const started = now()
  const setup = setupClock(now)
  // Every verdict past the ref resolution names the main it merged with (set once, right below).
  let tested: { testedMain?: string } = {}
  const stats: Stats = (selected, deferredBuild, selection) => ({
    elapsedMs: now() - started,
    selected,
    deferredBuild,
    selection,
    ...tested,
  })
  const skipped = (why: string): PreEnqueueResult => skippedResult(why, now() - started)
  if (skip) return skipped('disabled')
  const rev = (ref: string) =>
    git(repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const main = rev(MAIN_REF)
  const tip = rev(sha || `refs/heads/${branch}`)
  if (main.code !== 0 || tip.code !== 0)
    throw new Error(`pre-enqueue: cannot resolve ${MAIN_REF} or ${sha || branch} in ${repoRoot}`)
  tested = { testedMain: main.stdout }
  const forked = forkDiff(git, repoRoot, main.stdout, tip.stdout)
  if (forked.kind === 'no-common-history')
    throw new Error(`pre-enqueue: ${branch} shares no history with main ${main.stdout}`)
  const fork = forked.diff
  const changedFiles = fork.changed
  if (changedFiles.length === 0) return skipped('no-changes')
  // A generated-JSON-only conflict resolves exactly as the merge batch resolves it (pre-enqueue-merged-commit.mts).
  const mergeRefs = { repoRoot, branch, main: main.stdout, tip: tip.stdout }
  const merged = preEnqueueMergedCommit(git, mergeRefs, deps.env ?? process.env)
  if ('conflict' in merged)
    return { ok: false, ...merged.conflict, ...stats(0, 0, 'merge-conflict') }
  // git named no verdict on the merge (killed / timed out / not spawned): defer, never a zero-file conflict.
  if ('inconclusive' in merged)
    return deferToMergeGate(merged.inconclusive.fault, merged.inconclusive.detail, stats)
  setup.lap('merge')
  // A branch restoring content a recent landing superseded (stale-revert-guard.mts); a git fault defers.
  const stale = findStaleReverts({ repo: repoRoot, target: main.stdout, tip: tip.stdout })
  if (stale.kind === 'inconclusive') return deferToMergeGate(stale.fault, stale.detail, stats)
  if (stale.value.length) {
    const rows = stale.value.map(formatStaleRevert)
    const failedFiles = stale.value.map(r => r.path)
    const fail = {
      reason: 'stale-revert',
      detail: rows.join('\n'),
      failedFiles,
      firstError: rows[0]!,
    } as const
    return { ok: false, ...fail, ...stats(0, 0, 'stale-revert') }
  }
  // The gate's provider secret-shape check over the branch's own added lines (push protection would reject them).
  const secrets = providerSecretFindings({ cwd: repoRoot, base: main.stdout, head: tip.stdout })
  if (secrets.length) {
    const rows = secrets.map(formatProviderSecretFinding)
    const fail = {
      reason: 'provider-secret',
      detail: rows.join('\n'),
      firstError: rows[0]!,
    } as const
    const failedFiles = [...new Set(secrets.map(f => f.file))]
    return { ok: false, ...fail, failedFiles, ...stats(0, 0, 'provider-secrets') }
  }
  // The gate's commit-message guards on the same merged commit (cheap git + manifest reads, this host).
  const env = deps.env ?? process.env
  const trailerDeps = { git, env, spawnSync: deps.spawnSync }
  const trailers = runCommitTrailerGuards(
    { repoRoot, main: main.stdout, merged: merged.sha },
    trailerDeps,
  )
  if (trailers.kind === 'inconclusive')
    return deferToMergeGate(trailers.fault, trailers.detail, stats)
  if (trailers.value)
    return { ok: false, ...trailers.value, failedFiles: [], ...stats(0, 0, 'commit-trailers') }
  setup.lap('guards')
  // The attested tree is the one the train gates: its generated-JSON normalization included (never a branch commit).
  const normalized = trainNormalizedCommit({ ...mergeRefs, merged: merged.sha }, env)
  if (normalized.kind === 'unnormalized') return deferToMergeGate('setup', normalized.line, stats)
  const prep = { main: main.stdout, tip: tip.stdout, changedFiles, merged: normalized.sha }
  const prepared = { ...prep, forkBase: fork.base }
  setup.lap('merge')
  const checked = checkPrepared(prepared, stats, setup)
  const elapsedMs = now() - started
  const settled = (p: PreEnqueuePhaseMs) => withSetupMs(p, elapsedMs, setup.snapshot())
  const phases = checked.phasesMs ? { phasesMs: settled(checked.phasesMs) } : {}
  const { slowTests, suites: _suites, ...rest } = checked
  const slow = slowTestsField(slowTests?.filter(s => changedFiles.includes(s.file)))
  return { ...rest, elapsedMs, ...phases, ...tested, ...slow }
}

/** The merged tree's check in a scratch worktree of `prep.merged` on THIS host. */
function checkInScratch(
  repoRoot: string,
  prep: Prepared,
  stats: Stats,
  setup: SetupClock,
  deps: PreEnqueueDeps & { warmBuildInfo?: string; tests?: readonly string[] },
): PreEnqueueResult {
  const { git = defaultGit, env = process.env } = deps
  const parked = localHeavyDeferral('pre-enqueue merged-tree check', env)
  if (parked) return deferToMergeGate('setup', parked, stats)
  // `checkout`: the scratch worktree's add (lapped on entry) + its removal (lapped after the check's mark).
  const result = withScratchWorktree(
    { repoRoot, sha: prep.merged, env, git, prefix: 'kovo-pre-enqueue-' },
    (wt, runEnv) => {
      setup.lap('checkout')
      const diff = { changed: prep.changedFiles, base: prep.forkBase }
      const checked = planTimed(
        () => {
          const tree = { wt, diff, gateFailures: OWN_STATE }
          return treeScope().mergedTreeTestScope(runsTests(env), env, deps.tests, stats, tree)
        },
        scope =>
          memoCheckMergedTree(wt, prep, scope.stats, { ...deps, ...scope, git, env: runEnv }),
      )
      setup.mark()
      return checked
    },
  )
  setup.lap('checkout')
  // No scratch checkout is no verdict: defer to the merge gate, naming git's own exit + stderr.
  if ('failed' in result) return deferToMergeGate('setup', formatWorktreeAddFailure(result), stats)
  return foldInfraVerdict(result, {
    conclusive: verdict => verdict,
    inconclusive: (fault, detail) => deferToMergeGate(fault, detail, stats),
  })
}

/**
 * Check `branch` merged with the CURRENT main on THIS host. Throws when the refs cannot be resolved (callers
 * fail closed). The enqueue entry points run it through `runPlacedPreEnqueueCheck` (pool placement).
 */
export function runPreEnqueueCheck(
  input: PreEnqueueInput,
  deps: PreEnqueueDeps = {},
): PreEnqueueResult {
  const warmBuildInfo = input.warmBuildInfo ?? join(input.repoRoot, LOCAL_BUILDINFO)
  const tests = input.tests
  return runPrepared(input, deps, (prep, stats, setup) =>
    checkInScratch(input.repoRoot, prep, stats, setup, { ...deps, warmBuildInfo, tests }),
  )
}

export interface PreEnqueuePlace {
  stream: string
  /** The dispatch `--pool` (`local` pins the check to this host); null = auto placement. */
  postJobPool: string | null
  say: (line: string) => void
}

const withoutContainers = (r: PreEnqueueResult): PreEnqueueResult =>
  r.ok && !r.skipped ? { ...r, containersNotRun: true } : r

/**
 * Pool-placed entry point: falls back only on a transport failure (`local` disabled: unplaced, inconclusive). A pinned
 * test list runs here while `local` is enabled; on a host whose registry parks `local` it ships to the placed node
 * as tree mode `--files <list>` (never a local run), with no fanout and no impact planning.
 */
export function runPlacedPreEnqueueCheck(
  input: PreEnqueueInput,
  place: PreEnqueuePlace,
  deps: PreEnqueueDeps = {},
): PreEnqueueResult {
  const pinned = input.tests
  const env = deps.env ?? process.env
  const localDisabled = () => isLocalNodeDisabled(undefined, env)
  if (pinned && !localDisabled()) return withoutContainers(runPreEnqueueCheck(input, deps))
  const spawn = deps.spawnSync ?? (nodeSpawnSync as SpawnText)
  const post: PostJobDeps = {
    repoRoot: input.repoRoot,
    env,
    say: place.say,
    // Forward only an injected spawn: the default must stay unwrapped so placement sees no injected transport.
    ...(deps.spawnSync
      ? { spawnSync: (cmd, args, opts) => spawn(cmd, [...args], { ...opts }) }
      : {}),
  }
  const job = {
    stream: place.stream,
    branch: input.branch,
    localWorktree: input.repoRoot,
    ...(place.postJobPool ? { postJobPool: place.postJobPool } : {}),
  }
  const kind = POST_JOB_KIND.preEnqueue
  const warmBuildInfo = input.warmBuildInfo ?? join(input.repoRoot, LOCAL_BUILDINFO)
  return runPrepared(input, deps, (prep, stats, setup) => {
    const fanout = runsTests(env)
    // The node selects the tests, but only this host has the train's failure history: read once, sent to either path.
    let sent: ReturnType<typeof resolveSentGateFailures> | null = null
    const gateFailuresOf = () =>
      fanout && !pinned
        ? (sent ??= resolveSentGateFailures(input.repoRoot, env, input.branch, prep.changedFiles))
        : null
    // Every check starts on the tests-only machines (pre-enqueue-mac-first.mts); null: the pool has none.
    const startOnMacs = () => {
      const gateFailures = poolTakes(job, post) ? gateFailuresOf() : null
      const { main, tip, merged } = prep
      const request = gateFailures && { repo: input.repoRoot, main, tip, merged, gateFailures }
      return request && startUnplacedFanout(request, { env, spawn, say: place.say })
    }
    const unplacedFanout = startOnMacs()
    /** The lease time of this check's own worker; null: it got none. */
    let ownLeaseMs: number | null = null
    const settle = (verdict: InfraVerdict<PreEnqueueResult>) =>
      foldInfraVerdict(verdict, {
        conclusive: result => result,
        inconclusive: (fault, detail) => deferToMergeGate(fault, detail, stats),
      })
    const placedCheck = (p: PostJobPlacement, step: BlockingStep): PreEnqueueResult => {
      const unplaced = (why: string) =>
        deferToMergeGate('setup', `pre-enqueue unplaced: ${why}`, stats)
      const local = (why: string) =>
        localDisabled()
          ? unplaced(`local_disabled: ${why}`)
          : checkInScratch(input.repoRoot, prep, stats, setup, {
              ...deps,
              warmBuildInfo,
              tests: pinned,
            })
      const alone = p.where === 'remote' ? null : unplacedVerdict(unplacedFanout, stats, place.say)
      if (alone) {
        setup.mark() // the machines worked meanwhile: their phases hold this wall
        return settle(alone)
      }
      setup.lap('place_wait') // the wall since the check asked for a worker
      if (p.where !== 'remote') unplacedFanout?.abandon()
      if (p.where === 'unplaced') return deferToMergeGate('unplaced', p.reason, stats) // nothing ran
      if (p.where === 'local') return local(p.why)
      const gateFailures = gateFailuresOf()
      const primary = { repo: input.repoRoot, ...prep, primary: p }
      const sharded =
        gateFailures &&
        tryPreEnqueueFanout({ ...primary, gateFailures }, stats, {
          spawn,
          env,
          step,
          unplaced: unplacedFanout,
          say: place.say,
        })
      if (sharded) return settle(sharded)
      const clean = env.KOVO_NO_TSC_CACHE === '1' || env.KOVO_TSC_INCREMENTAL === '0'
      const prefix = `${forcedFullPrefix(env)}${clean ? 'KOVO_NO_TSC_CACHE=1 ' : ''}${PRE_ENQUEUE_RUN_TESTS_ENV}=${fanout ? 1 : 0} `
      const mode = pinned ? ' --pinned' : ''
      const files = pinned ? ` --files ${shellQuote(JSON.stringify(pinned))}` : ''
      const sent = gateFailures ? gateFailureShellArgs(gateFailures) : ''
      // GATE-CPU-PRIORITY: a pre-enqueue check never competes with a landing gate on the node.
      const tree = `node ${TREE_SCRIPT} tree --main ${prep.main} --tip ${prep.tip}${mode}${files}${sent}`
      const gateCmd = `${prefix}${laneExecCmd(preEnqueueCpuLane(env), tree)}`
      const range = { head: prep.merged, base: prep.main, baseRef: 'main', gateCmd }
      const timeoutMs = PRE_ENQUEUE_REMOTE_TIMEOUT_MS
      const spec = postJobGateSpec(p, { ...range, timeoutMs }, post)
      // The placement lease is held across the remote gate's wall budget (pool-lease-hold step).
      setup.mark()
      const r = step(timeoutMs, () => spawn(spec.cmd, spec.args, { ...spec.opts }))
      const remoteMs = setup.take() // a failed attempt's wall stays out of the fallback's `checkout` lap
      const exit = syncGateVerdict(r, `pre-enqueue check on ${p.host}`, TREE_CLI_EXITS)
      const why = remoteFallbackReason(r) ?? (exit.kind === 'inconclusive' ? exit.detail : null)
      if (why === null && exit.kind === 'conclusive') {
        const result = remoteTreeVerdict(exit.value, String(r.stderr ?? ''), p.host)
        // A receipt-less / disagreeing exit is no verdict: deferred like the sharded path, never a thrown run.
        if (result.kind !== 'conclusive')
          return deferToMergeGate(result.fault, result.detail, stats)
        // `checkout`: the remote checkout + sync (and transport) beyond the node's own tree check.
        setup.add('checkout', remoteMs - result.value.elapsedMs)
        return unplacedFanout ? { ...result.value, checksNodeOs: 'linux' } : result.value
      }
      const fault = why ?? 'no remote verdict'
      const fb = logPostJobFallback(job, kind, p, fault, post)
      return fb.to === 'local' ? local(fault) : unplaced(fb.reason)
    }
    const leasedCheck = (p: PostJobPlacement, step: BlockingStep): PreEnqueueResult => {
      const since = performance.now()
      try {
        return placedCheck(p, step)
      } finally {
        if (p.where === 'remote') ownLeaseMs = Math.round(performance.now() - since)
      }
    }
    let checked: PreEnqueueResult
    try {
      const docker = !!unplacedFanout && needsDockerWorker({ repo: input.repoRoot, ...prep }, env)
      if (!docker) unplacedFanout?.untilWanted(PRE_ENQUEUE_REMOTE_TIMEOUT_MS)
      const settled = settledWithoutWorker(unplacedFanout, docker)
      const alone = settled() ? unplacedVerdict(unplacedFanout, stats, place.say) : null
      setup.mark()
      checked = alone
        ? settle(alone)
        : withPostJobPlacement(job, kind, { ...post, settled }, leasedCheck)
    } finally {
      unplacedFanout?.abandon()
    }
    const { main, merged } = prep
    const whole =
      pinned || !runsTests(env)
        ? withoutContainers(checked)
        : thenDockerSuites(checked, { repoRoot: input.repoRoot, main, merged, env }, place.say)
    if (!unplacedFanout && ownLeaseMs === null) return whole
    const { macWaitMs, linuxLeaseMs = 0 } = checked
    return {
      ...whole,
      ...(macWaitMs === undefined ? {} : { macWaitMs }),
      linuxLeaseMs: linuxLeaseMs + (ownLeaseMs ?? 0),
      neededWorker: ownLeaseMs !== null,
    }
  })
}

/**
 * Pool-node entry: `node scripts/lib/pre-enqueue-check.mts tree --main <sha> --tip <sha>` with cwd = a
 * checkout of the merged commit (the remote-gate worktree). `--pinned --files <json>` selects a fixed
 * list for the whole-tree gate; `--gate-failures <json>` is the coordinator's failure history. Prints one `PRE_ENQUEUE_RESULT <json>` line;
 * exit 0 pass, 1 fail, 2 usage, 75 infrastructure fault.
 */
export function runPreEnqueueTreeCli(
  argv: readonly string[],
  io: { cwd: string; env: Env; out: (line: string) => void },
): number {
  const flag = (f: string) => (argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  const main = flag('--main')
  const tip = flag('--tip')
  const gateFailures = gateFailureSource(argv)
  if (argv[0] !== 'tree' || !SHA_RE.test(main) || !SHA_RE.test(tip) || !gateFailures) {
    io.out('usage: pre-enqueue-check.mts tree --main <sha> --tip <sha> [--gate-failures <json>]')
    return 2
  }
  const started = Date.now()
  const stats: Stats = (selected, deferredBuild, selection) => ({
    elapsedMs: Date.now() - started,
    selected,
    deferredBuild,
    selection,
  })
  const pinned = argv.includes('--pinned')
  // `--checks-only`: shard 1's tsc + static half (pre-enqueue-shard-cli.mts runs it beside the suites).
  const checksOnly = argv.includes('--checks-only')
  const listed = argv.includes('--files') ? parseShardTestList(flag('--files'), pinned) : undefined
  const tests = checksOnly ? [] : listed
  const testOnly = argv.includes('--test-only')
  const bad =
    (testOnly && (!tests || pinned)) ||
    (pinned && !tests) ||
    (checksOnly && (listed !== undefined || pinned || testOnly))
  // A shard-1 list and `--files-stream` are routed to pre-enqueue-shard-cli.mts before this entry.
  if (tests === null || bad || preEnqueueShardCliMode(argv) || argv.includes('--files-stream'))
    return 2
  // Every merged-tree role but the test-only shard needs the real changed files: the kernel-lane gates (Proof-GT
  // replay, clean-twin fuzz, parity pins) key on them, a checks-only or pinned run included; only the test scope
  // ignores the diff when a list is given.
  const fork = testOnly ? null : forkDiff(defaultGit, io.cwd, main, tip)
  if (fork?.kind === 'no-common-history')
    throw new Error(`pre-enqueue: ${tip} shares no history with main ${main}`)
  const diff = fork?.diff ?? null
  const changedFiles = diff?.changed ?? []
  const checksPassed = (tsc: string) => io.out(CHECKS_PASSED_MARKER + tsc)
  const shard = testOnly
    ? 'tests'
    : checksOnly
      ? { kind: 'tsc-and-tests' as const, checksPassed }
      : undefined
  const r = planTimed(
    () => {
      const tree = diff && { wt: io.cwd, diff, gateFailures }
      return treeScope().mergedTreeTestScope(runsTests(io.env), io.env, tests, stats, tree)
    },
    scope =>
      memoCheckMergedTree(io.cwd, { main, changedFiles }, scope.stats, {
        git: defaultGit,
        env: io.env,
        tests: scope.tests,
        shard,
      }),
  )
  return foldInfraVerdict(r, {
    conclusive: verdict => {
      io.out(`${RESULT_MARKER}${JSON.stringify(verdict)}`)
      return verdict.ok ? 0 : 1
    },
    inconclusive: (fault, detail) => {
      io.out(`PRE_ENQUEUE_INCONCLUSIVE fault=${fault} ${detail}`)
      return INFRA_FAULT_EXIT
    },
  })
}

/** One summary line: `PRE_ENQUEUE_CHECK <who> ok=1 selected=<n> elapsed_ms=<ms> ...` or `PRE_ENQUEUE_FAIL ...`. */
export function formatPreEnqueueLine(who: string, r: PreEnqueueResult): string {
  const counts = `selected=${r.selected} elapsed_ms=${r.elapsedMs}${formatPhaseFields(r.phasesMs)}`
  const early = r.testsBeforePrimaryMs
  const before = early === undefined ? '' : ` tests_before_primary_ms=${early}`
  const os = r.checksNodeOs === undefined ? '' : ` checks_node_os=${r.checksNodeOs}`
  const macWait = r.macWaitMs === undefined ? '' : ` mac_wait_ms=${r.macWaitMs}`
  const lease = r.linuxLeaseMs === undefined ? '' : ` linux_lease_ms=${r.linuxLeaseMs}`
  const worker = r.neededWorker === undefined ? '' : ` needed_worker=${r.neededWorker ? 1 : 0}`
  const pool = `${before}${os}${macWait}${lease}${worker}`
  const runner = `${r.sharded === undefined ? '' : ` sharded=${r.sharded}`}${pool}`
  if (!r.ok)
    return `${PRE_ENQUEUE_LINE_TAG.fail} ${who} reason=${r.reason} ${counts}${failureFields(r)}${runner}`
  const diagnostic = preEnqueueDeferral(r)
  if (diagnostic !== null) {
    return `PRE_ENQUEUE_INCONCLUSIVE ${who} ${counts} fault=${diagnostic} (deferred to merge gate)`
  }
  const extra = [
    r.skipped ? ` skipped=${r.skipped}` : ` tsc=${r.tsc}`,
    r.deferredBuild ? ` deferred_build=${r.deferredBuild}` : '',
    r.skipped ? '' : ` selection="${r.selection}"`,
  ].join('')
  return `${PRE_ENQUEUE_LINE_TAG.check} ${who} ok=1 ${counts}${extra}${runner}`
}

/** What the author of `who` reads of a finished check: its summary line, then one line per slow test file. */
const resultLines = (who: string, r: PreEnqueueResult): string[] => [
  formatPreEnqueueLine(who, r),
  ...slowTestLines(who, r.slowTests),
]

/**
 * Merge-gate-shaped failure text of a failed check: a `worker-gate: FAILED_PHASES=` line plus the phase
 * tail, so `classifyMergeFailure` / `formatGatePhaseTails` treat it exactly like a gate bounce. A conflict
 * has no gate phase: its `merge conflict` line classifies as a rebase bounce.
 */
export function formatPreEnqueueFailure(
  stream: string,
  result: Extract<PreEnqueueResult, { ok: false }>,
): string {
  return [
    `${DISPATCH_LOG_PREFIX}${formatPreEnqueueLine(`job=${stream}`, result)}`,
    failureBody(result),
  ].join('\n')
}

function failureBody(result: Extract<PreEnqueueResult, { ok: false }>): string {
  // No gate phase: a conflict is a rebase bounce; an off-pin runtime / a host-dependency gap is infra (never a
  // FAILED_PHASES repair).
  if (!hasGatePhase(result.reason)) return result.detail
  const label = PHASE_LABEL[result.reason]
  const tail = result.detail.split('\n')
  const contract = preEnqueueContractFailure(result)?.diagnostics ?? []
  return [
    `worker-gate: FAILED_PHASES=${label}`,
    `-- FAIL ${label} (last ${tail.length} log lines)`,
    ...tail.map(l => `   | ${l}`),
    // Last, so extractMergeErrorSummary's newest-signal window keeps the fix-up diagnostics for the repair brief.
    ...contract.map(l => `${CONTRACT_FAIL_TAG} ${l}`),
  ].join('\n')
}

export function preEnqueueWarmBuildInfo(
  job: Pick<PreEnqueueJob, 'localWorktree'>,
  repoRoot: string,
): string | null {
  const local = job.localWorktree && join(job.localWorktree, LOCAL_BUILDINFO)
  if (local && existsSync(local)) return local
  const shared = join(repoRoot, LOCAL_BUILDINFO)
  return existsSync(shared) ? shared : null
}

/**
 * job-done entry point: check the job's committed branch head merged with the current main. The check is bound to the
 * head read after the enqueue autofix, and its verdict on that head is ledgered for the train's admission
 * (pre-enqueue-deferral.mts `recordPreEnqueueVerdict`: an inconclusive check enqueues an `unverified` ticket).
 */
export function preEnqueueCheckJob(
  job: PreEnqueueJob,
  deps: {
    repoRoot: string
    git: Git
    say: (line: string) => void
    env: Env
    spawnSync?: SpawnText
    sha?: string
    /** The head this job's pre-gate pass left formatted (absent: none known, the autofix formats). */
    formatted?: FormattedHead | null
  },
): PreEnqueueResult {
  const { repoRoot, git, say, env, spawnSync, sha } = deps
  const askedAt = new Date().toISOString() // before any wait for a machine: the branch's place in line counts from it
  const place = { stream: job.stream, postJobPool: job.postJobPool ?? null, say }
  const warmBuildInfo = preEnqueueWarmBuildInfo(job, repoRoot)
  // A repair, not a check (runs under --no-pre-enqueue-check); a head-bound check keeps the reviewed head.
  if (job.branch && !sha)
    runEnqueueAutofix({
      repoRoot,
      branch: job.branch,
      sha: null,
      formatted: deps.formatted ?? null,
      git,
      env,
      say,
    })
  // A disabled check resolves nothing (a plain skip records no verdict).
  const branch = job.noPreEnqueueCheck === true ? null : job.branch
  const head = sha ?? (branch ? branchHead(git, repoRoot, branch) : null)
  const r = job.branch
    ? runPlacedPreEnqueueCheck(
        {
          repoRoot,
          branch: job.branch,
          sha: head,
          skip: job.noPreEnqueueCheck === true,
          warmBuildInfo,
          ...(job.pinnedTests ? { tests: job.pinnedTests } : {}),
        },
        place,
        { git, env, spawnSync },
      )
    : skippedResult('no-branch')
  if (job.branch && head)
    recordPreEnqueueVerdict(resolveMergeTrainQueueDir(env), {
      branch: job.branch,
      sha: head,
      result: r,
      askedAt,
    })
  resultLines(`job=${job.stream}`, r).forEach(line => say(DISPATCH_LOG_PREFIX + line))
  // The overlap runner uses this signal to retry if review supplies a worktree seed.
  const cacheEnabled = env.KOVO_NO_TSC_CACHE !== '1' && env.KOVO_TSC_INCREMENTAL !== '0'
  return sha && r.ok && r.tsc === 'ok' && !warmBuildInfo && cacheEnabled
    ? { ...r, tsc: 'skipped:tsc-cold-cache' }
    : r
}

/** `refs/heads/<branch>`'s commit; throws when it does not resolve (the check could bind no head). */
function branchHead(git: Git, repoRoot: string, branch: string): string {
  const r = git(repoRoot, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`])
  if (r.code !== 0 || !SHA_RE.test(r.stdout))
    throw new Error(`pre-enqueue: cannot resolve refs/heads/${branch} in ${repoRoot}`)
  return r.stdout
}

/** The branch's current merge-train ticket (`merge-train-queue.json` entry), null when it has none. */
export interface PreEnqueueTicket {
  sha: string
  state: string
  /** The last rejecting verdict's record (merge-train-settlement.mts `failureRecord`; null = none): the refail check's input. */
  failure: unknown
}

/**
 * `merge-train-queue.mjs enqueue` entry point: the sha the ticket may be written with, null when the check failed.
 * `skip` (`--skip-check`, already-gated tickets only) is logged; a re-enqueue of the SAME sha whose ticket is still
 * queued / in flight (a priority or metadata bump) skips the check (`skipped=same_sha_ticket`). Otherwise the
 * enqueue autofix runs first (it may move the branch to a `style(autofix)` commit: the returned sha); a failure
 * prints the full text.
 */
export function preEnqueueCheckCli(
  input: {
    repoRoot: string
    branch: string
    sha: string
    skip: boolean
    stream: string
    ticket: PreEnqueueTicket | null
  },
  say: (line: string) => void,
): string | null {
  const { repoRoot, branch, skip, ticket } = input
  const askedAt = new Date().toISOString() // as in preEnqueueCheckJob
  const at = (sha: string) => `branch=${branch} sha=${String(sha).slice(0, 12)}`
  if (skip) {
    say(
      `${PRE_ENQUEUE_LINE_TAG.check} ${at(input.sha)} skipped=--skip-check (already-gated ticket)`,
    )
    return input.sha
  }
  const live = ticket?.state === 'queued' || ticket?.state === 'in_flight'
  if (ticket && live && ticket.sha === input.sha) {
    say(
      `${PRE_ENQUEUE_LINE_TAG.check} ${at(input.sha)} skipped=same_sha_ticket state=${ticket.state}`,
    )
    return input.sha
  }
  const git = defaultGit
  const tip = { repoRoot, branch, sha: input.sha, formatted: null }
  const { sha } = runEnqueueAutofix({ ...tip, git, env: process.env, say })
  const place = { stream: input.stream, postJobPool: null, say }
  // A head re-enqueued after a GATE_FAILED verdict first re-runs that gate's failing tests (pre-enqueue-refail.mts).
  const refail = preEnqueueRefail(
    { branch, sha, stream: input.stream, ticket },
    {
      exists: file => defaultGit(repoRoot, ['cat-file', '-e', `${sha}:${file}`]).code === 0,
      runCheck: tests =>
        runPlacedPreEnqueueCheck({ repoRoot, branch, sha, skip: false, tests }, place),
      describe: r => formatPreEnqueueLine(at(sha), r),
      say,
      env: process.env,
    },
  )
  const ledger = resolveMergeTrainQueueDir(process.env)
  if (refail) {
    recordPreEnqueueVerdict(ledger, { branch, sha, result: refail.result, askedAt })
    say(refail.line)
    slowTestLines(at(sha), refail.result.slowTests).forEach(say)
    say(failureBody(refail.result))
    return null
  }
  const r = runPlacedPreEnqueueCheck({ repoRoot, branch, sha, skip: false }, place)
  recordPreEnqueueVerdict(ledger, { branch, sha, result: r, askedAt }) // enqueueBranch reads it: unverified / refused
  resultLines(at(sha), r).forEach(say)
  if (!r.ok) say(failureBody(r))
  return r.ok ? sha : null
}

/** Run as a script: the pool node's `tree` mode (symlinked checkouts resolve to this file's realpath). */
const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  const argv = process.argv.slice(2)
  const io = {
    cwd: process.cwd(),
    env: process.env,
    out: (l: string) => process.stdout.write(`${l}\n`),
  }
  const shardMode = preEnqueueShardCliMode(argv)
  if (!shardMode) process.exitCode = runPreEnqueueTreeCli(argv, io)
  else
    void runPreEnqueueShardCli(shardMode, io, fileURLToPath(import.meta.url)).then(
      code => void (process.exitCode = code),
    )
}

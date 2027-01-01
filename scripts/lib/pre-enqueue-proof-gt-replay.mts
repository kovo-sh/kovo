/**
 * Pre-enqueue Proof-GT recall guard: a branch touching any kernel-lane path (`kernelLaneOf`: kernel-manifest members ∪
 * `src/server/kernel/**` ∪ the manifest itself) replays the local Proof-GT cassette bundle through the BASE (main)
 * commit's `scripts/proof-gt-replay.mts --fail-on-fp` against the MERGED tree's `src` (~3s, $0, offline;
 * base-pinned-grader.mts), so a clean-twin decoy false positive or broken accounting is refused before enqueue instead
 * of in the post-merge sweep, and a branch that rewrites the replay script to exit 0 is still graded by main's copy.
 *
 * - non-kernel diff: nothing runs, no line.
 * - bundle present: the replay's exit is graded through its own declared vocabulary (PROOF_GT_REPLAY_EXITS in
 *   scripts/lib/proof-gt-replay-exits.mts): exit 0 passes; exit 1 (`--fail-on-fp` / broken accounting, unconditional) and exit 2 (the merged
 *   tree's own kernel threw on a cassette) fail closed `proof-gt-replay`. Any other end names no verdict (its declared
 *   usage / host-fault exits 64 / 75, OOM, spawn error, ENOBUFS, kill signal, timeout, exit 76 / 126 / 127, a base
 *   grader that cannot be materialized): it is `inconclusive` via the shared syncGateVerdict (merge-infra-verdict.mts),
 *   never a blame and never a cached red main.
 * - the bundle is pinned first (proof-gt-bundle-pin.mts): the replay reads the immutable file behind the alias, so a pool
 *   sync mid-replay never swaps it, and a dangling or digest-mismatched bundle is `inconclusive`, never replayed.
 * - a lost real finding stops the branch too: main's own `src` is replayed beside the merged tree's, by the same main
 *   copy of the script on the same pinned bundle, and a real case main confirms and the merged tree does not fails
 *   closed `proof-gt-replay`, unless a branch commit names it in a `Verdict-flip: <case>[,<case>...] <reason>` trailer
 *   (check-verdict-flip.ts), by its case id or by the hashed handle the refusal prints (a case id may spell a real app
 *   name, which a public commit message must not). A fault on main's side, its kernel throwing included, is
 *   `inconclusive`. Main is replayed each time: the gate memo keeps PASSes only, no per-case verdicts.
 * - bundle absent (fresh devbox / node without private cassettes): `status=skipped_no_cassettes`, non-fatal.
 * Every kernel-lane run emits one `PRE_ENQUEUE_PROOF_GT_REPLAY elapsed_ms=<ms> [bundle_sha=<sha256-16>] status=<status>` line.
 */
import type { SpawnSyncReturns } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { verdictFlipCaseIds } from '../check-verdict-flip.ts'
import {
  type PinnedGraderRun,
  runBasePinnedGrader,
  runBasePinnedGraders,
} from './base-pinned-grader.mts'
import { GateGitReadError } from './gate-git.mts'
import { PROOF_GT_CASSETTES_ENV, PROOF_GT_CASSETTES_REL } from './kovo-paths.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { conclusive, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { pinProofGtBundle } from './proof-gt-bundle-pin.mts'
import { publicHandle } from './proof-gt-bundle-provenance.mts'
import { caseDelta, replayedCases } from './proof-gt-replay-delta.mts'
import { PROOF_GT_REPLAY_EXITS } from './proof-gt-replay-exits.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'
import { kernelLaneOf } from './kernel-lane.mts'

type Env = Readonly<Record<string, string | undefined>>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

export const PROOF_GT_REPLAY_TAG = 'PRE_ENQUEUE_PROOF_GT_REPLAY'
/** The replay grader, always read from the base commit (base-pinned-grader.mts), never the merged tree's copy. */
const REPLAY_SCRIPT = 'scripts/proof-gt-replay.mts'
const REPLAY_MAX_BUFFER_BYTES = 64 << 20
const BUNDLE_NAME = 'latest.jsonl.gz'
const TAIL_LINES = 20
/**
 * Liveness bound of one replay (~3s offline): a hung replay ends as `inconclusive('timeout')` (re-gate, never a
 * blame) instead of stalling pre-enqueue with no verdict. Same bound as the pre-enqueue typecheck child.
 */
export const PROOF_GT_REPLAY_TIMEOUT_MS = 120_000

export type ProofGtReplayStatus = 'pass' | 'fail' | 'inconclusive' | 'skipped_no_cassettes'
/** null = passed / skipped / not applicable; a failure = the replay's own verdict on the tree. */
export type ProofGtReplayVerdict = InfraVerdict<PreEnqueueFailure | null>

/** The host's local cassette bundle: `$KOVO_PROOF_GT_CASSETTES_DIR` (else `~/<rel>`) + `latest.jsonl.gz`. */
export function proofGtCassetteBundle(env: Env): string {
  const dir = env[PROOF_GT_CASSETTES_ENV]?.trim() || join(homedir(), PROOF_GT_CASSETTES_REL)
  return join(dir, BUNDLE_NAME)
}

const outputTail = (text: string): string =>
  text
    .split('\n')
    .map(l => l.trimEnd())
    .filter(Boolean)
    .slice(-TAIL_LINES)
    .join('\n')

/**
 * The merged tree `wt`'s Proof-GT replay verdict for `changedFiles`, graded by `base`'s replay: conclusive null = passed / skipped / not a
 * kernel-lane diff, conclusive failure = the typed `proof-gt-replay` failure (the tree's own replay, else a real finding
 * lost against main), inconclusive = a run named no verdict.
 */
export function proofGtReplayFailure(
  wt: string,
  prep: { readonly main: string; readonly changedFiles: readonly string[] },
  deps: ReplayDeps,
): ProofGtReplayVerdict {
  if (kernelLaneOf(wt, prep.changedFiles).length === 0) return conclusive(null)
  return withPinnedBundle(deps, (bundle, emit) => {
    const { main } = prep
    let dir: string
    try {
      dir = mkdtempSync(join(resolveKovoTmpDir(deps.env), 'kovo-proof-gt-reports-'))
    } catch (err) {
      emit('inconclusive', ' fault=setup')
      return inconclusive('setup', `proof-gt-replay: no report dir: ${(err as Error).message}`)
    }
    try {
      const side = (name: string, subject: readonly string[]) => {
        const report = join(dir, `${name}.json`)
        const args = [...replayArgs(bundle), '--json', report]
        return { report, grader: { base: main, entry: REPLAY_SCRIPT, args, subject } }
      }
      const merged = side('merged', ['src'])
      const alone = side('main', []) // no subject: main's own `src`
      const runs = runBasePinnedGraders([merged.grader, alone.grader], runAt(wt, deps))
      const own = gradeTree(runs[0]!, main, replayArgs(bundle), emit)
      if (own.kind === 'inconclusive' || own.value !== null) return own
      const lost = lostCases(runs[1]!, { merged: merged.report, main: alone.report }, bundle)
      return gradeLoss(wt, main, lost, emit)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
}

type ReplayDeps = { env: Env; spawn?: SpawnText; log?: (line: string) => void; now?: () => number }
type Emit = (status: ProofGtReplayStatus, extra?: string) => void
type ReadyBundle = { readonly path: string; readonly sha256: string }

/**
 * The replay of tree `wt` (a git checkout holding `base`) by `base`'s grader, regardless of any diff and with nothing to compare it
 * with: main ALONE in
 * the main-alone probe (kovo-dispatch-main-alone-probe.mts), which must run every `whole-tree` reason it decides
 * (kovo-dispatch-red-main.mts LOCK_SCOPE): main alone can fail the replay (a main regression, a refreshed bundle).
 */
export function proofGtTreeReplayFailure(
  wt: string,
  base: string,
  deps: ReplayDeps,
): ProofGtReplayVerdict {
  return withPinnedBundle(deps, (bundle, emit) => {
    const args = replayArgs(bundle)
    const grader = { base, entry: REPLAY_SCRIPT, args, subject: ['src'] }
    const verdict = gradeTree(runBasePinnedGrader(grader, runAt(wt, deps)), base, args, emit)
    if (verdict.kind === 'conclusive' && verdict.value === null) emit('pass')
    return verdict
  })
}

const replayArgs = (bundle: ReadyBundle): string[] => ['--cassettes', bundle.path, '--fail-on-fp']
const runAt = (wt: string, deps: ReplayDeps) => ({
  cwd: wt,
  env: deps.env,
  timeoutMs: PROOF_GT_REPLAY_TIMEOUT_MS,
  maxBufferBytes: REPLAY_MAX_BUFFER_BYTES,
  ...(deps.spawn ? { spawn: deps.spawn } : {}),
})

/** Pin the local bundle and `grade` it; an absent one is skipped, a broken one inconclusive, neither replayed. */
function withPinnedBundle(
  deps: ReplayDeps,
  grade: (bundle: ReadyBundle, emit: Emit) => ProofGtReplayVerdict,
): ProofGtReplayVerdict {
  const now = deps.now ?? Date.now
  const log = deps.log ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const started = now()
  const alias = proofGtCassetteBundle(deps.env)
  const pin = pinProofGtBundle(alias)
  const bundleSha = pin.kind === 'ready' ? ` bundle_sha=${pin.sha256.slice(0, 16)}` : ''
  const emit: Emit = (status, extra = '') =>
    log(`${PROOF_GT_REPLAY_TAG} elapsed_ms=${now() - started}${bundleSha} status=${status}${extra}`)
  if (pin.kind === 'absent') {
    emit('skipped_no_cassettes', ` cassettes=${alias}`)
    return conclusive(null)
  }
  if (pin.kind === 'broken') {
    emit('inconclusive', ' fault=setup')
    return inconclusive('setup', `proof-gt-replay: ${pin.detail}`)
  }
  return grade(pin, emit)
}

/** A replay's own verdict on its tree; null = passed (the caller emits that line: it may have more to check). */
function gradeTree(
  r: PinnedGraderRun,
  base: string,
  args: readonly string[],
  emit: Emit,
): ProofGtReplayVerdict {
  const verdict = syncGateVerdict(r, 'proof-gt-replay', PROOF_GT_REPLAY_EXITS)
  if (verdict.kind === 'inconclusive') {
    emit('inconclusive', ` fault=${verdict.fault}`)
    return verdict
  }
  if (verdict.value === 'pass') return conclusive(null)
  // exit 1: a decoy FP / broken accounting; exit 2: the tree's own kernel threw (its message is in the tail).
  const how = `exit ${r.status}`
  emit('fail', ` ${how.replace(/\s+/g, '_')}`)
  const tail = outputTail(`${r.stdout ?? ''}\n${r.stderr ?? ''}`)
  const first = `${PROOF_GT_REPLAY_TAG} FAIL: node ${REPLAY_SCRIPT}@${base.slice(0, 12)} ${args.join(' ')} -> ${how}`
  return conclusive(failure(first, tail))
}

const failure = (first: string, rest: string): PreEnqueueFailure => ({
  reason: 'proof-gt-replay',
  detail: [first, rest].filter(Boolean).join('\n'),
  failedFiles: [],
  firstError: first,
})

/**
 * The real cases main confirms and the (passed) merged tree does not. Main's replay may itself fail its gate (a decoy
 * FP on main): its report is complete all the same. A main kernel that throws writes none, so nothing can be compared.
 */
function lostCases(
  mainRun: PinnedGraderRun,
  reports: { readonly merged: string; readonly main: string },
  bundle: ReadyBundle,
): InfraVerdict<readonly string[]> {
  const label = "proof-gt-replay of main's own src"
  const verdict = syncGateVerdict(mainRun, label, PROOF_GT_REPLAY_EXITS)
  if (verdict.kind === 'inconclusive') return verdict
  if (verdict.value === 'kernel_threw')
    return inconclusive('no_verdict', `${label}: kernel threw: ${outputTail(mainRun.stderr ?? '')}`)
  try {
    const [before, after] = [reports.main, reports.merged].map(p =>
      replayedCases(readFileSync(p, 'utf8'), bundle.sha256),
    ) as [ReturnType<typeof replayedCases>, ReturnType<typeof replayedCases>]
    const replayed = new Set(after.map(c => c.caseId))
    const absent = before.find(c => !replayed.has(c.caseId))
    if (absent) throw new Error(`the merged tree's report lacks case ${absent.caseId}`)
    return conclusive(caseDelta(new Map(before.map(c => [c.caseId, c.confirmed])), after).regressed)
  } catch (err) {
    return inconclusive('no_verdict', `proof-gt-replay comparison: ${(err as Error).message}`)
  }
}

/** The loss as a verdict on the branch: only the cases its `Verdict-flip:` trailers name are let through. */
function gradeLoss(
  wt: string,
  main: string,
  lost: InfraVerdict<readonly string[]>,
  emit: Emit,
): ProofGtReplayVerdict {
  if (lost.kind === 'inconclusive') {
    emit('inconclusive', ` fault=${lost.fault}`)
    return lost
  }
  if (lost.value.length === 0) {
    emit('pass')
    return conclusive(null)
  }
  let declared: ReadonlySet<string>
  try {
    declared = verdictFlipCaseIds(wt, `${main}..HEAD`)
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    emit('inconclusive', ' fault=setup')
    return inconclusive('setup', `proof-gt-replay: Verdict-flip trailers: ${err.message}`)
  }
  const handle = (id: string): string => publicHandle('case', id)
  const open = lost.value.filter(id => !declared.has(id) && !declared.has(handle(id)))
  const counts = ` lost=${lost.value.length} declared=${lost.value.length - open.length}`
  if (open.length === 0) {
    emit('pass', counts)
    return conclusive(null)
  }
  emit('fail', counts)
  const first =
    `${PROOF_GT_REPLAY_TAG} FAIL: ${open.length} recorded real case(s) that main ${main.slice(0, 12)} confirms ` +
    `are no longer confirmed: ${open.join(', ')}`
  const rest = [
    ...open.map(id => `LOST_CASE ${id} handle=${handle(id)}`),
    'Fix the kernel change so that it confirms them again. Only if the loss is intended, declare it in a commit message ' +
      'of this branch (the handles stand for the case ids, which may spell a private app name):',
    `Verdict-flip: ${open.map(handle).join(',')} <reason>`,
  ]
  return conclusive(failure(first, rest.join('\n')))
}

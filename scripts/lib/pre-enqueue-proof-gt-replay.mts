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
 * - bundle absent (fresh devbox / node without private cassettes): `status=skipped_no_cassettes`, non-fatal.
 * Every kernel-lane run emits one `PRE_ENQUEUE_PROOF_GT_REPLAY elapsed_ms=<ms> [bundle_sha=<sha256-16>] status=<status>` line.
 */
import type { SpawnSyncReturns } from 'node:child_process'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { runBasePinnedGrader } from './base-pinned-grader.mts'
import { PROOF_GT_CASSETTES_ENV, PROOF_GT_CASSETTES_REL } from './kovo-paths.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { conclusive, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { pinProofGtBundle } from './proof-gt-bundle-pin.mts'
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
 * kernel-lane diff, conclusive failure = the typed `proof-gt-replay` failure, inconclusive = the run named no verdict.
 */
export function proofGtReplayFailure(
  wt: string,
  prep: { readonly main: string; readonly changedFiles: readonly string[] },
  deps: ReplayDeps,
): ProofGtReplayVerdict {
  return kernelLaneOf(wt, prep.changedFiles).length === 0
    ? conclusive(null)
    : proofGtTreeReplayFailure(wt, prep.main, deps)
}

type ReplayDeps = { env: Env; spawn?: SpawnText; log?: (line: string) => void; now?: () => number }

/**
 * The replay of tree `wt` (a git checkout holding `base`) by `base`'s grader, regardless of any diff: the kernel-lane gate of `proofGtReplayFailure`, and main ALONE in
 * the main-alone probe (kovo-dispatch-main-alone-probe.mts), which must run every `whole-tree` reason it decides
 * (kovo-dispatch-red-main.mts LOCK_SCOPE): main alone can fail the replay (a main regression, a refreshed bundle).
 */
export function proofGtTreeReplayFailure(
  wt: string,
  base: string,
  deps: ReplayDeps,
): ProofGtReplayVerdict {
  const now = deps.now ?? Date.now
  const log = deps.log ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const started = now()
  const alias = proofGtCassetteBundle(deps.env)
  const pin = pinProofGtBundle(alias)
  const bundleSha = pin.kind === 'ready' ? ` bundle_sha=${pin.sha256.slice(0, 16)}` : ''
  const emit = (status: ProofGtReplayStatus, extra = '') =>
    log(`${PROOF_GT_REPLAY_TAG} elapsed_ms=${now() - started}${bundleSha} status=${status}${extra}`)
  if (pin.kind === 'absent') {
    emit('skipped_no_cassettes', ` cassettes=${alias}`)
    return conclusive(null)
  }
  if (pin.kind === 'broken') {
    emit('inconclusive', ' fault=setup')
    return inconclusive('setup', `proof-gt-replay: ${pin.detail}`)
  }
  const args = ['--cassettes', pin.path, '--fail-on-fp']
  const grader = { base, entry: REPLAY_SCRIPT, args, subject: ['src'] }
  const r = runBasePinnedGrader(grader, {
    cwd: wt,
    env: deps.env,
    timeoutMs: PROOF_GT_REPLAY_TIMEOUT_MS,
    maxBufferBytes: REPLAY_MAX_BUFFER_BYTES,
    ...(deps.spawn ? { spawn: deps.spawn } : {}),
  })
  const verdict = syncGateVerdict(r, 'proof-gt-replay', PROOF_GT_REPLAY_EXITS)
  if (verdict.kind === 'inconclusive') {
    emit('inconclusive', ` fault=${verdict.fault}`)
    return verdict
  }
  if (verdict.value === 'pass') {
    emit('pass')
    return conclusive(null)
  }
  // exit 1: a decoy FP / broken accounting; exit 2: the tree's own kernel threw (its message is in the tail).
  const how = `exit ${r.status}`
  emit('fail', ` ${how.replace(/\s+/g, '_')}`)
  const tail = outputTail(`${r.stdout ?? ''}\n${r.stderr ?? ''}`)
  const first = `${PROOF_GT_REPLAY_TAG} FAIL: node ${REPLAY_SCRIPT}@${base.slice(0, 12)} ${args.join(' ')} -> ${how}`
  return conclusive({
    reason: 'proof-gt-replay',
    detail: [first, tail].filter(Boolean).join('\n'),
    failedFiles: [],
    firstError: first,
  })
}

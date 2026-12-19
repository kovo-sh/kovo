/**
 * Pre-enqueue Proof-GT recall guard: a branch touching any kernel-lane path (`kernelLaneOf`: kernel-manifest members ∪
 * `src/server/kernel/**` ∪ the manifest itself) replays the local Proof-GT cassette bundle through the MERGED tree's
 * own `scripts/proof-gt-replay.mts --fail-on-fp` (~3s, $0, offline), so a clean-twin decoy false positive or broken
 * accounting is refused before enqueue instead of in the post-merge sweep.
 *
 * - non-kernel diff: nothing runs, no line.
 * - bundle present: exit 0 passes; ANY other outcome (exit != 0, signal, spawn error) fails closed `proof-gt-replay`.
 * - bundle absent (fresh devbox / node without private cassettes): `status=skipped_no_cassettes`, non-fatal.
 * Every kernel-lane run emits one `PRE_ENQUEUE_PROOF_GT_REPLAY elapsed_ms=<ms> status=<status>` telemetry line.
 */
import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { PROOF_GT_CASSETTES_ENV, PROOF_GT_CASSETTES_REL } from './kovo-paths.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'
import { kernelLaneOf } from './pre-enqueue-static-ratchets.mts'

type Env = Readonly<Record<string, string | undefined>>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

export const PROOF_GT_REPLAY_TAG = 'PRE_ENQUEUE_PROOF_GT_REPLAY'
const REPLAY_SCRIPT = join('scripts', 'proof-gt-replay.mts')
const BUNDLE_NAME = 'latest.jsonl.gz'
const TAIL_LINES = 20

export type ProofGtReplayStatus = 'pass' | 'fail' | 'skipped_no_cassettes'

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

function exitText(r: SpawnSyncReturns<string>): string {
  if (r.error) return `spawn error: ${r.error.message}`
  return r.signal ? `signal ${r.signal}` : `exit ${String(r.status)}`
}

/**
 * The merged tree `wt`'s Proof-GT replay verdict for `changedFiles`: null = passed / skipped / not a kernel-lane diff,
 * else the typed `proof-gt-replay` failure (fail closed).
 */
export function proofGtReplayFailure(
  wt: string,
  changedFiles: readonly string[],
  deps: { env: Env; spawn?: SpawnText; log?: (line: string) => void; now?: () => number },
): PreEnqueueFailure | null {
  return kernelLaneOf(wt, changedFiles).length === 0 ? null : proofGtTreeReplayFailure(wt, deps)
}

/**
 * The replay of tree `wt` regardless of any diff: the kernel-lane gate of `proofGtReplayFailure`, and main ALONE in
 * the main-alone probe (kovo-dispatch-main-alone-probe.mts), which must run every `whole-tree` reason it decides
 * (kovo-dispatch-red-main.mts LOCK_SCOPE): main alone can fail the replay (a main regression, a refreshed bundle).
 */
export function proofGtTreeReplayFailure(
  wt: string,
  deps: { env: Env; spawn?: SpawnText; log?: (line: string) => void; now?: () => number },
): PreEnqueueFailure | null {
  const now = deps.now ?? Date.now
  const log = deps.log ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const started = now()
  const emit = (status: ProofGtReplayStatus, extra = '') =>
    log(`${PROOF_GT_REPLAY_TAG} elapsed_ms=${now() - started} status=${status}${extra}`)
  const bundle = proofGtCassetteBundle(deps.env)
  if (!existsSync(bundle)) {
    emit('skipped_no_cassettes', ` cassettes=${bundle}`)
    return null
  }
  const spawn = deps.spawn ?? (nodeSpawnSync as SpawnText)
  const args = [REPLAY_SCRIPT, '--cassettes', bundle, '--fail-on-fp']
  const r = spawn(process.execPath, args, {
    cwd: wt,
    env: deps.env,
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (!r.error && r.signal === null && r.status === 0) {
    emit('pass')
    return null
  }
  const how = exitText(r)
  emit('fail', ` ${how.replace(/\s+/g, '_')}`)
  const tail = outputTail(`${r.stdout ?? ''}\n${r.stderr ?? ''}`)
  const first = `${PROOF_GT_REPLAY_TAG} FAIL: node ${args.join(' ')} -> ${how}`
  return {
    reason: 'proof-gt-replay',
    detail: [first, tail].filter(Boolean).join('\n'),
    failedFiles: [],
    firstError: first,
  }
}

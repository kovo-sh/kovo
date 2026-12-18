/**
 * The tip mark that makes a landing owe the post-merge full sweep (`post-merge-full-sweep.mts`), one notes ref for
 * every lane that gated a tip on less than the full fast suite:
 *   - `FAST_IMPACT_P0`: an all-p0 batch admitted to its bounded closure (`admitFastImpactGate`, marked BEFORE it gates);
 *   - `SCOPED_GATE`: any other merge gate whose PASS ran a non-full fast lane (graph / scripts / docs / attested
 *     residual / coordinator shard list), or a gate-cache hit (its lane is not recorded: fail closed, mark it).
 * The landing (`scheduleFullSweepAfterLanding`) reads the mark back and ledgers the sweep (the hourly timer runs it); an unmarked tip
 * (its gate ran the full suite) owes nothing. A mark that cannot be written leaves the PASS unusable (the caller
 * reports the gate unavailable or skips the cache), so a scoped landing can never lose its sweep.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { childVerdict, closeExit } from './merge-infra-verdict.mts'

export const FAST_IMPACT_P0_LANE = 'FAST_IMPACT_P0'
export const SCOPED_GATE_LANE = 'SCOPED_GATE'

export const NOTES_REF = 'refs/notes/fast-impact-p0'

/** The tip mark the landing reads back: where to ledger the sweep, what the gate ran. */
export type SweepMark = { readonly stateDir: string; readonly baseSha: string } &
  /** The suites the bounded closure gate ran. */
  (
    | { readonly lane: typeof FAST_IMPACT_P0_LANE; readonly suites: number }
    /** The fast lane(s) the gate log named (or `cache`). */
    | { readonly lane: typeof SCOPED_GATE_LANE; readonly fastLane: string }
  )

/** The mark is a private notes ref: one fixed committer, so a host without a git identity can still write it. */
const NOTE_ID = {
  GIT_AUTHOR_NAME: 'kovo-merge-batch',
  GIT_AUTHOR_EMAIL: 'merge-batch@kovo.local',
  GIT_COMMITTER_NAME: 'kovo-merge-batch',
  GIT_COMMITTER_EMAIL: 'merge-batch@kovo.local',
}

const gitNotes = (repo: string, args: readonly string[]) =>
  spawnSync('git', ['notes', `--ref=${NOTES_REF}`, ...args], {
    cwd: repo,
    encoding: 'utf8',
    env: ensureKovoTmpEnv({ ...process.env, ...NOTE_ID }),
  })

/** Write `mark` on `tipSha`; `{ ok: false, detail }` names the git failure (callers fail closed). */
export function writeSweepMark(
  repo: string,
  tipSha: string,
  mark: SweepMark,
): { readonly ok: true } | { readonly ok: false; readonly detail: string } {
  const r = gitNotes(repo, ['add', '-f', '-m', JSON.stringify(mark), tipSha])
  const v = childVerdict(
    r.error ? { kind: 'spawn_error', message: r.error.message } : closeExit(r.status, r.signal, ''),
    'sweep mark note',
    code => (code === 0 ? true : null),
  )
  return v.kind === 'inconclusive' ? { ok: false, detail: v.detail } : { ok: true }
}

/** The mark on `sha`: `none` (unmarked: no sweep owed) or an off-contract note (reported, never swept silently). */
export function readSweepMark(
  repo: string,
  sha: string,
):
  | { readonly kind: 'none' }
  | { readonly kind: 'mark'; readonly mark: SweepMark }
  | { readonly kind: 'invalid'; readonly detail: string } {
  const r = gitNotes(repo, ['show', sha])
  if (r.error || r.status !== 0 || !r.stdout.trim()) return { kind: 'none' }
  try {
    const mark = JSON.parse(r.stdout) as SweepMark
    const laneOk = mark.lane === FAST_IMPACT_P0_LANE || mark.lane === SCOPED_GATE_LANE
    if (!laneOk || typeof mark.stateDir !== 'string' || !mark.stateDir)
      throw new Error('off-contract mark')
    return { kind: 'mark', mark }
  } catch (err) {
    return { kind: 'invalid', detail: (err as Error).message }
  }
}

/**
 * The fast lane(s) a merge-gate log ran. A `[sharded-gate] FAST_LANE=` header (the coordinator's one decision on
 * the merged tree) wins over the per-shard `worker-gate: FAST_LANE=` banners. `full` only when every authoritative
 * banner says `full`; no banner at all reads as `unknown` (not full: the caller marks it).
 */
export function gateLogFastLanes(log: string): readonly string[] {
  const lanes = (re: RegExp) => [...log.matchAll(re)].map(m => m[1]!)
  const sharded = lanes(/^\[sharded-gate\] FAST_LANE=([\w-]+)/gm)
  const single = lanes(/^worker-gate: FAST_LANE=([\w-]+)/gm)
  const named = [...new Set(sharded.length > 0 ? sharded : single)]
  return named.length > 0 ? named : ['unknown']
}

/**
 * merge-batch default-gate hook after a PASS (`logPath`) or a gate-cache hit (`logPath: null`): mark the tip
 * SCOPED_GATE unless its log proves the full fast lane. `ok: false`: the mark could not be written (fail closed).
 */
export function markScopedGatePass(o: {
  readonly repo: string
  readonly tipSha: string
  readonly baseSha: string
  readonly stateDir: string
  readonly logPath: string | null
}): { readonly ok: boolean; readonly line: string } {
  let lanes: readonly string[]
  try {
    lanes = o.logPath === null ? ['cache'] : gateLogFastLanes(readFileSync(o.logPath, 'utf8'))
  } catch (err) {
    lanes = [`unreadable-log:${(err as Error).message.split('\n')[0]!.replace(/\s+/g, '_')}`]
  }
  const tip = o.tipSha.slice(0, 12)
  if (lanes.length === 1 && lanes[0] === 'full') return { ok: true, line: '' }
  const fastLane = lanes.join(',')
  const w = writeSweepMark(o.repo, o.tipSha, {
    lane: SCOPED_GATE_LANE,
    stateDir: o.stateDir,
    baseSha: o.baseSha,
    fastLane,
  })
  return w.ok
    ? {
        ok: true,
        line: `${SCOPED_GATE_LANE} marked tip=${tip} fast_lane=${fastLane} (post-merge full sweep owed)`,
      }
    : {
        ok: false,
        line: `${SCOPED_GATE_LANE} mark_failed tip=${tip} fast_lane=${fastLane} (${w.detail})`,
      }
}

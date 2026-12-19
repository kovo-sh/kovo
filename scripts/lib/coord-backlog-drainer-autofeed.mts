/**
 * Proof-GT auto-feed of the coord-backlog drainer (MAXIMIZE-FLEET-SATURATION a, part 2; RECALL-GT-TURBO d): in the
 * proof-gt war room, and in every other mode once the value-stream `proof_gt_ceiling` buffer starves (`count=0`),
 * before a tick computes its ready pulls a Proof-GT replay newer than the one last synced is clustered into backlog
 * rows by `scripts/proof-gt-cluster-to-backlog.mts`, so the buffer never waits for an operator to run it.
 *
 *   input   the preferred cohort (value-stream-dbr-cohort.mts `proofGtFeedInput`): the rep12 replay when present,
 *           else the legacy 45-app `$KOVO_PROOF_GT_LATEST` / `<home>/runs/proof-gt-latest.json`
 *   state   `<state>/drainer-state.json` (`$KOVO_STATE_DIR`, else `~/.config/kovo`): the last synced input mtime per
 *           cohort (`proofGtRep12MtimeMs`, `proofGtLatestMtimeMs`)
 *
 * Fail-safe: every fault (unreadable state, a failing cluster run) comes back as a `failed` outcome the drainer logs
 * as a warning; the tick goes on and the same replay is retried next tick (its mtime is recorded only on success).
 * A dry run clusters with `--dry-run` (writes no row) and records nothing.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './coord-backlog.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { childVerdict, closeExit } from './merge-infra-verdict.mts'
import type { ChildExit } from './merge-infra-verdict.mts'
import { proofGtFeedInput } from './value-stream-dbr-cohort.mts'
import type { ProofGtCohort } from './value-stream-dbr-cohort.mts'

const STATE_SCHEMA = 'kovo_drainer_state_v1'
const CLUSTER_SCRIPT = new URL('../proof-gt-cluster-to-backlog.mts', import.meta.url).pathname

type FeedInput = { readonly input: string; readonly cohort: ProofGtCohort }
export type AutoFeed =
  | ({ readonly kind: 'absent' } & FeedInput)
  | ({ readonly kind: 'current'; readonly mtimeMs: number } & FeedInput)
  | ({
      readonly kind: 'fed'
      readonly mtimeMs: number
      readonly added: number
      readonly dryRun: boolean
    } & FeedInput)
  | ({ readonly kind: 'failed'; readonly detail: string } & FeedInput)

/** The per-cohort cursor key in `drainer-state.json` (legacy keeps its original key). */
const CURSOR_KEY: Readonly<Record<ProofGtCohort, string>> = {
  rep12: 'proofGtRep12MtimeMs',
  legacy: 'proofGtLatestMtimeMs',
}

/** `<state>/drainer-state.json`, the drainer's own sync cursor (never the operator policy file). */
const drainerStatePath = (env: NodeJS.ProcessEnv): string =>
  join(resolveKovoStateDir(env), 'drainer-state.json')

/** The synced per-cohort cursors (empty: never synced); a malformed state file throws (the caller reports it). */
function syncedCursors(path: string): Record<string, number> {
  if (!existsSync(path)) return {}
  const doc: unknown = JSON.parse(readFileSync(path, 'utf8'))
  const row = doc as Record<string, unknown> | null
  const cursors = Object.values(CURSOR_KEY).flatMap(k => (row?.[k] === undefined ? [] : [k]))
  if (
    row?.schema !== STATE_SCHEMA ||
    cursors.length === 0 ||
    cursors.some(k => typeof row[k] !== 'number')
  )
    throw new Error(`${path}: not a ${STATE_SCHEMA} document`)
  return Object.fromEntries(cursors.map(k => [k, row[k] as number]))
}

function feed(env: NodeJS.ProcessEnv, at: FeedInput, dryRun: boolean): AutoFeed {
  const { input } = at
  const statePath = drainerStatePath(env)
  const mtimeMs = statSync(input, { throwIfNoEntry: false })?.mtimeMs
  if (mtimeMs === undefined) return { kind: 'absent', ...at }
  const cursors = syncedCursors(statePath)
  const synced = cursors[CURSOR_KEY[at.cohort]]
  if (synced !== undefined && mtimeMs <= synced) return { kind: 'current', ...at, mtimeMs }
  const args = [CLUSTER_SCRIPT, '--input', input, '--json', ...(dryRun ? ['--dry-run'] : [])]
  const run = spawnSync(process.execPath, args, { env, encoding: 'utf8', maxBuffer: Infinity })
  const exit: ChildExit = run.error
    ? { kind: 'spawn_error', message: run.error.message }
    : closeExit(run.status, run.signal, '')
  const verdict = childVerdict(exit, 'proof-gt-cluster-to-backlog', code =>
    code === 0 ? run.stdout : null,
  )
  if (verdict.kind === 'inconclusive') {
    const why = run.stderr?.trim().split('\n').at(-1)
    return { kind: 'failed', ...at, detail: why ? `${verdict.detail}: ${why}` : verdict.detail }
  }
  const report = JSON.parse(verdict.value) as { added?: unknown }
  const added = typeof report.added === 'number' ? report.added : 0
  if (!dryRun)
    writeFileAtomic(
      statePath,
      `${JSON.stringify({ schema: STATE_SCHEMA, ...cursors, [CURSOR_KEY[at.cohort]]: mtimeMs }, null, 2)}\n`,
    )
  return { kind: 'fed', ...at, mtimeMs, added, dryRun }
}

/** One war-room tick's auto-feed; never throws (see the module header). */
export function autoFeedProofGt(env: NodeJS.ProcessEnv, opts: { dryRun: boolean }): AutoFeed {
  const { path: input, cohort } = proofGtFeedInput(env)
  try {
    return feed(env, { input, cohort }, opts.dryRun)
  } catch (err) {
    return {
      kind: 'failed',
      input,
      cohort,
      detail: err instanceof Error ? err.message : String(err),
    }
  }
}

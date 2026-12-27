/**
 * Merge-batch re-gate attribution + incremental selection (scripts/merge-batch.mjs land / settleFail).
 *
 * Every re-gate of an already-composed group logs ONE line (stderr, the merge-train log):
 *
 *   REGATE reason=<external_base_move|own_sibling|flaky_regate|ff_base_moved> from=<old base> to=<new base>
 *          moved=<n commits> mode=<incremental|full|fresh>[ tooling=<path>][ mover=<branch[+branch]> lane=<lane>]
 *
 * mover / lane (base-move reasons only): who moved main from..to. A merge-train ticket whose queue `landedSha` is a
 * first-parent commit of the moved range is the mover; lane `critical` (ticket priority critical) or `head` (any
 * other train landing); anything else (merge-stream, manual push) is mover=- lane=other.
 *
 * and carries the earlier gate runs' compose + gate wall into the final landing's LANDING_TIMING `regate` phase
 * (lib/merge-batch-landing-timing.mts), so `other` is real overhead only.
 *
 * mode (the re-gate's selection request, lib/merge-batch-shard-request.mts: a sharded re-gate carries it to every
 * shard's worker-gate env, a single-node one to its own; static checks + tsc always run as today with KOVO_GATE_BASE_REF = the new
 * real base, set by the gate itself):
 *   incremental  the ONLY change since the PASS is a base move (external push / ff CAS loss / the batch's own sibling
 *                landing, same group members):
 *                `KOVO_GATE_SELECT_BASE_REF=<old base>` makes worker-gate.sh's own scope planner select fast suites
 *                over <old base>...<new tip> = moved range ∪ group files (a planner `full` verdict runs full);
 *   full         that moved range touches merge-train / gate tooling or a package manifest/lockfile: KOVO_GATE_FULL=1;
 *   fresh        anything else (flaky re-run, a carried origin tip, a non-linear or unreadable
 *                moved range): the default gate, exactly as a first gate.
 */

import { entryPriority } from './merge-train-priority.mts'
import { DEFAULT_SHARD_REQUEST, type ShardRequest } from './merge-batch-shard-request.mts'

type RegateReason = 'external_base_move' | 'own_sibling' | 'flaky_regate' | 'ff_base_moved'
type RegateMode = 'incremental' | 'full' | 'fresh'

interface Regate {
  /** Compose + gate wall of every earlier gate run of this group (LANDING_TIMING `regate`). */
  readonly priorMs: number
  /** The re-gate's selection: `select_base` (incremental), `full`, or the default gate's own (fresh). */
  readonly request: ShardRequest
}

type Git = (args: readonly string[]) => { readonly ok: boolean; readonly out: string }
type MoverLane = 'critical' | 'head' | 'other'
/** A merge-train queue ticket (merge-train-queue-store.mts `readQueue().entries`), fields the attribution reads. */
interface Ticket {
  readonly branch: string
  readonly priority?: unknown
  readonly landedSha?: string | null
}

/** Base-move reasons whose re-gate may be incremental when the group members are unchanged. */
const BASE_MOVE_REASONS: ReadonlySet<RegateReason> = new Set([
  'external_base_move',
  'own_sibling',
  'ff_base_moved',
])
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/
/** The gate's own runner / scope planner / transport and the train: a moved range touching them re-gates full. */
const GATE_TOOLING_FILES: ReadonlySet<string> = new Set([
  'scripts/worker-gate.sh',
  'scripts/merge-batch.mjs',
  'scripts/pool-scheduler.mjs',
  'scripts/lib/pool-node-probe.mts',
  'scripts/lib/pool-node-select.mts',
  'scripts/lib/pool-remote-gate.mts',
  'scripts/lib/pool-remote-job.mts',
  'scripts/lib/pool-remote-script.mts',
  'scripts/lib/pool-remote-ship.mts',
  'scripts/test-tiers.ts',
])
const GATE_TOOLING_PREFIXES = [
  'scripts/merge-train',
  'scripts/lib/merge-batch-',
  'scripts/lib/merge-train-',
  'scripts/lib/merge-gate-',
  'scripts/lib/gate-',
  'scripts/lib/remote-sharded-gate',
  'scripts/lib/sharded-gate-',
  'scripts/lib/preflight-test-select',
  'scripts/lib/test-impact',
] as const
const DEPENDENCY_MANIFESTS: ReadonlySet<string> = new Set([
  'package.json',
  'package-lock.json',
  'npm-shrinkwrap.json',
])

/** First moved-range path that is merge-train / gate tooling or a package manifest / lockfile (null: none). */
function gateToolingPath(files: readonly string[]): string | null {
  const hit = (f: string) =>
    GATE_TOOLING_FILES.has(f) ||
    GATE_TOOLING_PREFIXES.some(p => f.startsWith(p)) ||
    DEPENDENCY_MANIFESTS.has(f.slice(f.lastIndexOf('/') + 1))
  return files.find(hit) ?? null
}

const short = (sha: string) => (sha ? sha.slice(0, 8) : '-')

/** The landing(s) that moved main `from`..`to` (null: the moved range is unreadable). */
function attributeMover(i: {
  readonly from: string
  readonly to: string
  readonly git: Git
  readonly tickets: readonly Ticket[]
}): { readonly mover: string; readonly lane: MoverLane } | null {
  const log = i.git(['rev-list', '--first-parent', `${i.from}..${i.to}`])
  if (!log.ok) return null
  const moved = new Set(log.out.split('\n').filter(Boolean))
  const landed = i.tickets.filter(t => typeof t.landedSha === 'string' && moved.has(t.landedSha))
  if (!landed.length) return { mover: '-', lane: 'other' }
  const lane = landed.some(t => entryPriority(t) === 'critical') ? 'critical' : 'head'
  return { mover: [...new Set(landed.map(t => t.branch))].join('+'), lane }
}

/** Decide + log one re-gate of a group whose last gate ran on `from` and now re-gates on `to`. */
export function planRegate(i: {
  readonly reason: RegateReason
  readonly from: string
  readonly to: string
  /** The re-gate composes exactly the passed group's members (no carried origin tip). */
  readonly sameGroup: boolean
  readonly priorMs: number
  readonly git: Git
  /** The merge-train queue tickets (mover attribution of a base move); throws are reported as mover=? lane=?. */
  readonly tickets: () => readonly Ticket[]
  readonly say: (m: string) => void
}): Regate {
  const count =
    i.from === i.to ? { ok: true, out: '0' } : i.git(['rev-list', '--count', `${i.from}..${i.to}`])
  const moved = count.ok ? count.out : '?'
  const pick = (): { mode: RegateMode; request: ShardRequest; tooling?: string } => {
    const fresh = { mode: 'fresh' as const, request: DEFAULT_SHARD_REQUEST }
    if (!BASE_MOVE_REASONS.has(i.reason) || !i.sameGroup || !SHA_RE.test(i.from) || !count.ok)
      return fresh
    if (!i.git(['merge-base', '--is-ancestor', i.from, i.to]).ok) return fresh // non-linear move: no union to trust
    const diff = i.git(['diff', '--name-only', '--no-renames', i.from, i.to])
    if (!diff.ok) return fresh
    const tooling = gateToolingPath(diff.out.split('\n').filter(Boolean))
    if (tooling) return { mode: 'full', request: { kind: 'full' }, tooling }
    return { mode: 'incremental', request: { kind: 'select_base', selectBaseRef: i.from } }
  }
  const p = pick()
  const line =
    `REGATE reason=${i.reason} from=${short(i.from)} to=${short(i.to)} moved=${moved} mode=${p.mode}` +
    (p.tooling ? ` tooling=${p.tooling}` : '') +
    (BASE_MOVE_REASONS.has(i.reason) ? moverField(i) : '')
  i.say(line)
  return { priorMs: i.priorMs, request: p.request }
}

function moverField(i: Parameters<typeof planRegate>[0]): string {
  try {
    const a = SHA_RE.test(i.from) ? attributeMover({ ...i, tickets: i.tickets() }) : null
    return a ? ` mover=${a.mover} lane=${a.lane}` : ' mover=? lane=?'
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    return ` mover=? lane=? attribution_error=${JSON.stringify(why)}` // telemetry only: the re-gate still runs
  }
}

/** Compose + gate (+ earlier re-gates) wall of a gated group's LANDING_TIMING record. */
export function gateRunMs(rec: Readonly<Record<string, number | undefined>>): number {
  return (rec.regate ?? 0) + (rec.compose ?? 0) + (rec.gate ?? 0)
}

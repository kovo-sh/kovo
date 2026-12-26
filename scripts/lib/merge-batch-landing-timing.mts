/**
 * Merge-train landing telemetry (MERGE-SPEED b): ONE `LANDING_TIMING` line per landing, so the ~60s of non-gate
 * overhead between a ticket's claim and its landing is attributable to named phases.
 *
 *   LANDING_TIMING group=<n> sha=<landed sha> total=<s> phases=<phase:s,...> detail=<phase:s,...> branches=<a,b>
 *
 * `phases` partition `total` (claim -> landed, wall seconds) with no overlap:
 *   claim       queue claim -> merge-batch start (a direct CLI run: 0; a head pass: the consumer start-up); a
 *               speculative / stacked critical pass: claim -> its speculative gate spawn (tip build, placement defer)
 *   pipeline_wait  speculative / critical pass: its speculative gate settled (any verdict) -> the batches ahead
 *               settled (head pass + critical lane); 0 otherwise
 *   lock        repo-wide merge lock wait
 *   preflight   red-lock check + preflight worktree merges + per-branch R3-05 review (pre-gate checks)
 *   compose     merge tip build of the landing group (merge-tree / commit-tree)
 *   gate        the landing group's gate call (cache lookup, placement, bundle/ship, run, timings harvest; a reused
 *               speculative verdict still running when its pass starts waits here)
 *   quarantine  FLAKY auto-quarantine commit onto the gated tip
 *   post_gate   wait for the landing-tip R3-05 review + merge-stream parity landing checks after the gate: both start
 *               beside the gate on its exact (base, tip), so this is ~0 unless they outlast the gate or the landing
 *               SHA differs (quarantine commit, reused speculative tip) and they re-run here
 *   publish     flocked fast-forward + stamp, push to origin, local follow, ticket settlement
 *   regate      compose + gate of every earlier gate run of the landed group re-gated before the final one (each logs
 *               a `REGATE reason=...` line; lib/merge-batch-regate.mts)
 *   other       whatever no named phase covers (MAIN_RED base re-run of a red gate, split / fan-out bookkeeping)
 *   spec_gate   speculative / critical pass: its speculative gate spawn -> settled (or -> the batches ahead settled,
 *               when it outlasts them); the batch's own pipelined gate run, overlapping the head pass
 *   startup     speculative / critical pass: the batches ahead settled -> its merge-batch start
 *   split_gate  compose + gate wall of this run's OTHER gate calls before this landing (the red batch gate, bisect
 *               halves, solo fan-out gates), net of `regate` and of this group's own phases
 *   sibling_land  quarantine + post_gate + publish wall of another group of this run landing first, net of the above
 * The first eleven (claim .. other) keep their names and order; later phases append after `other`.
 * `detail` breaks the overlapping parents down: preflight_review (inside preflight), gate_place (inside gate: call ->
 * first GATE_PLACEMENT header), kernel_review / landing_checks (their own run time, overlapping gate), ff / queue_write
 * / push (inside publish; push = publish - ff - queue_write).
 *
 * The line goes to stderr (the merge-train log) AND is appended to the landing group's gate log under
 * `<state>/merge-logs/` beside its `GATE_TIMING` line (a landing group with no gate log gets its own
 * `merge-batch-landing-*.log`), so both are harvested from the same files.
 *
 * Report CLI over those logs (newest first; per-phase p50 / p90 of LANDING_TIMING and GATE_TIMING; a landed gate
 * log's own `worker-gate: PASS (<n>s)` wall splits `gate` into gate_run and gate_ship = gate - gate_place - gate_run,
 * the bundle / ship / remote setup / harvest overhead around the gate run):
 *   node scripts/lib/merge-batch-landing-timing.mts [--dir <merge-logs dir>] [--last <n landings>] [--json]
 *   --dir defaults to `<gate state dir>/merge-logs`; no --last = every landing in the dir.
 */
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { mergeLogFileName } from './merge-log-clock.mts'

const PHASES = [
  'claim',
  'pipeline_wait',
  'lock',
  'preflight',
  'compose',
  'gate',
  'quarantine',
  'post_gate',
  'publish',
  'regate',
] as const
/** Appended after `other` (the first eleven fields keep their position for older log readers). */
const EXTRA = ['spec_gate', 'startup', 'split_gate', 'sibling_land'] as const
/** Own-group phases on the claim -> land path, as wall intervals (detail phases nest inside them). */
const GATE_WALL = new Set<string>(['compose', 'gate'])
const LAND_WALL = new Set<string>(['quarantine', 'post_gate', 'publish'])
const DETAIL = [
  'preflight_review',
  'gate_place',
  'kernel_review',
  'landing_checks',
  'ff',
  'queue_write',
  'push',
] as const
type Phase = (typeof PHASES)[number] | (typeof EXTRA)[number] | (typeof DETAIL)[number]
/** Per-group phase milliseconds (a gated group's compose/gate, then its landing's post-gate phases). */
type PhaseMs = Partial<Record<Phase, number>>

/**
 * How a landing's claim -> merge-batch start window splits (merge-train-speculative.mts). `head`: a direct CLI run or
 * a head pass (all `claim`). `speculative`: a pass whose batch gated speculatively beside the batches ahead of it
 * (null gate times: no speculative gate ran / it had not settled when they did).
 */
export type ClaimWindow =
  | { readonly kind: 'head' }
  | {
      readonly kind: 'speculative'
      readonly gateStartedAt: number | null
      readonly gateSettledAt: number | null
      readonly headSettledAt: number
    }

type Span = readonly [number, number]
/** Sorted, merged union of `spans` clipped to `[lo, hi]`. */
function union(spans: readonly Span[], lo: number, hi: number): Span[] {
  const clipped = spans
    .map(([a, b]): Span => [Math.max(a, lo), Math.min(b, hi)])
    .filter(([a, b]) => b > a)
    .sort((x, y) => x[0] - y[0])
  const out: [number, number][] = []
  for (const [a, b] of clipped) {
    const last = out[out.length - 1]
    if (last && a <= last[1]) last[1] = Math.max(last[1], b)
    else out.push([a, b])
  }
  return out
}
/** Measure of the union of `spans` minus the union of `minus` (both already merged). */
function measureMinus(spans: readonly Span[], minus: readonly Span[]): number {
  let ms = 0
  for (const [a, b] of spans) {
    let covered = 0
    for (const [c, d] of minus) covered += Math.max(0, Math.min(b, d) - Math.max(a, c))
    ms += b - a - covered
  }
  return ms
}

/** claim / spec_gate / pipeline_wait / startup partition of `[from, startedAt]` (monotone, clamped cut points). */
function splitClaim(w: ClaimWindow, from: number, startedAt: number): PhaseMs {
  if (w.kind === 'head') return { claim: startedAt - from }
  const cut = (t: number, floor: number) => Math.min(startedAt, Math.max(floor, t))
  const settled = cut(w.headSettledAt, from)
  const spawned = cut(w.gateStartedAt ?? w.headSettledAt, from)
  const gateEnd = cut(Math.min(w.gateSettledAt ?? w.headSettledAt, w.headSettledAt), spawned)
  const ahead = Math.max(settled, gateEnd)
  return {
    claim: spawned - from,
    spec_gate: gateEnd - spawned,
    pipeline_wait: ahead - gateEnd,
    startup: startedAt - ahead,
  }
}

const secs = (ms: number) => (Math.max(0, ms) / 1000).toFixed(1)
const fmt = (names: readonly string[], ms: PhaseMs | Record<string, number>) =>
  names.map(p => `${p}:${secs((ms as Record<string, number>)[p] ?? 0)}`).join(',')

export const LANDING_TIMING_TAG = 'LANDING_TIMING'

/**
 * Run-scoped landing clock for one merge-batch run. `claimedAt` (branch -> claim ms) comes from the merge-train
 * consumer; batch-wide phases (lock, preflight) are shared by every landing of the run.
 */
export function createLandingTiming(o: {
  readonly now: () => number
  readonly startedAt: number
  readonly claimedAt: Readonly<Record<string, number>>
  /** How the claim -> start window splits (merge-train-speculative); `{ kind: 'head' }` outside a speculative pass. */
  readonly claimWindow: ClaimWindow
  readonly logDir: string
  readonly say: (m: string) => void
}) {
  const shared: PhaseMs = {}
  /** Every timed group phase of this run as a wall interval (run-scoped; dropped with the run's timing). */
  const walls: { readonly rec: PhaseMs; readonly phase: Phase; readonly span: Span }[] = []
  const add = (rec: PhaseMs, phase: Phase, t: number) => {
    const end = o.now()
    rec[phase] = (rec[phase] ?? 0) + end - t
    if (rec !== shared) walls.push({ rec, phase, span: [t, end] })
  }
  /** split_gate / sibling_land of the landing of `rec` over `[lo, hi]`: other groups' wall not under its own. */
  const otherGroups = (rec: PhaseMs, lo: number, hi: number): PhaseMs => {
    const spans = (pick: (w: (typeof walls)[number]) => boolean) =>
      union(
        walls.filter(pick).map(w => w.span),
        lo,
        hi,
      )
    const own = spans(w => w.rec === rec && (GATE_WALL.has(w.phase) || LAND_WALL.has(w.phase)))
    const gates = spans(w => w.rec !== rec && GATE_WALL.has(w.phase))
    const lands = spans(w => w.rec !== rec && LAND_WALL.has(w.phase))
    const gateMs = measureMinus(gates, own)
    // `regate` already counts this group's earlier gate runs (other records of the same group): never twice.
    const splitGate = Math.max(0, gateMs - (rec.regate ?? 0))
    const landMs = measureMinus(lands, union([...own, ...gates], lo, hi))
    return { split_gate: splitGate, sibling_land: landMs }
  }
  return {
    /** Batch-wide phases (lock, preflight, preflight_review): part of every landing line of this run. */
    shared,
    /** Time the sync `fn` into `rec[phase]`. */
    time<T>(rec: PhaseMs, phase: Phase, fn: () => T): T {
      const t = o.now()
      try {
        return fn()
      } finally {
        add(rec, phase, t)
      }
    },
    /** Time the async `fn` into `rec[phase]`. */
    async timeAsync<T>(rec: PhaseMs, phase: Phase, fn: () => Promise<T>): Promise<T> {
      const t = o.now()
      try {
        return await fn()
      } finally {
        add(rec, phase, t)
      }
    },
    /** Emit the LANDING_TIMING line of one landing (stderr + its gate log, else its own merge-logs file). */
    landed(l: {
      readonly group: number
      readonly sha: string
      readonly branches: readonly string[]
      readonly phases: PhaseMs
      readonly logPath: string
    }) {
      const claims = l.branches.map(b => o.claimedAt[b]).filter(n => Number.isFinite(n))
      const from = claims.length ? Math.min(o.startedAt, ...claims) : o.startedAt
      const end = o.now()
      const total = end - from
      // The batch-wide phases (lock, preflight) run first: the group phases lie after them.
      const groupsFrom = o.startedAt + (shared.lock ?? 0) + (shared.preflight ?? 0)
      const all: PhaseMs = {
        ...shared,
        ...l.phases,
        pipeline_wait: 0,
        ...splitClaim(o.claimWindow, from, o.startedAt),
        ...otherGroups(l.phases, groupsFrom, end),
      }
      all.push = (all.publish ?? 0) - (all.ff ?? 0) - (all.queue_write ?? 0)
      const listed = [...PHASES, ...EXTRA].reduce((s, p) => s + (all[p] ?? 0), 0)
      const phaseMs = { ...all, other: total - listed }
      const line =
        `${LANDING_TIMING_TAG} group=${l.group} sha=${l.sha} total=${secs(total)} ` +
        `phases=${fmt([...PHASES, 'other', ...EXTRA], phaseMs)} detail=${fmt(DETAIL, all)} branches=${l.branches.join(',')}`
      o.say(line)
      mkdirSync(o.logDir, { recursive: true })
      const file =
        l.logPath ||
        join(o.logDir, mergeLogFileName(`merge-batch-landing-${l.sha.slice(0, 12)}`, o.now()))
      appendFileSync(file, `${line}\n`)
      return line
    },
  }
}

const LANDING_RE = /^LANDING_TIMING .*\bsha=(\S+) total=(\S+) phases=(\S+) detail=(\S+)/
const GATE_RE = /^GATE_TIMING phases=(\S+)/
const GATE_WALL_RE = /^worker-gate: (?:PASS|FAIL) \((\d+)s\)\s*$/gm

function parseKv(field: string, into: Record<string, number[]>) {
  for (const kv of field.split(',')) {
    const [k, v] = kv.split(':')
    const n = Number(v)
    if (k && v !== undefined && Number.isFinite(n)) (into[k] ??= []).push(n)
  }
}

/** The phases of `total` that are a gate run (the landing's own, its speculative one, or this run's others). */
const GATE_RUN_PHASES = ['gate', 'spec_gate', 'split_gate', 'regate'] as const
interface LandingOverhead {
  /** The landed sha: one landing is one sample, however many logs echo its line. */
  readonly sha: string
  /** Claim -> landed seconds outside every gate run. */
  readonly overheadSec: number
}

/** The non-gate seconds of every landing in a merge log's `text` (scripts/velocity-gate.mjs). */
export function landingOverheads(text: string): LandingOverhead[] {
  const out: LandingOverhead[] = []
  for (const line of text.split('\n')) {
    const m = LANDING_RE.exec(line)
    if (!m) continue
    const total = Number(m[2])
    const phases: Record<string, number[]> = {}
    parseKv(m[3], phases)
    const gateSec = GATE_RUN_PHASES.reduce((s, p) => s + (phases[p]?.[0] ?? 0), 0)
    if (Number.isFinite(total)) out.push({ sha: m[1], overheadSec: total - gateSec })
  }
  return out
}

function quantile(xs: readonly number[], q: number) {
  const s = [...xs].sort((a, b) => a - b)
  return Number(s[Math.min(s.length - 1, Math.floor(s.length * q))].toFixed(1))
}

/** Per-phase p50/p90 over the newest `last` landings (all when null) in `dir`, plus GATE_TIMING p50s of those logs. */
function report(dir: string, last: number | null) {
  const logs = existsSync(dir)
    ? readdirSync(dir)
        .filter(n => n.endsWith('.log'))
        .map(n => ({
          path: join(dir, n),
          // Landing-group logs (beside GATE_TIMING) first: the daemon's own stderr log echoes every
          // LANDING_TIMING line without GATE_TIMING, and once read first it starved the gate breakdown.
          batch: n.startsWith('merge-batch-') ? 1 : 0,
          mtime: statSync(join(dir, n)).mtimeMs,
        }))
        .sort((a, b) => b.batch - a.batch || b.mtime - a.mtime)
    : []
  const landing: Record<string, number[]> = {}
  const gate: Record<string, number[]> = {}
  let landings = 0
  let gates = 0
  const seen = new Set<string>()
  for (const { path } of logs) {
    if (last !== null && landings >= last) break
    const text = readFileSync(path, 'utf8')
    const lines = text.split('\n')
    // The slowest gate run (shard) in this log: the wall the landing's `gate` phase waited on.
    const walls = [...text.matchAll(GATE_WALL_RE)].map(w => Number(w[1]))
    let hit = false
    for (const line of lines) {
      const m = LANDING_RE.exec(line)
      if (!m || seen.has(m[1]) || (last !== null && landings >= last)) continue
      seen.add(m[1])
      hit = true
      landings += 1
      parseKv(`total:${m[2]},${m[3]},${m[4]}`, landing)
      if (!walls.length) continue
      const one: Record<string, number[]> = {}
      parseKv(`${m[3]},${m[4]}`, one)
      const run = Math.max(...walls)
      const ship = (one.gate?.[0] ?? 0) - (one.gate_place?.[0] ?? 0) - run
      parseKv(`gate_run:${run},gate_ship:${Math.max(0, ship)}`, landing)
    }
    // GATE_TIMING of the same landed groups only (a red gate's log never carries a LANDING_TIMING line).
    for (const line of hit ? lines : []) {
      const g = GATE_RE.exec(line)
      if (!g) continue
      gates += 1
      parseKv(g[1], gate)
    }
  }
  const stats = (per: Record<string, number[]>) =>
    Object.fromEntries(
      Object.entries(per).map(([k, xs]) => [k, { p50: quantile(xs, 0.5), p90: quantile(xs, 0.9) }]),
    )
  return { dir, landings, gateLogs: gates, landing: stats(landing), gate: stats(gate) }
}

function cli(argv: readonly string[]): number {
  const val = (flag: string) => {
    const i = argv.indexOf(flag)
    return i >= 0 ? argv[i + 1] : undefined
  }
  const lastRaw = val('--last')
  const last = lastRaw === undefined ? null : Number(lastRaw)
  if (last !== null && !(Number.isSafeInteger(last) && last > 0)) {
    process.stderr.write(
      `merge-batch-landing-timing: --last must be a positive integer (got '${lastRaw}')\n`,
    )
    return 2
  }
  const dir = resolve(val('--dir') ?? join(resolveKovoStatePath('gate'), 'merge-logs'))
  const r = report(dir, last)
  if (argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify(r)}\n`)
    return 0
  }
  const rows = (per: Record<string, { p50: number; p90: number }>) =>
    Object.entries(per).map(([k, v]) => `  ${k.padEnd(18)} p50=${v.p50}s p90=${v.p90}s`)
  process.stdout.write(
    [
      `LANDING_TIMING over ${r.landings} landing(s) in ${dir}:`,
      ...rows(r.landing),
      `GATE_TIMING over ${r.gateLogs} landed gate log(s):`,
      ...rows(r.gate),
      '',
    ].join('\n'),
  )
  return r.landings ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = cli(process.argv.slice(2))
}

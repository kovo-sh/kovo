/**
 * Golden Architecture drift scorecard (GOLDEN-ARCH-ENFORCE). The daily QA sweep (`@qa-bug-hunt-hygiene-ops`) runs it.
 *
 * Each tenet metric counts open debt (lower is better). It is read from an existing gate's `--json` report or its
 * baseline file. No gate logic is re-implemented here:
 *   mission        kernel-parity-pin test failures (TAP `# fail`) + check-kis-flips regressions
 *   bitter-lesson  check-bl-heuristic-ratchet regexHits+wordlistSets + semantic-regex-ratchet.json pins
 *   adts           check-adt-primitive-debt total + check-adt-boundary-bans baseline pins
 *   wire-proof     host-order-window-baseline.json + lossless-binding-*pending.json pins + evidence-firewall
 *                  violations and pending debt
 *   host-proves    check-layer-boundaries violations + forbidden edges + layer cycles
 *   one-path       check-unwired unwired exports + test-only exports
 *   pure-kernel    check-kernel-purity violations
 *   zero-contention  check-zero-contention-registries entries left in shrink-only hand-edited registries
 * Tenet 9 (agent-native, empirically proven DX) has no debt gate: blind tests on the target model are its proof, so it
 * is reviewed per diff (Opus G9) and never scored here, instead of carrying a permanently `unknown` row.
 * The scorecard also tracks open Opus P0 architectural breaches (`check-post-merge-review --list-open`) and prints
 * them as a footer. A rise there is not a tenet, so it never files a row.
 *
 * It appends one dated snapshot (UTC date) to `<kovo state dir, default ~/.config/kovo>/golden-arch-scorecard.json`,
 * replacing any snapshot already taken that day. It compares against the newest snapshot at least 7 days old, or the oldest earlier
 * snapshot before 7 days of history exist. Each tenet that rose gets one `coord-backlog add` row, deduped by
 * `--id/--ref golden-arch-<tenet>-<isoWeek>`. A sub-gate error marks its tenet `unknown` (stored as null). Unknown
 * is never 0 and never files. A source whose input does not exist (no `~/runs/org-bench/*-canary*` dir for
 * check-kis-flips) is `no-data`: the tenet scores its other sources and lists the no-data note; a tenet whose every
 * source is no-data is unknown. Open Opus P0 is the ledger's `openP0Count`; unparsable, errored or pending review
 * ranges are reported beside it as notes (the count is then a lower bound), never folded into it.
 * Exit 0 unless the snapshot file itself is corrupt (exit 2).
 *
 * Usage: node scripts/golden-arch-scorecard.mts [--json] [--dry-run] [--state <file>] [--root <repo>] [--now <iso>]
 */
import { spawn } from 'node:child_process'
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { latestCanaryRunsDir } from './lib/kis-canary-runs-dir.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'

const USAGE =
  'Usage: node scripts/golden-arch-scorecard.mts [--json] [--dry-run] [--state <file>] [--root <repo>] [--now <iso>]'
const DAY_MS = 86_400_000
const WEEK_DAYS = 7
/** Wall-clock bound per sub-gate run; a wedged gate becomes `unknown` instead of hanging the daily sweep. */
const GATE_TIMEOUT_MS = 10 * 60_000
const BOUNDARY_BANS_CHECKER = 'scripts/check-adt-boundary-bans.mts'
const BOUNDARY_BANS_START = '\n/* ADT boundary bans baseline\n'
const BOUNDARY_BANS_END = '\n*/\n'

const TENETS = [
  'mission',
  'bitter-lesson',
  'adts',
  'wire-proof',
  'host-proves',
  'one-path',
  'pure-kernel',
  'zero-contention',
] as const
type Tenet = (typeof TENETS)[number]
const P0 = 'opus-p0'
type MetricKey = Tenet | typeof P0
type Metrics = Record<MetricKey, number | null>
const METRIC_KEYS: readonly MetricKey[] = [...TENETS, P0]

class CorruptInputError extends Error {}

/** One gate invocation (`node <args>` in the repo root), shared by every source that reads its output. */
interface GateRun {
  readonly args: readonly string[]
  /** Exit codes that still carry a valid report (a failing ratchet reports and exits 1). */
  readonly okExits: readonly number[]
}
/** A source's reading: a debt count (with caveat notes), or no input to read at all. */
type Reading =
  | { readonly kind: 'count'; readonly n: number; readonly notes: readonly string[] }
  | { readonly kind: 'no-data'; readonly reason: string }
const count = (n: number, notes: readonly string[] = []): Reading => ({ kind: 'count', n, notes })
type Source =
  | {
      readonly kind: 'gate-json'
      readonly gate: GateRun
      readonly read: (report: unknown) => number | Reading
    }
  | {
      /** A gate reading one input dir; a missing input is `no-data`, not a gate error. */
      readonly kind: 'gate-json-input'
      readonly input: () => string | null
      readonly missing: string
      readonly gate: (input: string) => GateRun
      readonly read: (report: unknown) => number
    }
  | { readonly kind: 'gate-tap'; readonly gate: GateRun }
  | { readonly kind: 'baseline'; readonly file: string; readonly keys: readonly string[] }
  | { readonly kind: 'embedded-baseline'; readonly file: string }

const gate = (okExits: readonly number[], ...args: string[]): GateRun => ({ args, okExits })
const G = {
  parityPin: gate([0, 1], '--test', '--test-reporter=tap', 'tests/kernel-parity-pin.test.ts'),
  bl: gate([0, 1], 'scripts/check-bl-heuristic-ratchet.mts', '--json'),
  adtPrimitive: gate([0, 1], 'scripts/check-adt-primitive-debt.mts', '--json'),
  firewall: gate([0, 1], 'scripts/check-kernel-evidence-firewall.ts', '--json'),
  layers: gate([0, 1], 'scripts/check-layer-boundaries.ts', '--json'),
  unwired: gate([0, 1], 'scripts/check-unwired.ts', '--json'),
  purity: gate([0, 1], 'scripts/check-kernel-purity.ts', '--json'),
  zeroContention: gate([0, 1], 'scripts/check-zero-contention-registries.ts', '--json'),
  postMerge: gate([0], 'scripts/check-post-merge-review.mts', '--list-open', '--json'),
}

function at(value: unknown, path: string): unknown {
  let cur = value
  for (const key of path.split('.')) {
    if (typeof cur !== 'object' || cur === null || !(key in cur)) throw new Error(`missing ${path}`)
    cur = (cur as Record<string, unknown>)[key]
  }
  return cur
}
function num(value: unknown, path: string): number {
  const v = at(value, path)
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0)
    throw new Error(`${path} is not a count`)
  return v
}
function len(value: unknown, path: string): number {
  const v = at(value, path)
  if (!Array.isArray(v)) throw new Error(`${path} is not an array`)
  return v.length
}
/** Sum every numeric leaf of a per-file pin map (`{file: n}` or `{file: {rule: n}}`). */
function sumPins(value: unknown, path: string): number {
  const v = path === '' ? value : at(value, path)
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return v
  if (typeof v !== 'object' || v === null || Array.isArray(v))
    throw new Error(`${path} is not a pin map`)
  return Object.values(v).reduce<number>((acc, leaf) => acc + sumPins(leaf, ''), 0)
}
/** Sum of registry entry counts; an uncountable registry makes the metric unknown, never low. */
function registryEntries(reports: unknown): number {
  if (!Array.isArray(reports)) throw new Error('reports is not an array')
  return reports.reduce<number>((acc, rep: unknown) => {
    if (typeof rep === 'object' && rep !== null && 'count' in rep) return acc + num(rep, 'count')
    throw new Error(`registry ${JSON.stringify(rep)} has no count`)
  }, 0)
}
/** Gates that fail closed in-report (instead of throwing) make their counts meaningless: surface them as unknown. */
function noReportError(value: unknown, path: string): void {
  const v = at(value, path)
  if (v !== null) throw new Error(`gate failed closed: ${path}=${JSON.stringify(v)}`)
}

const SOURCES: Record<MetricKey, readonly Source[]> = {
  mission: [
    { kind: 'gate-tap', gate: G.parityPin },
    {
      kind: 'gate-json-input',
      input: () => latestCanaryRunsDir(),
      missing: 'no ~/runs/org-bench/*-canary* directory',
      gate: dir => gate([0, 1], 'scripts/check-kis-flips.mts', '--json', '--runs-dir', dir),
      read: r => num(r, 'totals.regressions'),
    },
  ],
  'bitter-lesson': [
    {
      kind: 'gate-json',
      gate: G.bl,
      read: r => num(r, 'current.regexHits') + num(r, 'current.wordlistSets'),
    },
    { kind: 'baseline', file: 'scripts/semantic-regex-ratchet.json', keys: ['files'] },
  ],
  adts: [
    { kind: 'gate-json', gate: G.adtPrimitive, read: r => num(r, 'current.total') },
    { kind: 'embedded-baseline', file: BOUNDARY_BANS_CHECKER },
  ],
  'wire-proof': [
    {
      kind: 'baseline',
      file: 'scripts/host-order-window-baseline.json',
      keys: ['sites', 'indexSites'],
    },
    { kind: 'baseline', file: 'scripts/lossless-binding-pending.json', keys: ['pending'] },
    {
      kind: 'baseline',
      file: 'scripts/lossless-binding-firewall-pending.json',
      keys: ['pending', 'sortedQueryPairs.pending'],
    },
    {
      kind: 'gate-json',
      gate: G.firewall,
      read: r => len(r, 'violations') + sumPins(r, 'pendingDebt'),
    },
  ],
  'host-proves': [
    {
      kind: 'gate-json',
      gate: G.layers,
      read: r => len(r, 'violations') + len(r, 'forbiddenEdges') + len(r, 'layerCycles'),
    },
  ],
  'one-path': [
    {
      kind: 'gate-json',
      gate: G.unwired,
      read: r => len(r, 'unwiredExports') + num(r, 'reachability.testOnly'),
    },
  ],
  'pure-kernel': [
    {
      kind: 'gate-json',
      gate: G.purity,
      read: r => (noReportError(r, 'error'), num(r, 'total')),
    },
  ],
  'zero-contention': [
    {
      kind: 'gate-json',
      gate: G.zeroContention,
      read: r => registryEntries(at(r, 'reports')),
    },
  ],
  [P0]: [
    {
      kind: 'gate-json',
      gate: G.postMerge,
      // --list-open exits 0 even when the ledger is not fully reviewed (scanLedger `ok`): unparsable lines, errored
      // (unreplayed) or pending ranges may hide P0s, so they are reported beside the open count as notes (the
      // count is then a lower bound), never folded into it and never blanking it.
      // With no ledger to read it exits 1, a gate error: the count is unknown, not 0.
      read: r => {
        const unreviewed = [
          [num(r, 'malformed'), 'unparsable post-merge ledger line(s)'],
          [len(r, 'reviewErrors'), 'errored post-merge review range(s)'],
          [len(r, 'pending'), 'pending post-merge review range(s)'],
        ] as const
        const notes = unreviewed.flatMap(([n, what]) =>
          n > 0 ? [`${n} ${what} (open count is a lower bound)`] : [],
        )
        return count(num(r, 'openP0Count'), notes)
      },
    },
  ],
}

/** Backlog lease for a rising tenet: the gate/baseline files that own its debt. */
const TENET_FILES: Record<Tenet, readonly string[]> = {
  mission: ['tests/kernel-parity-pin.test.ts', 'scripts/check-kis-flips.mts'],
  'bitter-lesson': [
    'scripts/check-bl-heuristic-ratchet.mts',
    'scripts/semantic-regex-ratchet.json',
  ],
  adts: [
    'scripts/check-strict-scope.ts',
    'scripts/check-adt-primitive-debt.mts',
    BOUNDARY_BANS_CHECKER,
  ],
  'wire-proof': [
    'scripts/host-order-window-baseline.json',
    'scripts/lossless-binding-pending.json',
    'scripts/lossless-binding-firewall-pending.json',
    'scripts/check-kernel-evidence-firewall.ts',
  ],
  'host-proves': ['scripts/check-layer-boundaries.ts'],
  'one-path': ['scripts/check-unwired.ts'],
  'pure-kernel': ['scripts/check-kernel-purity.ts'],
  'zero-contention': ['scripts/check-zero-contention-registries.ts'],
}

interface ProcResult {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}
function runNode(root: string, args: readonly string[], timeoutMs: number): Promise<ProcResult> {
  return new Promise(done => {
    const child = spawn(process.execPath, args, { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] })
    const out: Buffer[] = []
    const err: Buffer[] = []
    child.stdout.on('data', (b: Buffer) => out.push(b))
    child.stderr.on('data', (b: Buffer) => err.push(b))
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
    const finish = (status: number | null, extra = ''): void => {
      clearTimeout(timer)
      done({
        status,
        stdout: Buffer.concat(out).toString(),
        stderr: Buffer.concat(err).toString() + extra,
      })
    }
    child.on('error', e => finish(null, e.message))
    child.on('close', code => finish(code))
  })
}

const lastLine = (text: string): string => text.trim().split('\n').at(-1) ?? ''

function readGate<T>(run: GateRun, res: ProcResult, parse: (stdout: string) => T): T {
  if (res.status === null || !run.okExits.includes(res.status))
    throw new Error(
      `exit ${res.status ?? 'signal'}: ${lastLine(res.stderr) || lastLine(res.stdout)}`,
    )
  return parse(res.stdout)
}

function tapFailures(stdout: string): number {
  const m = /^# fail (\d+)$/m.exec(stdout)
  if (!m) throw new Error('no TAP `# fail` summary')
  return Number(m[1])
}

function readJsonFile(root: string, file: string): unknown {
  return JSON.parse(readFileSync(join(root, file), 'utf8'))
}

function embeddedBaselinePins(root: string, file: string): number {
  const source = readFileSync(join(root, file), 'utf8')
  const offset = source.lastIndexOf(BOUNDARY_BANS_START)
  if (offset === -1 || !source.endsWith(BOUNDARY_BANS_END))
    throw new Error('baseline block missing')
  const block = source.slice(offset + BOUNDARY_BANS_START.length, -BOUNDARY_BANS_END.length)
  return sumPins(JSON.parse(block), 'files')
}

interface MetricResult {
  readonly value: number | null
  readonly errors: readonly string[]
  readonly notes: readonly string[]
}

async function collect(root: string, timeoutMs: number): Promise<Record<MetricKey, MetricResult>> {
  const runs = new Map<GateRun, Promise<ProcResult>>()
  const runOnce = (run: GateRun): Promise<ProcResult> => {
    let p = runs.get(run)
    if (!p) runs.set(run, (p = runNode(root, run.args, timeoutMs)))
    return p
  }
  const asReading = (v: number | Reading): Reading => (typeof v === 'number' ? count(v) : v)
  const evaluate = async (s: Source): Promise<Reading> => {
    switch (s.kind) {
      case 'gate-json':
        return readGate(s.gate, await runOnce(s.gate), out => asReading(s.read(JSON.parse(out))))
      case 'gate-json-input': {
        const input = s.input()
        if (input === null) return { kind: 'no-data', reason: s.missing }
        const run = s.gate(input)
        return count(readGate(run, await runOnce(run), out => s.read(JSON.parse(out))))
      }
      case 'gate-tap':
        return count(readGate(s.gate, await runOnce(s.gate), tapFailures))
      case 'baseline': {
        const json = readJsonFile(root, s.file)
        return count(s.keys.reduce((acc, key) => acc + sumPins(json, key), 0))
      }
      case 'embedded-baseline':
        return count(embeddedBaselinePins(root, s.file))
      default:
        return assertNever(s)
    }
  }
  const label = (s: Source): string => {
    switch (s.kind) {
      case 'gate-json':
      case 'gate-tap':
        return s.gate.args.join(' ')
      case 'gate-json-input':
        return s.gate('<dir>').args[0]!
      case 'baseline':
      case 'embedded-baseline':
        return s.file
      default:
        return assertNever(s)
    }
  }
  const entries = await Promise.all(
    METRIC_KEYS.map(async (key): Promise<[MetricKey, MetricResult]> => {
      const settled = await Promise.allSettled(SOURCES[key].map(evaluate))
      const errors: string[] = []
      const notes: string[] = []
      const counts: number[] = []
      settled.forEach((r, i) => {
        const where = label(SOURCES[key][i]!)
        if (r.status === 'rejected') {
          errors.push(
            `${where}: ${r.reason instanceof Error ? r.reason.message : String(r.reason)}`,
          )
          return
        }
        const reading = r.value
        switch (reading.kind) {
          case 'count':
            counts.push(reading.n)
            notes.push(...reading.notes.map(n => `${where}: ${n}`))
            return
          case 'no-data':
            notes.push(`${where}: no-data (${reading.reason})`)
            return
          default:
            return assertNever(reading)
        }
      })
      // Unknown on any gate error, or when no source had data at all; never 0.
      const value = errors.length || counts.length === 0 ? null : counts.reduce((a, b) => a + b, 0)
      return [key, { value, errors, notes }]
    }),
  )
  const out = {} as Record<MetricKey, MetricResult>
  for (const [key, result] of entries) out[key] = result
  return out
}

function assertNever(x: never): never {
  throw new Error(`unhandled variant ${JSON.stringify(x)}`)
}

interface Snapshot {
  readonly date: string
  readonly takenAt: string
  readonly metrics: Metrics
}
interface StateFile {
  readonly version: 1
  readonly snapshots: readonly Snapshot[]
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/

function loadState(path: string): StateFile {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return { version: 1, snapshots: [] }
    throw e
  }
  const corrupt = (why: string): never => {
    throw new CorruptInputError(`${path}: ${why}`)
  }
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (e) {
    return corrupt(`invalid JSON (${e instanceof Error ? e.message : String(e)})`)
  }
  if (typeof raw !== 'object' || raw === null || (raw as { version?: unknown }).version !== 1)
    return corrupt('expected {version: 1, snapshots: []}')
  const list = (raw as { snapshots?: unknown }).snapshots
  if (!Array.isArray(list)) return corrupt('snapshots is not an array')
  const snapshots = list.map((s: unknown, i): Snapshot => {
    const o = (typeof s === 'object' && s !== null ? s : {}) as Record<string, unknown>
    const m = (typeof o.metrics === 'object' && o.metrics !== null ? o.metrics : null) as Record<
      string,
      unknown
    > | null
    if (typeof o.date !== 'string' || !DATE_RE.test(o.date) || typeof o.takenAt !== 'string' || !m)
      return corrupt(`snapshots[${i}] needs date, takenAt and metrics`)
    const metrics = Object.fromEntries(
      METRIC_KEYS.map(k => {
        // A metric added after a snapshot was taken is absent there: unknown (null), never 0 or corrupt.
        const v = m[k] ?? null
        if (v !== null && (typeof v !== 'number' || !Number.isFinite(v)))
          return corrupt(`snapshots[${i}].metrics.${k} must be a number or null`)
        return [k, v]
      }),
    ) as Metrics
    return { date: o.date, takenAt: o.takenAt, metrics }
  })
  return { version: 1, snapshots }
}

function saveState(path: string, state: StateFile): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`)
  renameSync(tmp, path)
}

/** The newest snapshot at least 7 days older than `today`, else the oldest earlier snapshot, else null. */
function pickReference(snapshots: readonly Snapshot[], today: string): Snapshot | null {
  const prior = snapshots.filter(s => s.date < today).sort((a, b) => a.date.localeCompare(b.date))
  const cutoff = new Date(Date.parse(`${today}T00:00:00Z`) - WEEK_DAYS * DAY_MS)
    .toISOString()
    .slice(0, 10)
  return prior.filter(s => s.date <= cutoff).at(-1) ?? prior[0] ?? null
}

function isoWeek(date: string): string {
  const d = new Date(`${date}T00:00:00Z`)
  const day = d.getUTCDay() || 7
  d.setUTCDate(d.getUTCDate() + 4 - day)
  const yearStart = Date.UTC(d.getUTCFullYear(), 0, 1)
  const week = Math.ceil(((d.getTime() - yearStart) / DAY_MS + 1) / 7)
  return `${d.getUTCFullYear()}-W${String(week).padStart(2, '0')}`
}

type Trend = '▲' | '▼' | '=' | '?'
interface Row {
  readonly metric: MetricKey
  readonly now: number | null
  readonly weekAgo: number | null
  readonly delta: number | null
  readonly trend: Trend
  readonly errors: readonly string[]
  readonly notes: readonly string[]
}
function row(metric: MetricKey, result: MetricResult, ref: Snapshot | null): Row {
  const now = result.value
  const weekAgo = ref?.metrics[metric] ?? null
  const delta = now !== null && weekAgo !== null ? now - weekAgo : null
  const trend: Trend = delta === null ? '?' : delta > 0 ? '▲' : delta < 0 ? '▼' : '='
  return { metric, now, weekAgo, delta, trend, errors: result.errors, notes: result.notes }
}

interface Filing {
  readonly tenet: Tenet
  readonly id: string
  readonly status: 'filed' | 'dry-run' | 'error'
  readonly detail: string
}
async function file(
  root: string,
  r: Row,
  tenet: Tenet,
  today: string,
  ref: Snapshot,
  dryRun: boolean,
): Promise<Filing> {
  const id = `golden-arch-${tenet}-${isoWeek(today)}`
  const summary = `Golden-arch tenet ${tenet} debt rose ${r.weekAgo} -> ${r.now} since ${ref.date} (golden-arch-scorecard)`
  const args = [
    ...[
      'scripts/coord-backlog.mts',
      'add',
      '--source',
      'qa-bug-hunt-hygiene-ops',
      '--track',
      'systemic',
    ],
    ...['--priority', 'p2', '--urgency', 'pull', '--id', id, '--ref', id],
    ...['--files', TENET_FILES[tenet].join(','), '--summary', summary],
  ]
  if (dryRun) return { tenet, id, status: 'dry-run', detail: `node ${args.join(' ')}` }
  const res = await runNode(root, args, GATE_TIMEOUT_MS)
  return res.status === 0
    ? { tenet, id, status: 'filed', detail: lastLine(res.stdout) }
    : {
        tenet,
        id,
        status: 'error',
        detail: `exit ${res.status ?? 'signal'}: ${lastLine(res.stderr)}`,
      }
}

const cell = (v: number | null): string => (v === null ? 'unknown' : String(v))
const signed = (v: number | null): string => (v === null ? '-' : v > 0 ? `+${v}` : String(v))

function render(
  today: string,
  ref: Snapshot | null,
  rows: readonly Row[],
  filings: readonly Filing[],
): string {
  const head = ['tenet', 'now', 'week-ago', 'delta', '']
  const body = rows
    .filter(r => r.metric !== P0)
    .map(r => [r.metric, cell(r.now), ref ? cell(r.weekAgo) : '-', signed(r.delta), r.trend])
  const widths = head.map((h, i) => Math.max(h.length, ...body.map(b => b[i]!.length)))
  const fmt = (cols: readonly string[]): string =>
    cols
      .map((c, i) => (i === 0 ? c.padEnd(widths[i]!) : c.padStart(widths[i]!)))
      .join('  ')
      .trimEnd()
  const p0 = rows.find(r => r.metric === P0)!
  const lines = [
    `golden-arch scorecard ${today} (vs ${ref ? ref.date : 'no earlier snapshot'})`,
    fmt(head),
    ...body.map(fmt),
    `open Opus P0: ${cell(p0.now)} (week-ago ${ref ? cell(p0.weekAgo) : '-'}, delta ${signed(p0.delta)}) ${p0.trend}`,
    ...rows.flatMap(r => r.errors.map(e => `unknown ${r.metric}: ${e}`)),
    ...rows.flatMap(r => r.notes.map(n => `note ${r.metric}: ${n}`)),
    ...filings.map(f => `${f.status} ${f.id}: ${f.detail}`),
  ]
  return `${lines.join('\n')}\n`
}

async function main(argv: readonly string[]): Promise<number> {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      json: { type: 'boolean' },
      'dry-run': { type: 'boolean' },
      state: { type: 'string' },
      root: { type: 'string' },
      now: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const root = resolve(values.root ?? join(import.meta.dirname, '..'))
  const statePath = resolve(
    values.state ?? join(resolveKovoStateDir(), 'golden-arch-scorecard.json'),
  )
  const nowMs = values.now === undefined ? Date.now() : Date.parse(values.now)
  if (!Number.isFinite(nowMs)) throw new CorruptInputError(`--now ${values.now} is not a date`)
  const takenAt = new Date(nowMs).toISOString()
  const today = takenAt.slice(0, 10)

  const state = loadState(statePath)
  const results = await collect(root, GATE_TIMEOUT_MS)
  const metrics = Object.fromEntries(METRIC_KEYS.map(k => [k, results[k].value])) as Metrics
  const ref = pickReference(state.snapshots, today)
  const snapshots = [
    ...state.snapshots.filter(s => s.date !== today),
    { date: today, takenAt, metrics },
  ]
  saveState(statePath, {
    version: 1,
    snapshots: snapshots.sort((a, b) => a.date.localeCompare(b.date)),
  })

  const rows = METRIC_KEYS.map(k => row(k, results[k], ref))
  const dryRun = values['dry-run'] === true
  const filings = ref
    ? await Promise.all(
        TENETS.flatMap(t => {
          const r = rows.find(x => x.metric === t)!
          return r.trend === '▲' ? [file(root, r, t, today, ref, dryRun)] : []
        }),
      )
    : []
  if (values.json) {
    const out = { date: today, takenAt, reference: ref?.date ?? null, statePath, rows, filings }
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`)
  } else {
    process.stdout.write(render(today, ref, rows, filings))
  }
  return 0
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (e: unknown) => {
      const corrupt = e instanceof CorruptInputError
      process.stderr.write(`golden-arch-scorecard: ${e instanceof Error ? e.message : String(e)}\n`)
      if (!corrupt) process.stderr.write(`${USAGE}\n`)
      process.exitCode = 2
    },
  )
}

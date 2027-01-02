#!/usr/bin/env node
/**
 * sync-fleet-velocity (NEXT-OPPORTUNITIES: d, `$0`, deterministic): renders the live fleet velocity & spend dashboard
 * `~/runs/fleet-velocity.md` (atomic tmp + rename, mode 0600) from blind-safe local telemetry. Register it as a
 * `main-landing-hooks.json` subscriber (and run it after each recall-flywheel state write) to keep it auto-refreshed.
 *
 * Inputs (each section degrades on its own: absent -> "not yet measured", present but malformed -> "unreadable"):
 *   - the bus log (`defaultMainLandingLogPath()`, the merge-train queue dir merge-batch writes) via the bus's own
 *     closed-schema reader (scripts/lib/main-landing-bus.mts):
 *     24h landing count, P0 vs non-P0, kernel vs host; malformed log lines are counted, never hidden.
 *   - `<state>/recall-flywheel-state.json`: `{ dailySpendUsd?: { "<YYYY-MM-DD>": usd }, lastCanary10?: { sha, at, exact?, expected?,
 *     decoyFp? }, lastRescore?: { at, apps } }`. Spend is compared to the operator's $100/day cap.
 *   - `<state>/recall-funnel-latest.json` via the detector's own decoder (scripts/recall-cliff-detector.mts): real-world
 *     recall and the Top 3 Recall Cliffs (lattice codes / stage keys only). A truncated death map reads unreadable.
 *   - `~/runs/fleet-saturation/last.md` (scripts/fleet-saturation-check.mts --report-file): quoted verbatim.
 * `<state>` is `resolveKovoStateDir()` (`$KOVO_STATE_DIR`, default `$HOME/.config/kovo`).
 *
 * Blindness: only counts, percentages, git SHAs, timestamps and registered reject-lattice codes are emitted. Landing
 * stream names are never printed (a stream may name a target), and no corpus manifest is read.
 * No child process is spawned. Exit: 0 written, 1 write failure, 2 usage.
 */
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { writeFileAtomic } from '../src/server/core/scratch/shared-plane-files.ts'
import {
  defaultMainLandingLogPath,
  readMainLandingEventsSince,
  type MainLandingEvent,
} from './lib/main-landing-bus.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { RECALL_FUNNEL_SNAPSHOT, readRecallFunnelSnapshot } from './recall-cliff-detector.mts'

/** Operator budget: the recall flywheel's daily LLM spend cap. */
const DAILY_SPEND_CAP_USD = 100
/** Physical read ceilings: a larger file renders as unreadable (never partially parsed). */
const FLYWHEEL_STATE_BYTES = 1024 * 1024
const FLEET_REPORT_BYTES = 256 * 1024
const WINDOW_MS = 24 * 60 * 60 * 1000
const FLYWHEEL_STATE = 'recall-flywheel-state.json'
const NOT_MEASURED = 'not yet measured'
const SHA_RE = /^[0-9a-f]{7,64}$/
const UTC_DATE_RE = /^\d{4}-\d{2}-\d{2}$/
const USAGE =
  'usage: node scripts/sync-fleet-velocity.mts [--out <path>] [--json]\n' +
  '  --out   dashboard path (default ~/runs/fleet-velocity.md); written atomically, mode 0600\n' +
  '  --json  also print the rendered model as JSON on stdout\n'

/** One dashboard section: never measured, present but undecodable (reason is ours, never file text), or measured. */
type Section<T> =
  | { readonly kind: 'not_measured' }
  | { readonly kind: 'unreadable'; readonly reason: string }
  | { readonly kind: 'measured'; readonly value: T }

const notMeasured = { kind: 'not_measured' } as const
const unreadable = (reason: string) => ({ kind: 'unreadable', reason }) as const
const measured = <T,>(value: T) => ({ kind: 'measured', value }) as const

class DecodeError extends Error {}
const bad = (msg: string): never => {
  throw new DecodeError(msg)
}
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const count = (v: unknown, k: string): number =>
  typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : bad(`${k} must be a count`)
const usd = (v: unknown, k: string): number =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : bad(`${k} must be a USD amount`)
const iso = (v: unknown, k: string): string =>
  typeof v === 'string' && !Number.isNaN(Date.parse(v))
    ? new Date(v).toISOString()
    : bad(`${k} must be an ISO timestamp`)
const gitSha = (v: unknown, k: string): string =>
  typeof v === 'string' && SHA_RE.test(v) ? v : bad(`${k} must be a hex git sha`)
const optionalCount = (v: unknown, k: string): number | null =>
  v === undefined ? null : count(v, k)

interface LandingRow {
  readonly sha: string
  readonly mergedAt: string
  readonly touchesKernel: boolean
  readonly files: number
}
interface Landings {
  readonly total: number
  readonly p0: number
  readonly nonP0: number
  readonly kernel: number
  readonly host: number
  readonly malformedLines: number
  readonly recentP0: readonly LandingRow[]
}
interface Spend {
  readonly utcDate: string
  readonly usd: number
  readonly capUsd: number
}
interface Canary10 {
  readonly sha: string
  readonly at: string
  readonly exact: number | null
  readonly expected: number | null
  readonly decoyFp: number | null
}
interface Rescore {
  readonly at: string
  readonly apps: number
}
interface Flywheel {
  readonly spend: Section<Spend>
  readonly canary10: Section<Canary10>
  readonly rescore: Section<Rescore>
}
interface Cliff {
  readonly mode: string
  readonly stage: string
  readonly bugsLost: number
  readonly share: number
}
interface Funnel {
  readonly generatedAt: string
  readonly confirmed: number
  readonly totalBugs: number
  readonly cliffs: readonly Cliff[]
}
interface Fleet {
  readonly asOf: string
  readonly summary: string
}
interface Model {
  readonly generatedAt: string
  readonly landings: Section<Landings>
  readonly flywheel: Section<Flywheel>
  readonly funnel: Section<Funnel>
  readonly fleet: Section<Fleet>
}

function readLandings(path: string, nowMs: number): Section<Landings> {
  if (!existsSync(path)) return notMeasured
  const tail = readMainLandingEventsSince(undefined, path)
  const recent = tail.events.filter(e => nowMs - Date.parse(e.mergedAt) <= WINDOW_MS)
  const p0 = recent.filter(e => e.priority === 'p0')
  const kernel = recent.filter(e => e.touchesKernel).length
  const row = (e: MainLandingEvent): LandingRow => ({
    sha: e.sha,
    mergedAt: new Date(e.mergedAt).toISOString(),
    touchesKernel: e.touchesKernel,
    files: e.changedFiles.length,
  })
  return measured({
    total: recent.length,
    p0: p0.length,
    nonP0: recent.length - p0.length,
    kernel,
    host: recent.length - kernel,
    malformedLines: tail.malformedLines.length,
    recentP0: p0.map(row).sort((a, b) => b.mergedAt.localeCompare(a.mergedAt)),
  })
}

/** Size-bounded text read: `null` when absent; throws DecodeError past the physical ceiling. */
function readBoundedText(path: string, maxBytes: number): string | null {
  if (!existsSync(path)) return null
  const st = statSync(path)
  if (!st.isFile()) bad('not a regular file')
  if (st.size > maxBytes) bad(`exceeds ${maxBytes} bytes (truncated read refused)`)
  return readFileSync(path, 'utf8')
}

/** Each sub-section decodes on its own, so one malformed block never hides its siblings. */
function subSection<T>(raw: unknown, decode: (o: Record<string, unknown>) => T): Section<T> {
  if (raw === undefined) return notMeasured
  try {
    return measured(decode(isRecord(raw) ? raw : bad('must be an object')))
  } catch (err) {
    if (err instanceof DecodeError) return unreadable(err.message)
    throw err
  }
}

/** Today's spend out of the amounts by UTC day, else the last recorded day (shown as such); no day at all: not measured. */
function readSpend(raw: unknown, today: string): Section<Spend> {
  const section = subSection(raw, o => {
    const days = Object.entries(o).map(([utcDate, amount]) => ({
      utcDate: UTC_DATE_RE.test(utcDate) ? utcDate : bad('dailySpendUsd keys must be YYYY-MM-DD'),
      usd: usd(amount, 'dailySpendUsd amount'),
      capUsd: DAILY_SPEND_CAP_USD,
    }))
    days.sort((a, b) => a.utcDate.localeCompare(b.utcDate))
    return days.find(d => d.utcDate === today) ?? days.at(-1) ?? null
  })
  if (section.kind !== 'measured') return section
  return section.value === null ? notMeasured : measured(section.value)
}

function readFlywheel(path: string, today: string): Section<Flywheel> {
  let root: unknown
  try {
    const text = readBoundedText(path, FLYWHEEL_STATE_BYTES)
    if (text === null) return notMeasured
    root = JSON.parse(text)
  } catch (err) {
    if (err instanceof DecodeError) return unreadable(err.message)
    if (err instanceof SyntaxError) return unreadable('not valid JSON')
    throw err
  }
  if (!isRecord(root)) return unreadable('root must be an object')
  return measured({
    spend: readSpend(root.dailySpendUsd, today),
    canary10: subSection(root.lastCanary10, o => ({
      sha: gitSha(o.sha, 'lastCanary10.sha'),
      at: iso(o.at, 'lastCanary10.at'),
      exact: optionalCount(o.exact, 'lastCanary10.exact'),
      expected: optionalCount(o.expected, 'lastCanary10.expected'),
      decoyFp: optionalCount(o.decoyFp, 'lastCanary10.decoyFp'),
    })),
    rescore: subSection(root.lastRescore, o => ({
      at: iso(o.at, 'lastRescore.at'),
      apps: count(o.apps, 'lastRescore.apps'),
    })),
  })
}

function readFunnel(path: string): Section<Funnel> {
  const read = readRecallFunnelSnapshot(path)
  switch (read.kind) {
    case 'absent':
      return notMeasured
    case 'invalid':
      return unreadable(read.reason)
    case 'ok': {
      const s = read.snapshot
      if (s.inputTruncated) return unreadable('death-map discovery truncated')
      return measured({
        generatedAt: s.generatedAt,
        confirmed: s.totalBugs - s.missedBugs,
        totalBugs: s.totalBugs,
        cliffs: s.cliffs.map(c => ({
          mode: c.mode,
          stage: c.stage,
          bugsLost: c.bugsLost,
          share: c.share,
        })),
      })
    }
    default:
      return assertNever(read)
  }
}

function readFleet(path: string): Section<Fleet> {
  try {
    const text = readBoundedText(path, FLEET_REPORT_BYTES)
    if (text === null) return notMeasured
    if (!text.trim()) return unreadable('empty report')
    return measured({ asOf: statSync(path).mtime.toISOString(), summary: text.trim() })
  } catch (err) {
    if (err instanceof DecodeError) return unreadable(err.message)
    throw err
  }
}

function assertNever(x: never): never {
  throw new Error(`unexpected variant ${JSON.stringify(x)}`)
}

const pct = (n: number, d: number) => (d > 0 ? `${((100 * n) / d).toFixed(1)}%` : '—')
const money = (n: number) => `$${n.toFixed(2)}`
const cell = (s: string) => s.replace(/[|\r\n]/g, ' ')

/** Renders a section's measured value, or the shared placeholder / unreadable note. */
function show<T>(s: Section<T>, fmt: (v: T) => string): string {
  switch (s.kind) {
    case 'not_measured':
      return `_${NOT_MEASURED}_`
    case 'unreadable':
      return `_unreadable: ${cell(s.reason)}_`
    case 'measured':
      return fmt(s.value)
    default:
      return assertNever(s)
  }
}

/** A flywheel sub-section, where the whole state file may itself be missing or unreadable. */
function fly<T>(m: Model, pick: (f: Flywheel) => Section<T>, fmt: (v: T) => string): string {
  return show(m.flywheel, f => show(pick(f), fmt))
}

function spendText(s: Spend, today: string): string {
  if (s.utcDate !== today) return `_${NOT_MEASURED} today (last record ${s.utcDate})_`
  return `${money(s.usd)} / ${money(s.capUsd)} (${pct(s.usd, s.capUsd)})`
}

function cleanTwinBadge(c: Canary10): string {
  if (c.decoyFp === null) return `_${NOT_MEASURED}_`
  return c.decoyFp === 0 ? '✅ 0.0% (0 FP)' : `❌ ${c.decoyFp} FP (gate requires 0)`
}

function spendBar(s: Spend): string[] {
  const filled = Math.min(10, Math.round((10 * s.usd) / s.capUsd))
  const left = s.capUsd - s.usd
  return [
    `- \`[${'█'.repeat(filled)}${'░'.repeat(10 - filled)}]\` ${money(s.usd)} of ${money(s.capUsd)} ` +
      `(${pct(s.usd, s.capUsd)}) on ${s.utcDate}`,
    left >= 0 ? `- Remaining today: ${money(left)}` : `- **Over cap by ${money(-left)}**`,
  ]
}

function renderMarkdown(m: Model): string {
  const today = m.generatedAt.slice(0, 10)
  const landings = m.landings
  const kpis: [string, string, string][] = [
    [
      'Landings (last 24h)',
      show(landings, l => `${l.total} (${l.p0} P0 · ${l.nonP0} non-P0)`),
      '`main-landings.jsonl`',
    ],
    [
      'Kernel vs host landings (24h)',
      show(landings, l => `${l.kernel} kernel · ${l.host} host`),
      '`main-landings.jsonl`',
    ],
    [
      'Real-world recall',
      show(
        m.funnel,
        f => `${pct(f.confirmed, f.totalBugs)} (${f.confirmed}/${f.totalBugs} confirmed)`,
      ),
      '`recall-funnel-latest.json`',
    ],
    [
      'Canary-10 recall',
      fly(
        m,
        f => f.canary10,
        c =>
          c.exact === null || c.expected === null
            ? `_${NOT_MEASURED}_`
            : `${pct(c.exact, c.expected)} (${c.exact}/${c.expected} exact)`,
      ),
      '`recall-flywheel-state.json`',
    ],
    [
      'Clean-twin FP (strict 0.0%)',
      fly(m, f => f.canary10, cleanTwinBadge),
      '`recall-flywheel-state.json`',
    ],
    [
      `Spend today (UTC) vs ${money(DAILY_SPEND_CAP_USD)}/day`,
      fly(
        m,
        f => f.spend,
        s => spendText(s, today),
      ),
      '`recall-flywheel-state.json`',
    ],
    [
      'Last Canary-10',
      fly(
        m,
        f => f.canary10,
        c => `\`${c.sha.slice(0, 12)}\` at ${c.at}`,
      ),
      '`recall-flywheel-state.json`',
    ],
    [
      'Last 42-app rescore',
      fly(
        m,
        f => f.rescore,
        r => `${r.at} (${r.apps} apps)`,
      ),
      '`recall-flywheel-state.json`',
    ],
    [
      'Fleet saturation report',
      show(m.fleet, f => `as of ${f.asOf}`),
      '`fleet-saturation/last.md`',
    ],
  ]
  const p0Rows = show(landings, l =>
    l.recentP0.length
      ? [
          '| Merged at (UTC) | SHA | Plane | Files |',
          '| :--- | :--- | :--- | ---: |',
          ...l.recentP0.map(
            r =>
              `| ${r.mergedAt} | \`${r.sha.slice(0, 12)}\` | ${r.touchesKernel ? 'kernel' : 'host'} | ${r.files} |`,
          ),
        ].join('\n')
      : '_No P0 landings in the last 24h._',
  )
  const malformed =
    landings.kind === 'measured' && landings.value.malformedLines > 0
      ? [
          `- **${landings.value.malformedLines} malformed landing log line(s) skipped** (closed-schema reader).`,
        ]
      : []
  const cliffs = show(m.funnel, f =>
    f.cliffs.length
      ? f.cliffs
          .map(
            (c, i) =>
              `${i + 1}. \`${c.mode}\` (\`${c.stage}\`): ${c.bugsLost} bug(s) lost, ${pct(c.share, 1)} of missed`,
          )
          .join('\n')
      : '_No recall cliffs (no missed bugs on rankable cells)._',
  )
  const spend =
    m.flywheel.kind === 'measured' &&
    m.flywheel.value.spend.kind === 'measured' &&
    m.flywheel.value.spend.value.utcDate === today
      ? spendBar(m.flywheel.value.spend.value)
      : [
          `- ${fly(
            m,
            f => f.spend,
            s => spendText(s, today),
          )}`,
        ]
  const fleet = show(m.fleet, f =>
    f.summary
      .split('\n')
      .map(l => `> ${l}`.trimEnd())
      .join('\n'),
  )
  return [
    '# Kovo Fleet Velocity & Spend',
    '',
    `_Auto-refreshed ${m.generatedAt} by \`scripts/sync-fleet-velocity.mts\` · blind-safe aggregates only._`,
    '',
    '## KPIs',
    '',
    '| KPI | Value | Source |',
    '| :--- | :--- | :--- |',
    ...kpis.map(([k, v, s]) => `| ${k} | ${v} | ${s} |`),
    ...(malformed.length ? ['', ...malformed] : []),
    '',
    '## Recent P0 Recall Landings (24h)',
    '',
    p0Rows,
    '',
    '## Top 3 Recall Cliffs',
    '',
    cliffs,
    '',
    `## Spend vs ${money(DAILY_SPEND_CAP_USD)}/day Cap`,
    '',
    ...spend,
    '',
    '## Fleet Saturation',
    '',
    fleet,
    '',
  ].join('\n')
}

function main(argv: readonly string[]): number {
  let values: { out?: string; json?: boolean; help?: boolean }
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        out: { type: 'string' },
        json: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    }).values
    if (values.out === '') throw new Error('--out needs a path')
  } catch (err) {
    process.stderr.write(`sync-fleet-velocity: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  if (values.help) {
    process.stdout.write(USAGE)
    return 0
  }
  const out = resolve(values.out ?? join(homedir(), 'runs', 'fleet-velocity.md'))
  const stateDir = resolveKovoStateDir()
  const nowMs = Date.now()
  const generatedAt = new Date(nowMs).toISOString()
  const model: Model = {
    generatedAt,
    landings: readLandings(defaultMainLandingLogPath(), nowMs),
    flywheel: readFlywheel(join(stateDir, FLYWHEEL_STATE), generatedAt.slice(0, 10)),
    funnel: readFunnel(join(stateDir, RECALL_FUNNEL_SNAPSHOT)),
    fleet: readFleet(join(homedir(), 'runs', 'fleet-saturation', 'last.md')),
  }
  try {
    mkdirSync(dirname(out), { recursive: true, mode: 0o700 })
    writeFileAtomic(out, renderMarkdown(model), 0o600)
  } catch (err) {
    process.stderr.write(`sync-fleet-velocity: cannot write ${out}: ${(err as Error).message}\n`)
    return 1
  }
  if (values.json) process.stdout.write(`${JSON.stringify({ out, model }, null, 2)}\n`)
  else process.stdout.write(`sync-fleet-velocity: wrote ${out}\n`)
  return 0
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))

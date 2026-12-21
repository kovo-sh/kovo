import { closeSync, constants, fstatSync, openSync, opendirSync, readSync, statSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { renderFrictionMetric } from '../agent-friction-census.mts'
import { ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { BACKLOG_FILENAME, parseBacklogJsonl, summarizeBacklog } from './coord-backlog.mts'

// Only read the live summaries and one level of metadata. Oversized inputs leave the last board intact.
const BOARD_INPUT_BYTES = 256 * 1024
const BACKLOG_BYTES = 1024 * 1024
const QUEUE_BYTES = 8 * 1024 * 1024
const DAG_META_BYTES = 64 * 1024
const DAG_DIR_ENTRIES = 64
const ADVISORY_DIR_ENTRIES = 1024
const BUNDLE_NAME = /\b([\w.-]+)-KOVO-ADV-[\w-]+/g
const APP_NAME = /^[\w][\w.-]*$/
const RUNS_DIR_ENTRIES = 4096
const BUG_HUNT_DIR_ENTRIES = 4096
// Operator-set horizon (north-star auto-Section-2 brief) after which a hand-written priority row is retired or flagged stale.
const STALE_MANUAL_ROW_MS = 2 * 60 * 60 * 1000
const CANARY_LOOP_PREFIX = 'canary-auto-loop-'
const MERGE_SUBJECT = /^Merge agents\/([\w.-]+)/
const PROGRAM_ID = /^[a-z]{1,2}\d+(?:v\d+)?$/
const TOP_PRIORITIES = '## 2. Top Priorities & Councils'
const LIVE_METRICS = '### Live operational metrics'

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object'
}

function readOptional(path: string, maxBytes = BOARD_INPUT_BYTES) {
  let fd
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK)
  } catch (err) {
    if (isObject(err) && err.code === 'ENOENT') return null
    throw err
  }
  try {
    const stat = fstatSync(fd)
    const { size } = stat
    if (!stat.isFile() || size > maxBytes) {
      throw new Error(`${basename(path)} must be a regular file of at most ${maxBytes} bytes`)
    }
    const buffer = Buffer.allocUnsafe(size + 1)
    let offset = 0
    while (offset < buffer.length) {
      const bytes = readSync(fd, buffer, offset, buffer.length - offset, null)
      if (bytes === 0) break
      offset += bytes
    }
    if (offset !== size) throw new Error(`${basename(path)} changed size during read`)
    return buffer.toString('utf8', 0, offset)
  } finally {
    closeSync(fd)
  }
}

function directories(path: string, limit: number) {
  let dir
  try {
    dir = opendirSync(path)
  } catch (err) {
    if (isObject(err) && err.code === 'ENOENT') return []
    throw err
  }
  try {
    const names = []
    let count = 0
    for (let entry; (entry = dir.readSync());) {
      if (++count > limit) throw new Error(`${basename(path)} exceeds ${limit} directory entries`)
      if (entry.isDirectory() && !entry.name.startsWith('.')) names.push(entry.name)
    }
    return names.sort()
  } finally {
    dir.closeSync()
  }
}

function readJson(path: string, maxBytes?: number): unknown {
  const text = readOptional(path, maxBytes)
  if (text === null) return undefined
  try {
    return JSON.parse(text)
  } catch {
    throw new Error(`${basename(path)} contains invalid JSON`)
  }
}

const stripEmphasis = (value: string) =>
  value
    .trim()
    .replace(/^[`*_]+|[`*_]+$/g, '')
    .trim()
const label = (value: string) => stripEmphasis(value).toLowerCase()
const mdCell = (value: string) => value.replace(/[\r\n]+/g, ' ').replace(/(?<!\\)\|/g, '\\|')
const HTML_ENTITIES: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;' }
const plainCell = (value: string) => mdCell(value.replace(/[&<>]/g, ch => HTML_ENTITIES[ch]))
const row = (cells: readonly (string | number)[]) => `| ${cells.join(' | ')} |`
const COLUMN_ALIASES = new Map([
  ['crit', 'critical'],
  ['med', 'medium'],
  ['impact', 'how it helps north star (crit/high)'],
])
const columnLabel = (value: string) => {
  const name = label(value)
  return COLUMN_ALIASES.get(name) ?? name
}

function rowCells(line: string) {
  return line
    .trim()
    .slice(1, -1)
    .split(/(?<!\\)\|/)
    .map(cell => cell.trim())
}

function table(lines: readonly string[], requiredColumns: readonly string[]) {
  const start = lines.findIndex((line, i) => {
    if (!line.trim().startsWith('|') || !lines[i + 1]?.trim().startsWith('|')) return false
    const columns = rowCells(line).map(columnLabel)
    const separator = rowCells(lines[i + 1])
    return (
      columns.length === separator.length &&
      separator.every(cell => /^:?-+:?$/.test(cell)) &&
      requiredColumns.every(column => columns.includes(column))
    )
  })
  if (start === -1) return null
  let end = start + 2
  while (lines[end]?.trim().startsWith('|')) end++
  return {
    start,
    end,
    columns: rowCells(lines[start]).map(columnLabel),
    rows: lines.slice(start + 2, end),
  }
}

function numeric(value: string | undefined, { signed = false } = {}) {
  const raw = label(value ?? '')
  const digits = signed ? raw.replace(/^[+-]/, '') : raw
  const count = Number(raw.replaceAll(',', ''))
  if (!/^(?:\d+|\d{1,3}(?:,\d{3})+)$/.test(digits) || !Number.isSafeInteger(count))
    throw new Error('Expected a count in a North Star table')
  return count
}

function ledgerStats(index: string | null) {
  if (index === null) return null
  const lines = index.split(/\r?\n/)
  const severities = ['critical', 'high', 'medium', 'low']
  const apps = table(lines, ['app', ...severities])
  const funnel = table(lines, ['stage', 'count'])
  if (!apps || !funnel) throw new Error('INDEX.md is missing its per-app or funnel table')
  const severity = { crit: 0, high: 0, med: 0, low: 0 }
  const highCrit: [app: string, critical: number, high: number][] = []
  const appCol = apps.columns.indexOf('app')
  const severityColumns = severities.map(name => apps.columns.indexOf(name))
  for (const line of apps.rows) {
    const cells = rowCells(line)
    const app = stripEmphasis(cells[appCol] ?? '')
    if (!APP_NAME.test(app)) throw new Error('INDEX.md has an invalid app label')
    const [crit, high, med, low] = severityColumns.map(col => numeric(cells[col]))
    severity.crit += crit
    severity.high += high
    severity.med += med
    severity.low += low
    if (crit || high) highCrit.push([app, crit, high])
  }
  const stages = new Map(
    funnel.rows.map(line => {
      const cells = rowCells(line)
      return [
        label(cells[funnel.columns.indexOf('stage')] ?? ''),
        cells[funnel.columns.indexOf('count')],
      ]
    }),
  )
  return {
    ...severity,
    total: Object.values(severity).reduce((sum, count) => sum + count, 0),
    ready: numeric(stages.get('ready to report')),
    awaiting: numeric(
      stages.get('kovo-confirmed awaiting local draft') ?? stages.get('awaiting draft'),
    ),
    highCrit,
  }
}

function renderAdvisories(runsDir: string) {
  const drafts = join(runsDir, 'advisory-drafts')
  const index = readOptional(join(drafts, 'INDEX.md'))
  const ledger = ledgerStats(index)
  const listed = new Set(Array.from((index ?? '').matchAll(BUNDLE_NAME), match => match[0]))
  const unindexed = new Map<string, number>()
  for (const name of directories(drafts, ADVISORY_DIR_ENTRIES)) {
    const [bundle] = name.matchAll(BUNDLE_NAME)
    if (bundle?.[0] !== name || !APP_NAME.test(bundle[1]) || listed.has(name)) continue
    unindexed.set(bundle[1], (unindexed.get(bundle[1]) ?? 0) + 1)
  }
  const lines = ['## 1. North Star — Kovo-Confirmed Zero-Days', '']
  if (ledger) {
    lines.push(
      '| Critical | High | Medium | Low | Total | Ready to Report | Awaiting Draft |',
      '| ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
      row([
        ledger.crit,
        ledger.high,
        ledger.med,
        ledger.low,
        ledger.total,
        ledger.ready,
        ledger.awaiting,
      ]),
    )
    if (ledger.highCrit.length) {
      lines.push(
        '',
        '| App | Critical | High |',
        '| --- | ---: | ---: |',
        ...ledger.highCrit.map(row),
      )
    }
  } else {
    lines.push('_Advisory ledger unavailable (`INDEX.md` missing)._')
  }
  const bundles = [...unindexed.values()].reduce((sum, count) => sum + count, 0)
  if (bundles) {
    const apps = [...unindexed].map(([app, count]) => `\`${app}\` ×${count}`).join(', ')
    lines.push('', `**Unindexed local bundles (${bundles})** · ${apps}. Pending ledger entry.`)
  }
  const fact = ledger
    ? `${ledger.total} confirmed (${ledger.crit}C / ${ledger.high}H / ${ledger.med}M / ${ledger.low}L)`
    : 'Advisory ledger unavailable'
  return {
    ledger,
    lines,
    facts: [fact, ...(ledger ? [`${ledger.ready} ready / ${ledger.awaiting} awaiting`] : [])],
  }
}

function renderDebt(runsDir: string) {
  const text = readOptional(join(runsDir, 'bitter-lesson-factory.md'))
  if (text === null) return ['_Bitter-Lesson Factory debt unavailable._']
  const debt = table(text.split(/\r?\n/), ['metric', 'baseline', 'current', 'δ vs baseline'])
  if (!debt) throw new Error('bitter-lesson-factory.md is missing its debt table')
  const readMetric = (metric: string, cells: readonly string[]) => {
    const [baseline, current] = ['baseline', 'current'].map(key =>
      numeric(cells[debt.columns.indexOf(key)]),
    )
    const delta = numeric(cells[debt.columns.indexOf('δ vs baseline')], { signed: true })
    return row([metric, baseline, current, delta > 0 ? `+${delta}` : delta])
  }
  const metrics = new Map(
    debt.rows.map(line => {
      const cells = rowCells(line)
      return [label(cells[debt.columns.indexOf('metric')] ?? ''), cells]
    }),
  )
  return [
    '**Bitter-Lesson Factory heuristic debt**',
    '',
    '| Metric | Baseline | Current | Δ vs baseline |',
    '| --- | ---: | ---: | ---: |',
    ...['regexHits', 'wordlistSets'].map(metric =>
      readMetric(metric, metrics.get(label(metric)) ?? []),
    ),
  ]
}

function backlogCounts(stateDir: string) {
  const path = join(stateDir, BACKLOG_FILENAME)
  const text = readOptional(path, BACKLOG_BYTES)
  try {
    return summarizeBacklog(text === null ? [] : parseBacklogJsonl(text, path))
  } catch {
    throw new Error(`${BACKLOG_FILENAME} contains an invalid row`)
  }
}

function activeDags(stateDir: string) {
  const dir = join(stateDir, 'dag-runs')
  const active: string[][] = []
  const runs: DagRun[] = []
  for (const name of directories(dir, DAG_DIR_ENTRIES)) {
    const meta = readJson(join(dir, name, 'meta.json'), DAG_META_BYTES)
    if (meta === undefined) continue // The dispatcher can prune a run after the directory scan.
    if (
      !isObject(meta) ||
      meta.version !== 1 ||
      meta.runId !== name ||
      typeof meta.closed !== 'boolean' ||
      typeof meta.pid !== 'number' ||
      !Number.isInteger(meta.pid) ||
      !Array.isArray(meta.nodes)
    ) {
      throw new Error(`Invalid DAG metadata for ${name}`)
    }
    if (meta.closed || !ownerAlive(meta.pid, parseBootIdentity(meta.owner))) continue
    const statuses = new Map<string, number>()
    const nodes: unknown[] = meta.nodes
    const run: DagRun = { name, nodes: [] }
    for (const node of nodes) {
      if (!isObject(node) || typeof node.status !== 'string')
        throw new Error(`Invalid DAG node status for ${name}`)
      if (node.stream !== undefined && typeof node.stream !== 'string')
        throw new Error(`Invalid DAG node stream for ${name}`)
      statuses.set(node.status, (statuses.get(node.status) ?? 0) + 1)
      run.nodes.push({ stream: node.stream ?? null, status: node.status })
    }
    runs.push(run)
    const progress = [...statuses]
      .sort()
      .map(([status, count]) => `${count} ${status}`)
      .join(' · ')
    const title = meta.waveTitle || name
    if (typeof title !== 'string') throw new Error(`Invalid DAG wave title for ${name}`)
    active.push([title, name, progress || 'No nodes yet'].map(plainCell))
  }
  return { rows: active, runs }
}

function pendingTrain(queueFile: string) {
  // Consume the train's versioned snapshot without loading its merge and gate dependencies.
  const queue = readJson(queueFile, QUEUE_BYTES)
  if (queue === undefined) return []
  if (
    !isObject(queue) ||
    queue.schema !== 'kovo.merge-train-queue/v1' ||
    !Array.isArray(queue.entries)
  ) {
    throw new Error('merge-train-queue.json has an unexpected schema')
  }
  const entries: unknown[] = queue.entries
  const pending: { branch: string; state: 'queued' | 'in_flight' }[] = []
  for (const ticket of entries) {
    if (ticket === null) throw new Error('merge-train-queue.json has an invalid ticket')
    if (!isObject(ticket) || (ticket.state !== 'queued' && ticket.state !== 'in_flight')) continue
    if (typeof ticket.branch !== 'string')
      throw new Error('merge-train-queue.json has an invalid pending branch')
    pending.push({ branch: ticket.branch, state: ticket.state })
  }
  return pending
}

interface DagRun {
  name: string
  nodes: { stream: string | null; status: string }[]
}

interface Track {
  id: string
  title: string
  progress: string
  status: string
  /** Built-in North Star rationale; `north-star-priorities.json` `impact` overrides it. */
  impact: string
}

/** Display-only: the landed row names this many most-merged programs, then `… (+N more)`. */
const LANDED_PROGRAMS_SHOWN = 8
const CANARY_KEY = /^c10v\d+$/

/** Stream families rendered as one named track; unlisted programs render as `Program <key>`. */
const PROGRAM_FAMILIES: readonly { id: string; title: string; impact: string; match: RegExp }[] = [
  {
    id: 'cpu-efficiency',
    title: 'CPU Efficiency',
    impact: 'Faster gates and workers buy more hunt cycles per hour',
    match: /^cpu-/,
  },
  {
    id: 'oracle-shape',
    title: 'Oracle Shapes',
    impact: 'New kernel oracle shapes widen confirmable Crit/High classes',
    match: /^oracle-shapes?(?:-|$)/,
  },
  {
    id: 'c78',
    title: 'Proof IR c78',
    impact: 'One proof IR lets every engine mint 0-FP Crit/High receipts',
    match: /^(?:[a-z]+-)?c78(?:-|$)/,
  },
  {
    id: 'c63',
    title: 'Kernel 2.0 c63',
    impact: 'Kernel 2.0 keeps the 0-FP verdict path sound as recall grows',
    match: /^(?:[a-z]+-)?c63(?:-|$)/,
  },
]
const TRACK_IMPACT: Readonly<Record<string, string>> = {
  'canary-10': 'Real-OSS exact matches are the North Star Crit/High recall metric',
  'c64-hunt': 'Confirmed unpatched Crit/High advisories ready to report',
  'bitter-lesson': 'Retiring heuristics lets LLM reasoning generalize to new Crit/High classes',
  'bug-hunt': 'Structural QA fixes stop harness bugs from masking Crit/High findings',
}

const isCount = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? '' : 's'}`

/** Stream naming convention: a council/cycle id (`c63`, `c10v16`, `bh87`) in the first two dash tokens, else those two tokens. */
function programKey(stream: string) {
  const lower = stream.toLowerCase()
  const family = PROGRAM_FAMILIES.find(candidate => candidate.match.test(lower))
  if (family) return family.id
  const tokens = stream.toLowerCase().split('-').slice(0, 2)
  return tokens.find(token => PROGRAM_ID.test(token)) ?? tokens.join('-')
}

function headline(text: string) {
  const first = text.split(/\r?\n/).find(line => line.trim()) ?? ''
  return plainCell(stripEmphasis(first.replace(/^\s*#+\s*/, '')))
}

/** The most recently modified regular file among `paths` (name breaks mtime ties); absent paths are skipped. */
function newestFile(paths: readonly string[]) {
  let best: { path: string; mtimeMs: number } | null = null
  for (const path of paths) {
    const stat = statSync(path, { throwIfNoEntry: false })
    if (!stat?.isFile()) continue
    if (!best || stat.mtimeMs > best.mtimeMs || (stat.mtimeMs === best.mtimeMs && path > best.path))
      best = { path, mtimeMs: stat.mtimeMs }
  }
  return best?.path ?? null
}

/** A track whose input is malformed renders the error in its own row instead of freezing the whole board. */
function liveTrack(
  id: string,
  title: string,
  derive: () => Omit<Track, 'id' | 'title' | 'impact'>,
): Track {
  const impact = TRACK_IMPACT[id] ?? ''
  try {
    return { id, title, impact, ...derive() }
  } catch (err) {
    return {
      id,
      title,
      impact,
      progress: plainCell(err instanceof Error ? err.message : String(err)),
      status: 'Input error',
    }
  }
}

/** Counts of a `loop-summary.json`: either `kovo-canary-auto-loop/v1` (`{ suffix?, canary: { completedCount?, exactMatches,
 * totalExpected, decoyFp, verifiedFlips?: { app }[], zeroConfirmedSlugs?: string[] } }`) or the flat
 * `{ exactMatches, totalExpected, decoyFp, zeroConfirmed?, verifiedFlipApps?: string[] }` (counts are non-negative integers). */
function canarySummary(summary: unknown, loop: string) {
  const invalid = () => new Error(`${loop}/loop-summary.json has an unexpected schema`)
  if (!isObject(summary)) throw invalid()
  const nested = summary.schema === 'kovo-canary-auto-loop/v1'
  const counts = nested ? summary.canary : summary
  if (!isObject(counts)) throw invalid()
  const { exactMatches, totalExpected, decoyFp } = counts
  if (!isCount(exactMatches) || !isCount(totalExpected) || !isCount(decoyFp)) throw invalid()
  const optionalCount = (value: unknown) => {
    if (value !== undefined && !isCount(value)) throw invalid()
    return value
  }
  const strings = (value: unknown) => {
    if (value === undefined) return undefined
    if (!Array.isArray(value) || !value.every(item => typeof item === 'string')) throw invalid()
    return value.map(String)
  }
  const suffix = nested ? summary.suffix : undefined
  if (suffix !== undefined && typeof suffix !== 'string') throw invalid()
  if (!nested) {
    return {
      suffix,
      exactMatches,
      totalExpected,
      decoyFp,
      zeroConfirmed: optionalCount(counts.zeroConfirmed),
      completed: undefined,
      flips: strings(counts.verifiedFlipApps) ?? [],
    }
  }
  const flips = counts.verifiedFlips ?? []
  if (!Array.isArray(flips)) throw invalid()
  const apps = flips.map(flip => {
    if (!isObject(flip) || typeof flip.app !== 'string') throw invalid()
    return flip.app
  })
  return {
    suffix,
    exactMatches,
    totalExpected,
    decoyFp,
    zeroConfirmed: strings(counts.zeroConfirmedSlugs)?.length,
    completed: optionalCount(counts.completedCount),
    flips: [...new Set(apps)],
  }
}

function canaryTrack(runsDir: string, dags: readonly DagRun[], merged: number) {
  return liveTrack('canary-10', 'Canary-10 Real-OSS Recall Lift', () => {
    const c10v = dags.filter(run =>
      run.nodes.some(node => node.stream !== null && CANARY_KEY.test(programKey(node.stream))),
    ).length
    const dagNote = [
      plural(c10v, 'active c10v DAG'),
      ...(merged ? [`${plural(merged, 'c10v merge')} (24h)`] : []),
    ].join(' · ')
    const loops = directories(runsDir, RUNS_DIR_ENTRIES).filter(name =>
      name.startsWith(CANARY_LOOP_PREFIX),
    )
    const path = newestFile(loops.map(name => join(runsDir, name, 'loop-summary.json')))
    if (!path)
      return {
        progress: `No \`${CANARY_LOOP_PREFIX}*/loop-summary.json\` · ${dagNote}`,
        status: c10v ? 'Active' : 'Idle',
      }
    const loop = basename(dirname(path))
    const summary = canarySummary(readJson(path), loop)
    const progress = [
      plainCell(summary.suffix ?? loop.slice(CANARY_LOOP_PREFIX.length)),
      `${summary.exactMatches}/${summary.totalExpected} exact`,
      plural(summary.decoyFp, 'decoy FP'),
      ...(summary.zeroConfirmed !== undefined ? [`${summary.zeroConfirmed} zero-confirmed`] : []),
      `flips: ${summary.flips.length ? summary.flips.map(plainCell).join(', ') : 'none'}`,
      ...(summary.completed !== undefined
        ? [`${Math.max(0, summary.completed - summary.flips.length)} remaining`]
        : []),
      dagNote,
    ]
    return { progress: progress.join(' · '), status: 'Active' }
  })
}

function huntTrack(runsDir: string, ledger: ReturnType<typeof ledgerStats>) {
  return liveTrack('c64-hunt', 'C64 Real-App Hunt Factory', () => {
    const counts = ledger
      ? `${ledger.crit}C / ${ledger.high}H confirmed · ${ledger.ready} ready to report`
      : 'advisory ledger unavailable'
    const scorecard = readOptional(join(runsDir, 'c64-hunt', 'SCORECARD.md'))
    if (scorecard === null)
      return { progress: `No \`c64-hunt/SCORECARD.md\` · ${counts}`, status: 'Idle' }
    return { progress: `${headline(scorecard) || 'SCORECARD.md'} · ${counts}`, status: 'Active' }
  })
}

function debtTrack(repoDir: string) {
  return liveTrack('bitter-lesson', 'Bitter-Lesson Factory & Heuristic Debt', () => {
    const baseline = readJson(join(repoDir, 'scripts', 'bl-heuristic-baseline.json'))
    if (baseline === undefined)
      return { progress: 'No `scripts/bl-heuristic-baseline.json`', status: 'Idle' }
    const total = isObject(baseline) ? baseline.total : undefined
    if (
      !isObject(baseline) ||
      baseline.schema !== 'kovo.bl-heuristic-baseline/v1' ||
      !isObject(total) ||
      !isCount(total.regexHits) ||
      !isCount(total.wordlistSets)
    )
      throw new Error('bl-heuristic-baseline.json has an unexpected schema')
    return {
      progress: `${total.regexHits} regexHits · ${total.wordlistSets} wordlistSets (ratchet baseline at HEAD)`,
      status: 'Ratcheting',
    }
  })
}

function bugHuntTrack(repoDir: string, openBacklog: number) {
  return liveTrack('bug-hunt', 'Latest QA Structural Bug-Hunt Cycle', () => {
    const root = join(repoDir, 'scratch', 'bug-hunt')
    const backlog = `${openBacklog} open coord-backlog`
    const status = openBacklog ? 'Backlog open' : 'Drained'
    const names = directories(root, BUG_HUNT_DIR_ENTRIES)
    const brief = newestFile(names.map(name => join(root, name, 'coordinator-brief.md')))
    if (!brief)
      return { progress: `No \`scratch/bug-hunt/*/coordinator-brief.md\` · ${backlog}`, status }
    const cycle = plainCell(basename(dirname(brief)))
    return { progress: `${cycle} · ${headline(readOptional(brief) ?? '')} · ${backlog}`, status }
  })
}

/** Group 24h `Merge agents/<stream>` subjects and live DAG nodes by program; programs without live nodes share one row. */
function programTracks(mergeSubjects: readonly string[], dags: readonly DagRun[]) {
  const programs = new Map<string, { merged: number; statuses: Map<string, number> }>()
  const program = (stream: string) => {
    const key = programKey(stream)
    const entry = programs.get(key) ?? { merged: 0, statuses: new Map<string, number>() }
    programs.set(key, entry)
    return entry
  }
  for (const subject of mergeSubjects) {
    const stream = MERGE_SUBJECT.exec(subject)?.[1]
    if (stream) program(stream).merged++
  }
  for (const node of dags.flatMap(run => run.nodes)) {
    if (node.stream === null) continue
    const { statuses } = program(node.stream)
    statuses.set(node.status, (statuses.get(node.status) ?? 0) + 1)
  }
  // c10v programs roll into the Canary-10 track instead of rendering their own rows.
  let canaryMerged = 0
  for (const [key, entry] of programs) {
    if (!CANARY_KEY.test(key)) continue
    canaryMerged += entry.merged
    programs.delete(key)
  }
  const ranked = [...programs].map(([key, entry]) => ({
    key,
    ...entry,
    live: [...entry.statuses.values()].reduce((sum, count) => sum + count, 0),
  }))
  ranked.sort((a, b) => b.live - a.live || b.merged - a.merged || a.key.localeCompare(b.key))
  const tracks: Track[] = []
  const landed = ranked.filter(entry => !entry.live)
  for (const { key, merged, statuses } of ranked.filter(entry => entry.live)) {
    const nodes = [...statuses].sort().map(([status, count]) => `${count} ${plainCell(status)}`)
    const family = PROGRAM_FAMILIES.find(candidate => candidate.id === key)
    tracks.push({
      id: key,
      title: family?.title ?? `Program ${plainCell(key)}`,
      impact: family?.impact ?? '',
      progress: `DAG nodes ${nodes.join(' · ')} · ${merged} merged (24h)`,
      status: 'Active',
    })
  }
  if (landed.length) {
    const merges = landed.reduce((sum, entry) => sum + entry.merged, 0)
    landed.sort((a, b) => b.merged - a.merged || a.key.localeCompare(b.key))
    const shown = landed.slice(0, LANDED_PROGRAMS_SHOWN)
    const name = (key: string) => PROGRAM_FAMILIES.find(f => f.id === key)?.title ?? key
    const hidden = landed.length - shown.length
    const keys = [
      ...shown.map(entry => `${plainCell(name(entry.key))} ×${entry.merged}`),
      ...(hidden ? [`… (+${hidden} more)`] : []),
    ].join(', ')
    tracks.push({
      id: 'landed-programs',
      title: 'Landed programs (24h)',
      impact: '',
      progress: `${plural(merges, 'merge')} across ${plural(landed.length, 'program')}: ${keys}`,
      status: 'Landed',
    })
  }
  return { tracks, canaryMerged }
}

interface Pin {
  key: string
  progress?: string
  impact?: string
  status?: string
  updatedAt?: number
  expiresAt?: number
}

/** `north-star-priorities.json` takes `{ "rows"?: [...], "pins"?: [...] }` of `{ "priority" | "id", "impact"?, "progress"?,
 * "status"?, "updatedAt"?, "expiresAt"? }` (ISO timestamps). Entries order the board; a matching live track keeps its own
 * progress/status and borrows only the impact text. */
function readPins(metadata: unknown): Pin[] {
  if (metadata === undefined) return []
  const lists = isObject(metadata)
    ? [metadata.rows, metadata.pins].filter(list => list !== undefined)
    : []
  if (!lists.length || !lists.every(Array.isArray))
    throw new Error('north-star-priorities.json requires a rows or pins array')
  const items: unknown[] = lists.flat()
  return items.map(item => {
    const invalid = () => new Error('north-star-priorities.json contains an invalid priority row')
    if (!isObject(item)) throw invalid()
    const text = (field: string) => {
      const value = item[field]
      if (value !== undefined && typeof value !== 'string') throw invalid()
      return value
    }
    const stamp = (field: string) => {
      const value = text(field)
      const ms = value === undefined ? undefined : Date.parse(value)
      if (ms !== undefined && !Number.isFinite(ms)) throw invalid()
      return ms
    }
    const key = text('priority') ?? text('id')
    if (key === undefined || !label(key)) throw invalid()
    return {
      key,
      progress: text('progress'),
      impact: text('impact'),
      status: text('status'),
      updatedAt: stamp('updatedAt'),
      expiresAt: stamp('expiresAt'),
    }
  })
}

const pinMatches = (track: Track, key: string) =>
  label(key) === track.id || label(track.title).startsWith(label(key))

function renderPriorities(tracks: readonly Track[], pins: readonly Pin[], now: number) {
  const used = new Set<Track>()
  const rows: string[][] = []
  for (const pin of pins) {
    if (pin.expiresAt !== undefined && pin.expiresAt <= now) continue
    const track = tracks.find(candidate => !used.has(candidate) && pinMatches(candidate, pin.key))
    if (track) {
      used.add(track)
      rows.push([track.title, track.progress, mdCell(pin.impact ?? track.impact), track.status])
      continue
    }
    const age = pin.updatedAt === undefined ? null : now - pin.updatedAt
    const stale = age !== null && age > STALE_MANUAL_ROW_MS
    if (stale && label(pin.status ?? '') === 'done') continue
    const status = `${pin.status ?? 'Manual'}${stale ? ` · stale: no live backing, updated ${Math.floor((age ?? 0) / 3_600_000)}h ago` : ''}`
    rows.push([pin.key, pin.progress ?? '—', pin.impact ?? '', status].map(mdCell))
  }
  for (const track of tracks)
    if (!used.has(track)) rows.push([track.title, track.progress, track.impact, track.status])
  return [
    '| Priority | Progress | How it helps North Star (Crit/High) | Status |',
    '| --- | --- | --- | --- |',
    ...rows.map(row),
  ]
}

interface NorthStarSyncOptions {
  path: string
  runsDir: string
  stateDir: string
  repoDir: string
  queueFile: string
  /** `%s` subjects of the merges HEAD gained in the last 24h. */
  mergeSubjects: readonly string[]
  head: string | null
  now: number
  writeFileAtomic: (path: string, text: string) => void
}

/** Render the North Star board from bounded local snapshots and publish through the priority sync's writer. */
export function syncNorthStar({
  path,
  runsDir,
  stateDir,
  repoDir,
  queueFile,
  mergeSubjects,
  head,
  now,
  writeFileAtomic,
}: NorthStarSyncOptions) {
  if (!head) throw new Error('Unable to resolve HEAD for North Star')
  const advisories = renderAdvisories(runsDir)
  const debt = renderDebt(runsDir)
  const backlog = backlogCounts(stateDir)
  const friction = renderFrictionMetric(runsDir)
  const { rows: dags, runs } = activeDags(stateDir)
  const train = pendingTrain(queueFile)
  // Section 2 is derived from disk every tick; the previous board is only read to skip no-op writes.
  const existing = readOptional(path) ?? ''
  const programs = programTracks(mergeSubjects, runs)
  const tracks = [
    canaryTrack(runsDir, runs, programs.canaryMerged),
    huntTrack(runsDir, advisories.ledger),
    debtTrack(repoDir),
    bugHuntTrack(repoDir, backlog.open),
    ...programs.tracks,
  ]
  const priorities = renderPriorities(
    tracks,
    readPins(readJson(join(stateDir, 'north-star-priorities.json'))),
    now,
  )
  const queued = train.filter(ticket => ticket.state === 'queued').length
  const stamp = new Date(now).toISOString()
  const facts = [
    ...advisories.facts,
    `DAGs ${dags.length} / train ${train.length}`,
    `HEAD ${head.slice(0, 12)}`,
    `Updated ${stamp}`,
  ]
  const lines = [
    `<pino-facts>${facts.join(' · ')}</pino-facts>`,
    '',
    ...advisories.lines,
    '',
    TOP_PRIORITIES,
    '',
    ...priorities,
    '',
    LIVE_METRICS,
    '',
    ...debt,
    '',
    `**coord-backlog** · ${backlog.total} total · ${backlog.open} open · ${backlog.claimed} claimed · ${backlog.done} done`,
    ...(friction === null ? [] : ['', friction]),
    '',
    '## 3. Currently Running Waves & Merge Train',
    '',
    `**HEAD** \`${head}\` · **Updated** ${stamp}`,
    '',
    `**Active DAG runs** · ${dags.length}`,
    '',
    ...(dags.length
      ? ['| Wave | Run | Progress |', '| --- | --- | --- |', ...dags.map(row), '']
      : []),
    `**Merge train depth** · ${train.length} (${queued} queued, ${train.length - queued} in flight)`,
    '',
    ...(train.length
      ? [
          '| Pending branch | State |',
          '| --- | --- |',
          ...train.map(ticket =>
            row([plainCell(ticket.branch), ticket.state === 'queued' ? 'Queued' : 'In flight']),
          ),
          '',
        ]
      : []),
  ]
  const next = lines.join('\n')
  if (Buffer.byteLength(next) > BOARD_INPUT_BYTES)
    throw new Error('Rendered North Star exceeds its board size limit')
  if (next !== existing) writeFileAtomic(path, next)
}

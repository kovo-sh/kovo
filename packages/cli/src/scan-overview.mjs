// @ts-check
// Where a scan stands, as a few lines of text, drawn like the overview of setup: its parts with the time each took, the money of the
// budget, the requests, and how many findings there are. An agent copies them into its chat (`data.overview`), and a terminal redraws
// them. The server measures all of it (`progress` of `runData`); what an older one does not say is left out. They hold numbers only,
// and nothing of the app or of a finding. How much of the work is done nobody knows, so there is no percentage of it.
// One sentence below says when a scan lost its private copies of the lab, and why; another one, while the lab stands still for them.
import { join } from 'node:path'
import { activeRuns } from './active-scans.mjs'
import { isListedFinding, isReportableFinding } from './fix-prompt.mjs'
import { blockLines, blockRoom, keepShown, lastShown, overviewData } from './overview-block.mjs'
import { listWorkspace, rpcCall } from './rpc.mjs'
import { runMark, runTurn } from './run-hold.mjs'
import { isScanAtWork } from './scan-record.mjs'
import { wrapWords, barText, CHAT_MARKS, elapsedText, liveBlock, PLAIN_MARKS, screenOf } from './terminal-progress.mjs'
import { assertNever, CliError } from './util.mjs'

/** The parts of a scan in their order, by the names the server gives them. */
const PART_TITLES = Object.freeze({
  discovery: 'Discovery',
  main: 'Mapping and testing',
  judging: 'Judging what it found',
  report: 'Report',
})

/**
 * @typedef {keyof typeof PART_TITLES} Part
 * @typedef {{ kind: 'ahead' } | { kind: 'at_work', tookMs: number | null, limitMs: number | null }
 *   | { kind: 'halted' | 'ended', tookMs: number | null } | { kind: 'skipped' }} PartProgress `RunPartProgress` of the server
 * @typedef {{ kind: 'working' } | { kind: 'person', asks: string } | { kind: 'over', status: string }} ScanStanding
 *   `asks`: tells one question from another
 * @typedef {{ id: string, standing: ScanStanding, parts: Record<Part, PartProgress> | null, spentUsd: number | null,
 *   budgetUsd: number | null, requests: { sent: number, limit: number } | null, verified: number | null, seenLive: number | null,
 *   toJudge: number | null, lostCopies: { used: number, reason: string } | null, standsStill: boolean }} ScanOverview
 *   null: this server does not say it, or it does not hold now
 * @typedef {{ columns: number, marks: import('./terminal-progress.mjs').Marks }} View
 */

/** @param {unknown} value */
const count = value => (typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null)

/** @param {string} home @param {any} data `runData` @returns {ScanStanding} */
function standingOf(home, data) {
  const turn = runTurn(data)
  switch (turn.kind) {
    case 'working':
      return { kind: 'working' }
    case 'scope_open':
      return isScanAtWork(home, data.run.id) ? { kind: 'working' } : { kind: 'person', asks: 'scope' }
    case 'needs_user':
      return { kind: 'person', asks: runMark(data) }
    case 'over':
      return { kind: 'over', status: data.run.status }
    default:
      return assertNever(turn, 'turn with a run')
  }
}

/** @param {any} labCopies `RunLabCopies` of the server @returns {ScanOverview['lostCopies']} */
const lostCopiesOf = labCopies =>
  labCopies?.kind === 'lost' ? { used: labCopies.copies, reason: String(labCopies.reason) } : null

/** @param {string} home @param {any} data `runData` @returns {ScanOverview} */
export function scanOverview(home, data) {
  const { run, progress } = data
  const findings = Array.isArray(data.findings) ? data.findings : []
  const standing = standingOf(home, data)
  const isPlaced = findings.every((/** @type {any} */ finding) => finding?.projection)
  const [sent, limit] = [count(run.spentRequests), count(run.budgetRequests)]
  return {
    id: run.id,
    standing,
    parts: progress?.parts ?? null,
    ...{ spentUsd: count(run.spentUsd), budgetUsd: count(run.budgetUsd) },
    // A limit of 0 is none.
    requests: sent === null || !limit ? null : { sent, limit },
    verified: isPlaced ? findings.filter(f => isListedFinding(f) && isReportableFinding(f)).length : null,
    ...{ seenLive: count(data.reviewedLeads?.judged), toJudge: count(progress?.toJudge) },
    lostCopies: lostCopiesOf(data.labCopies),
    // A scan that is not at work has nobody who would write down that the lab goes on.
    standsStill: standing.kind === 'working' && data.labStandstill?.kind === 'now',
  }
}

/** @param {ScanStanding} standing */
function headOf(standing) {
  switch (standing.kind) {
    case 'working':
      return 'at work'
    case 'person':
      return 'waits for you'
    case 'over':
      return standing.status
    default:
      return assertNever(standing, 'standing of a scan')
  }
}

/**
 * @param {PartProgress} part @param {boolean} isNext nothing before it is open @param {ScanStanding} standing
 * @param {import('./terminal-progress.mjs').Marks} marks @returns {{ mark: string, note: string }}
 */
function partNote(part, isNext, standing, marks) {
  const waits = standing.kind === 'person'
  switch (part.kind) {
    case 'ahead':
      return isNext && waits ? { mark: marks.open, note: 'waits for you' } : { mark: '', note: '' }
    case 'at_work': {
      const { tookMs, limitMs } = part
      const spent = tookMs === null ? [] : [`${elapsedText(tookMs)} so far`]
      const isWithin = limitMs !== null && tookMs !== null && tookMs <= limitMs
      const most = isWithin && !waits ? [`at most ${elapsedText(limitMs)}`] : []
      return { mark: marks.open, note: [...(waits ? ['waits for you'] : []), ...spent, ...most].join(', ') || 'at work' }
    }
    case 'halted': {
      const after = part.tookMs === null ? '' : ` after ${elapsedText(part.tookMs)}`
      if (standing.kind === 'over') return { mark: marks.failed, note: `${standing.status}${after}` }
      return { mark: marks.open, note: `waits for you${after === '' ? '' : ` (${after.trim()})`}` }
    }
    case 'ended':
      return { mark: marks.done, note: part.tookMs === null ? '' : elapsedText(part.tookMs) }
    case 'skipped':
      return { mark: marks.done, note: 'skipped' }
    default:
      return assertNever(part, 'part of a scan')
  }
}

const usd = (/** @type {number} */ amount) => `$${amount.toFixed(2)}`
const whole = (/** @type {number} */ amount) => amount.toLocaleString('en-US')

const STANDS_STILL = "Kovo copies the lab's data; the app in the lab stands still until that is done."

/** @param {NonNullable<ScanOverview['lostCopies']>} lost */
const lostText = ({ used, reason }) =>
  `Tests ran in ${used === 1 ? '1 private copy' : `${used} private copies`} of the lab, and later ones on the lab itself. ${reason}.`

/** The lines, each shorter than `columns` and than a chat is wide. @param {ScanOverview} overview @param {View} view @returns {string[]} */
export function scanLines(overview, { columns, marks }) {
  const { id, standing, parts, spentUsd, budgetUsd, requests, verified, seenLive, toJudge, lostCopies, standsStill } = overview
  const { width, rowBar } = blockRoom(columns)
  /** @type {import('./overview-block.mjs').Row[]} */
  const rows = []
  if (parts !== null) {
    const names = /** @type {Part[]} */ (Object.keys(PART_TITLES))
    const next = names.find(name => parts[name].kind !== 'ended' && parts[name].kind !== 'skipped')
    for (const name of names) rows.push({ title: PART_TITLES[name], ...partNote(parts[name], name === next, standing, marks) })
  }
  const add = (/** @type {string} */ title, /** @type {string} */ note) => void rows.push({ mark: '', title, note })
  if (spentUsd !== null) {
    const bar = budgetUsd && rowBar > 0 ? `${barText({ done: Math.min(spentUsd, budgetUsd), total: budgetUsd }, rowBar)} ` : ''
    add('Money spent', `${bar}${usd(spentUsd)}${budgetUsd ? ` of at most ${usd(budgetUsd)}` : ''}`)
  }
  if (requests !== null) add('Requests sent', `${whole(requests.sent)} of at most ${whole(requests.limit)}`)
  if (verified !== null) add('Findings verified', whole(verified))
  if (seenLive) add('Seen live and judged', whole(seenLive))
  if (toJudge !== null) add('Waiting for judgement', whole(toJudge))
  const block = blockLines(`Kovo scan ${id.slice(0, 8)}  ${headOf(standing)}`, rows, marks, width)
  const sentences = [...(standsStill ? [STANDS_STILL] : []), ...(lostCopies === null ? [] : [lostText(lostCopies)])]
  return [...block, ...sentences.flatMap(text => ['', ...wrapWords(text, width)])]
}

/** What the last answer with an overview said of each scan. */
const shownFile = (/** @type {string} */ home) => join(home, 'run', 'scan-overview.json')

/**
 * Whether an agent has to show this overview: it is the first one of this scan, or since the last one a part has ended, the first
 * finding came, the lab began to stand still, the scan lost its private copies, there is a new question for the user,
 * or the scan is over. This answer is the last one from here on.
 * @param {string} home @param {ScanOverview} overview
 */
function isNewScanOverview(home, { id, standing, parts, verified, seenLive, lostCopies, standsStill }) {
  const now = {
    ended: Object.entries(parts ?? {}).flatMap(([name, { kind }]) => (kind === 'ended' || kind === 'skipped' ? [name] : [])),
    found: Boolean(verified || seenLive),
    asks: standing.kind === 'person' ? standing.asks : null,
    over: standing.kind === 'over',
    lostCopies: lostCopies !== null,
    standsStill,
  }
  const all = lastShown(shownFile(home)) ?? {}
  /** @type {typeof now | undefined} */
  const last = all[id]
  if (last !== undefined && JSON.stringify(last) === JSON.stringify(now)) return false
  keepShown(shownFile(home), { ...all, [id]: now })
  if (last === undefined) return true
  const isAsked = now.asks !== null && now.asks !== last.asks
  const began = (/** @type {'found' | 'over' | 'lostCopies' | 'standsStill'} */ what) => now[what] && !last[what]
  return now.ended.some(name => !last.ended.includes(name)) || isAsked ||
    began('found') || began('over') || began('lostCopies') || began('standsStill')
}

/**
 * What an answer to an agent holds of the scans it is about. @param {string} home @param {any[]} runs `runData` of each
 * @returns {Partial<ReturnType<typeof overviewData>>}
 */
export function shownScans(home, runs) {
  if (runs.length === 0) return {}
  const overviews = runs.map(data => scanOverview(home, data))
  const text = blocksOf(overviews, { columns: Number.POSITIVE_INFINITY, marks: CHAT_MARKS }).join('\n')
  return overviewData(text, overviews.map(one => isNewScanOverview(home, one)).includes(true))
}

/** The blocks with a free line between them. @param {ScanOverview[]} overviews @param {View} view */
const blocksOf = (overviews, view) => overviews.flatMap((one, n) => [...(n === 0 ? [] : ['']), ...scanLines(one, view)])

/** For a person. @param {string} home @param {any[]} runs @param {import('./terminal-progress.mjs').Screen} screen */
export const scanBlock = (home, runs, screen) =>
  blocksOf(
    runs.map(data => scanOverview(home, data)),
    screen.kind === 'console'
      ? { columns: screen.columns(), marks: screen.marks }
      : { columns: Number.POSITIVE_INFINITY, marks: PLAIN_MARKS },
  )

/**
 * Scans on a console, redrawn in place at every look; the last drawing stays.
 * @param {string} home @param {Extract<import('./terminal-progress.mjs').Screen, { kind: 'console' }>} screen
 * @param {(text: string) => void} print
 */
export function scanDisplay(home, screen, print) {
  const block = liveBlock({ screen, print })
  return {
    /** @param {any[]} runs `runData` of each */
    draw: runs => block.draw(scanBlock(home, runs, screen)),
    end: () => block.end(),
  }
}

/**
 * `runData` of the scans that the server has at work now. None when it does not answer: whoever asks says that Kovo is off.
 * @param {any} ctx @param {{ token?: string }} conn @param {string} home @returns {Promise<any[]>}
 */
export async function scansAtWork(ctx, conn, home) {
  if (conn.token === undefined) return []
  try {
    const open = activeRuns(await listWorkspace(ctx, conn)).filter(({ id, status }) => status === 'running' || isScanAtWork(home, id))
    return await Promise.all(open.map(({ id }) => rpcCall(ctx, conn, 'runData', { runId: id })))
  } catch (error) {
    if (error instanceof CliError) return []
    throw error
  }
}

/** @param {string} runId @param {string} at `phase/status` */
export const runLine = (runId, at) => `[kovo] ${runId.slice(0, 8)} ${at}`

/**
 * The overview of a scan that was started just now. The scan runs, whatever this look finds.
 * @param {any} ctx @param {object} conn @param {string} home @param {string} runId @returns {Promise<ReturnType<typeof shownScans>>}
 */
export async function shownNow(ctx, conn, home, runId) {
  try {
    return shownScans(home, [await rpcCall(ctx, conn, 'runData', { runId })])
  } catch (error) {
    if (error instanceof CliError) return {}
    throw error
  }
}

/**
 * What a person sees of a run while this command waits for it: its overview, redrawn in place, or lines where nothing can be redrawn.
 * @typedef {{ show: (data: any, at: string) => void, end: (data: any | null) => void }} RunProgressView `end`: null when the wait broke off
 * @param {any} ctx @param {{ json?: boolean }} flags @param {string} home @param {import('./terminal-progress.mjs').Screen} [screen]
 * @returns {RunProgressView}
 */
export function runProgress(ctx, flags, home, screen = screenOf(process.stderr, ctx)) {
  if (flags.json) return { show: () => {}, end: () => {} }
  if (screen.kind === 'console') {
    const display = scanDisplay(home, screen, ctx.err)
    const end = (/** @type {any} */ data) => {
      if (data !== null) display.draw([data])
      display.end()
    }
    return { show: data => display.draw([data]), end }
  }
  let last = ''
  const show = (/** @type {any} */ data, /** @type {string} */ at) => {
    if (at !== last) ctx.err(runLine(data.run.id, at))
    last = at
  }
  return { show, end: data => void (data !== null && ctx.err(scanBlock(home, [data], screen).join('\n'))) }
}

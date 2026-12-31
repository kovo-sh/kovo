// @ts-check
// Where setup stands, as a few lines of text: the steps that are done with the time they took, the one it is about now, and what is
// left. An agent copies them into its chat (`data.overview`), `kovo status` prints them, and `kovo status --watch` redraws them.
// They hold the titles of the steps, times and numbers, and nothing that a job, an app or the user named: no link and no key.
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { UAC_WAITING } from './runtime/windows-features.mjs'
import { STEP_TITLES } from './setup-shown-steps.mjs'
import { isPassed, loadSetupState, nextStep, SETUP_STEPS, setupStatePath } from './setup-state.mjs'
import { barText, elapsedText, percentOf, wrapWords } from './terminal-progress.mjs'
import { assertNever, CliError } from './util.mjs'

/** A chat breaks longer lines. */
const CHAT_COLUMNS = 72

/**
 * @typedef {import('./setup-state.mjs').SetupStep} SetupStep
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {import('./terminal-progress.mjs').Amount} Amount
 * @typedef {{ kind: 'working', step: SetupStep, since: number | null, amount: Amount | null } | { kind: 'person', step: SetupStep }
 *   | { kind: 'failed', step: SetupStep } | { kind: 'next', step: SetupStep } | { kind: 'done' }} Standing the step setup is about now.
 *   `since`: when the work on it began, null when nothing says so; `person`: it waits for the user; `next`: nothing works on it
 * @typedef {{ state: SetupState, standing: Standing }} Overview
 */

/**
 * What an answer of `kovo setup`, `kovo status` or `kovo wait` says of the steps.
 * @param {string} status of the answer @param {Record<string, any>} data of the answer @param {SetupState} state
 * @returns {Standing | null} null: the answer is about no step
 */
export function standingOf(status, data, state) {
  const { setupRun: run, next, job } = data
  const isWorking = run !== undefined || next?.kind === 'running'
  if (data.complete === true && !isWorking) return { kind: 'done' }
  /** @type {SetupStep | null} */
  const step = run?.step ?? next?.step ?? nextStep(state)
  if (step === null || status === 'usage') return null
  const asked = !isWorking && (status === 'needs_human' || next?.kind === 'needs_human' || next?.kind === 'restart')
  // Work that goes on by itself once the user has done their part.
  const waits = job?.progress?.label === UAC_WAITING || (step === 'model_key' && data.modelKey?.kind === 'waiting')
  if (asked || waits) return { kind: 'person', step }
  if (isWorking) {
    const since = job?.startedAt ?? run?.stepStartedAt
    return { kind: 'working', step, since: since === undefined ? null : Date.parse(since), amount: job?.progress?.amount ?? null }
  }
  const isFailed = next?.kind === 'failed' || ['error', 'env_missing', 'lab_boot_failed'].includes(status)
  return { kind: isFailed ? 'failed' : 'next', step }
}

/**
 * The overview that goes with an answer; null when it has none: setup has not begun, its state cannot be read, or it was finished
 * before, and then only setup itself still shows it.
 * @param {{ now: () => number }} ctx @param {string} home @param {string} command @param {string} status
 * @param {Record<string, any>} data @returns {Overview | null}
 */
export function setupOverview(ctx, home, command, status, data) {
  let state
  try {
    state = loadSetupState(home, ctx.now())
  } catch (error) {
    // The answer is the error about that file.
    if (error instanceof CliError) return null
    throw error
  }
  const standing = standingOf(status, data, state)
  if (standing === null) return null
  const isIdle = standing.kind !== 'working' && standing.kind !== 'person'
  if (isIdle && (!existsSync(setupStatePath(home)) || (command !== 'setup' && nextStep(state) === null))) return null
  return { state, standing }
}

/** The steps that are done: not the one that Kovo works on again. @param {Overview} overview */
const passedSteps = ({ state, standing }) =>
  SETUP_STEPS.filter(step => isPassed(state.steps[step]) && (standing.kind === 'done' || standing.step !== step))

/** What stands beside the step that setup is about. @param {Overview} overview @param {number} now @param {number} barSize */
function standingNote({ state, standing }, now, barSize) {
  switch (standing.kind) {
    case 'working': {
      const { step, since, amount } = standing
      const record = state.steps[step]
      const before = isPassed(record) ? 0 : (record.tookMs ?? 0)
      const bar = amount === null || barSize === 0 ? '' : `${barText(amount, barSize)} `
      const share = amount === null ? [] : [`${bar}${percentOf(amount)}%`]
      const spent = since === null ? [] : [`${elapsedText(before + now - since)} so far`]
      return [...share, ...spent].join('  ') || 'at work'
    }
    case 'person':
      return 'waits for you'
    case 'failed': {
      const { tookMs } = state.steps[standing.step]
      return tookMs === undefined ? 'failed' : `failed after ${elapsedText(tookMs)}`
    }
    case 'next':
      return 'next'
    case 'done':
      return ''
    default:
      return assertNever(standing, 'standing of setup')
  }
}

/**
 * The lines, each shorter than `columns` and than a chat is wide.
 * @param {Overview} overview
 * @param {{ now: number, columns: number, marks: import('./terminal-progress.mjs').Marks }} view
 * @returns {string[]}
 */
export function overviewLines(overview, { now, columns, marks }) {
  const { state, standing } = overview
  const width = Math.max(1, Math.min(CHAT_COLUMNS, columns - 1))
  const passed = passedSteps(overview)
  const [headBar, stepBar] = width >= 60 ? [24, 10] : width >= 40 ? [10, 10] : [0, 0]
  const rows = SETUP_STEPS.map(step => {
    const { title, usual } = STEP_TITLES[step]
    const record = state.steps[step]
    if (standing.kind !== 'done' && standing.step === step) {
      return { mark: standing.kind === 'failed' ? marks.failed : marks.open, title, note: standingNote(overview, now, stepBar) }
    }
    if (!passed.includes(step)) return { mark: '', title, note: usual }
    const took = record.tookMs === undefined ? '' : elapsedText(record.tookMs)
    return { mark: marks.done, title, note: record.status === 'skipped' ? 'skipped' : took }
  })
  const markWidth = Math.max(...Object.values(marks).map(mark => mark.length))
  const titleWidth = Math.max(...rows.map(({ title }) => title.length))
  const lead = (/** @type {string} */ mark) => ` ${mark.padEnd(markWidth)} `
  const table = rows.map(({ mark, title, note }) => `${lead(mark)}${title.padEnd(titleWidth)}   ${note}`.trimEnd())
  // All or none: a table with some broken lines is harder to read than a list.
  const steps = table.every(line => line.length <= width)
    ? table
    : rows.flatMap(({ mark, title, note }) => {
        const [first, ...more] = wrapWords(note === '' ? title : `${title}: ${note}`, Math.max(1, width - lead('').length))
        return [`${lead(mark)}${first}`, ...more.map(line => `${lead('')}${line}`)]
      })
  const amount = { done: passed.length, total: SETUP_STEPS.length }
  const head = ['Kovo setup', ...(headBar > 0 ? [barText(amount, headBar)] : []), `${amount.done} of ${amount.total} steps done`]
  return [...wrapWords(head.join('  '), width), '', ...steps]
}

/** What the last answer with an overview said. */
const shownFile = (/** @type {string} */ home) => join(home, 'run', 'setup-overview.json')

/** @param {string} home @returns {{ startedAt: string, passed: string[], asks: string | null } | null} */
function lastShown(home) {
  try {
    const last = JSON.parse(readPrivateFile(shownFile(home)))
    return Array.isArray(last?.passed) ? last : null
  } catch {
    // Missing, damaged or not readable: this answer counts as the first one, which shows the overview once more at worst.
    return null
  }
}

/**
 * Whether an agent has to show this overview: since the last answer that carried one a step has ended, also with a failure, or there
 * is a new question for the user. Time and percentages alone are nothing new. This answer is the last one from here on.
 * @param {string} home @param {Overview} overview @param {Record<string, any>} data of the answer
 */
export function isNewOverview(home, overview, data) {
  const { state, standing } = overview
  const passed = passedSteps(overview)
  const isStopped = standing.kind === 'person' || standing.kind === 'failed'
  const record = isStopped ? state.steps[standing.step] : null
  const reason = data.next?.reason ?? (record !== null && 'reason' in record ? record.reason : null)
  // Hashed: the question can hold a sign-in link.
  const asks = isStopped ? createHash('sha256').update(JSON.stringify([standing, reason])).digest('hex') : null
  const last = lastShown(home)
  const now = { startedAt: state.startedAt, passed, asks }
  if (last !== null && JSON.stringify(last) === JSON.stringify(now)) return false
  try {
    mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
    writePrivateFile(shownFile(home), `${JSON.stringify(now)}\n`)
  } catch (error) {
    // The answer itself matters more: the next one then shows the same overview once more.
    if (/** @type {any} */ (error)?.code === undefined) throw error
  }
  if (last === null || last.startedAt !== now.startedAt) return true
  return passed.some(step => !last.passed.includes(step)) || (asks !== null && asks !== last.asks)
}

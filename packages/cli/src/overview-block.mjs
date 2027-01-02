// @ts-check
// How an overview is drawn, for setup (`setup-overview.mjs`) and for a scan (`scan-overview.mjs`): a head, then one row for each part
// with its mark, its title and a note. An agent copies it into its chat, so no line is wider than one.
import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { wrapWords } from './terminal-progress.mjs'

/** A chat breaks longer lines. */
const CHAT_COLUMNS = 72

/** @typedef {{ mark: string, title: string, note: string }} Row */

/** The room there is: the widest line, and the size of a bar in the head and in a row. @param {number} columns */
export function blockRoom(columns) {
  const width = Math.max(1, Math.min(CHAT_COLUMNS, columns - 1))
  const [headBar, rowBar] = width >= 60 ? [24, 10] : width >= 40 ? [10, 10] : [0, 0]
  return { width, headBar, rowBar }
}

/**
 * The lines, each at most `width` wide.
 * @param {string} head @param {Row[]} rows @param {import('./terminal-progress.mjs').Marks} marks @param {number} width
 * @returns {string[]}
 */
export function blockLines(head, rows, marks, width) {
  const markWidth = Math.max(...Object.values(marks).map(mark => mark.length))
  const titleWidth = Math.max(...rows.map(({ title }) => title.length))
  const lead = (/** @type {string} */ mark) => ` ${mark.padEnd(markWidth)} `
  const table = rows.map(({ mark, title, note }) => `${lead(mark)}${title.padEnd(titleWidth)}   ${note}`.trimEnd())
  // All or none: a table with some broken lines is harder to read than a list.
  const lines = table.every(line => line.length <= width)
    ? table
    : rows.flatMap(({ mark, title, note }) => {
        const [first, ...more] = wrapWords(note === '' ? title : `${title}: ${note}`, Math.max(1, width - lead('').length))
        return [`${lead(mark)}${first}`, ...more.map(line => `${lead('')}${line}`)]
      })
  return [...wrapWords(head, width), ...(lines.length === 0 ? [] : ['']), ...lines]
}

/**
 * The overview in an answer. That the agent has to show it now stands beside it, and not in the message, which is for the user.
 * @param {string} overview @param {boolean} isNew
 */
export const overviewData = (overview, isNew) => ({
  overview,
  overviewChanged: isNew,
  ...(isNew ? { overviewNote: 'Agent: copy data.overview into your reply now.' } : {}),
})

/** What the last answer with an overview said, in `file`; null: none, or it cannot be read. @param {string} file @returns {any} */
export function lastShown(file) {
  try {
    return JSON.parse(readPrivateFile(file))
  } catch {
    // Missing, damaged or not readable: this answer counts as the first one, which shows the overview once more at worst.
    return null
  }
}

/** @param {string} file @param {object} shown */
export function keepShown(file, shown) {
  try {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
    writePrivateFile(file, `${JSON.stringify(shown)}\n`)
  } catch (error) {
    // The answer itself matters more: the next one then shows the same overview once more.
    if (/** @type {any} */ (error)?.code === undefined) throw error
  }
}

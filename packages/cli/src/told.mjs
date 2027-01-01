// @ts-check
// Which ends of Kovo's work an answer has told: one file for each thing in `<kovoHome>/run/told`, with the mark of the end that was told
// last. An end is news to `kovo wait` until an answer that names it has gone out, and never after that. The mark names that very end (the
// record of the job, the time the script ended, the state of the run), so a second end of the same thing is news again. That of a job names
// the version of Kovo too, because a job is the work of one version. What the user did and a scan of Kovo's server outlast an update, so
// what was told of them stays told.
//
// A command names the ends its answer is about ({@link nameEnd}). They count as told only once that answer is out ({@link keepTold}): one
// that breaks off, or cannot be printed, has told nothing. A file that is missing or damaged counts as "not told", which costs one answer
// too many at worst. A job's own `read` is something else: the next command need not repeat that end in full, and may start the job anew.
import { createHash } from 'node:crypto'
import { mkdirSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { isQuestion } from './util.mjs'

/**
 * @typedef {{ thing: string, mark: string }} End `thing`: `job:<name>`, `admin_script`, `restart`, `vendor_key:<vendor>:<repo>`,
 *   `scan:<run id>`, `scan_files:<run id>` (an answer wrote its files),
 *   `lab_commit:<repo>` (the question about it was asked) or `model_key`
 * @typedef {{ namedEnds: (End & { home: string })[] }} Names the context of a command (`createContext`); a copy of it shares the list
 */

/** Hashed: a thing can hold a path. @param {string} home @param {string} thing */
const fileOf = (home, thing) => join(home, 'run', 'told', createHash('sha256').update(thing).digest('hex'))

/** The mark of the end of `thing` that was told last, else null. @param {string} home @param {string} thing @returns {string | null} */
export function toldMark(home, thing) {
  try {
    const text = readPrivateFile(fileOf(home, thing))
    return text.startsWith(`${thing}\n`) ? text.slice(thing.length + 1) : null
  } catch (error) {
    if (/** @type {any} */ (error)?.code === undefined) throw error
    return null
  }
}

/** @param {string} home @param {End} end */
export const isTold = (home, { thing, mark }) => toldMark(home, thing) === mark

/** `thing` goes on again, so its next end is another one, also where its mark would be the same. @param {string} home @param {string} thing */
export const forgetTold = (home, thing) => rmSync(fileOf(home, thing), { force: true })

/** The answer that this command is about to give names that end. @param {Names} ctx @param {string} home @param {End} end */
export const nameEnd = (ctx, home, { thing, mark }) => void ctx.namedEnds.push({ home, thing, mark })

/**
 * An error that is itself the answer about the end of `thing`.
 * @template {Error} E @param {Names} ctx @param {string} home @param {End} end @param {E} error @returns {E}
 */
export function endsWith(ctx, home, end, error) {
  nameEnd(ctx, home, end)
  return Object.assign(error, { tellsEnd: true })
}

/** The command answers with this error, and not with what it was about to say. @param {Names} ctx @param {any} error */
export function answersWith(ctx, error) {
  if (!isQuestion(error) && error?.tellsEnd !== true) ctx.namedEnds.length = 0
}

/** The command has given its answer. @param {Names & { printed: () => Promise<boolean> }} ctx */
export async function keepTold(ctx) {
  const ends = ctx.namedEnds.splice(0)
  if (ends.length === 0 || !(await ctx.printed())) return
  for (const { home, thing, mark } of ends) {
    try {
      mkdirSync(dirname(fileOf(home, thing)), { recursive: true, mode: 0o700 })
      writePrivateFile(fileOf(home, thing), `${thing}\n${mark}`)
    } catch (error) {
      // The answer is out, and it matters more: the next wait then tells that end once more.
      if (/** @type {any} */ (error)?.code === undefined) throw error
    }
  }
}

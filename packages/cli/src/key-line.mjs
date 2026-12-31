// @ts-check
// The line `kovo setup --key-prompt`, which the user types in their own terminal, was given to them: over SSH, for example, where no
// sign-in link works. The setup step does not always say so: it can have passed already (the key was skipped, or has no credit), or not
// be next yet. So `kovo wait` reads it here (`keyTurn` in `model-key-state.mjs`). It goes once a key or a sign-in link takes its place,
// the user skips the key, or a typed key was refused, which is the news then.
import { mkdirSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'

/** @param {string} home */
const lineFile = home => join(home, 'run', 'openrouter-key-line')

/** An answer gives the user the line. @param {string} home @param {number} nowMs */
export function noteKeyLine(home, nowMs) {
  mkdirSync(dirname(lineFile(home)), { recursive: true, mode: 0o700 })
  writePrivateFile(lineFile(home), new Date(nowMs).toISOString())
}

/** When the user was last given the line that is still open, in milliseconds; null: none is. @param {string} home */
export function keyLineGivenAt(home) {
  try {
    return Date.parse(readPrivateFile(lineFile(home)))
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return null
    throw error
  }
}

/** @param {string} home */
export const forgetKeyLine = home => rmSync(lineFile(home), { force: true })

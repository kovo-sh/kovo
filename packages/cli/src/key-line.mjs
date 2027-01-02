// @ts-check
// The line `kovo setup --key-prompt`, which the user types in their own terminal, was given to them: for a provider without a sign-in,
// or because an agent ran that line itself. The setup step does not always say so: it can have passed already (the key was skipped, or
// has no credit), or not be next yet. So `kovo wait` reads it here (`keyTurn` in `model-key-state.mjs`). It goes once a key or a sign-in
// link takes its place, or the user skips the key. A key that was refused takes its place as well, and is the news then, until the setup
// state has recorded it: with the step passed, or another setup at work, it never does.
import { mkdirSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'

/**
 * @typedef {import('./setup-state.mjs').SignInFailure} SignInFailure
 * @typedef {{ kind: 'given', at: number } | { kind: 'refused', failure: SignInFailure }} KeyLine `at`: in milliseconds
 */

/** @param {string} home */
const lineFile = home => join(home, 'run', 'openrouter-key-line')

/** An answer gives the user the line. @param {string} home @param {number} nowMs */
export const noteKeyLine = (home, nowMs) => write(home, new Date(nowMs).toISOString())

/** The key the user gave was refused, so nobody waits for that one any more. @param {string} home @param {SignInFailure} failure */
export const noteKeyRefused = (home, failure) => write(home, JSON.stringify(failure))

/** @param {string} home @param {string} text */
function write(home, text) {
  mkdirSync(dirname(lineFile(home)), { recursive: true, mode: 0o700 })
  writePrivateFile(lineFile(home), text)
}

/** The line that is open, or how the last key ended that was given; null: neither. @param {string} home @returns {KeyLine | null} */
export function keyLine(home) {
  try {
    const text = readPrivateFile(lineFile(home))
    return text.startsWith('{') ? { kind: 'refused', failure: JSON.parse(text) } : { kind: 'given', at: Date.parse(text) }
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return null
    throw error
  }
}

/** @param {string} home */
export const forgetKeyLine = home => rmSync(lineFile(home), { force: true })

// The record of the stack this Kovo home last brought up, and in which Docker (`<kovoHome>/run/stack-started.json`). Every command
// goes to that Docker, whatever else runs on this computer (`runtime/index.mjs` `lastDocker`). Setup's start job writes it with the
// fingerprint of the stack (`stack-fingerprint.mjs`), and `kovo up` with the Docker alone.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

/**
 * @typedef {{ fingerprint: string | null, engine?: string, host?: string | null }} Started `fingerprint`: null when no start by
 *   setup's job has ended in this Docker. No `engine`: an older CLI wrote it. `host`: where that Docker answers; null for the one the
 *   docker command uses by itself; none from an older CLI, and on Windows, where neither Docker has an address
 */

/** @param {string} home */
export const startedPath = home => join(home, 'run', 'stack-started.json')

/** The engine that last ran Kovo; null when none is recorded. @param {string} home @returns {string | null} */
export const startedEngine = home => readStarted(home)?.engine ?? null

/** @param {string} home @returns {Started | null} */
export function readStarted(home) {
  try {
    return JSON.parse(readFileSync(startedPath(home), 'utf8'))
  } catch (error) {
    // Never started by setup (or an unreadable record): the start job runs in full and records it again.
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
}

/** @param {string} home @param {Started} started */
export function writeStarted(home, started) {
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  writeFileSync(startedPath(home), `${JSON.stringify(started)}\n`)
}

/**
 * The stack was brought up in this Docker, by whichever command. @param {string} home
 * @param {{ engine: string, dockerHost?: string | null }} runtime
 */
export function recordEngine(home, { engine, dockerHost }) {
  const before = readStarted(home)
  if (before?.engine === engine && before.host === dockerHost) return
  writeStarted(home, { fingerprint: before?.engine === engine ? before.fingerprint : null, engine, host: dockerHost })
}

/**
 * The engine Kovo ran on last; null when none is recorded. Before Kovo first started, that is the one of setup's sandbox step.
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @returns {string | null}
 */
export function lastEngine(home, state) {
  const { runtime } = state.steps
  return startedEngine(home) ?? (runtime.status === 'done' ? /** @type {string | undefined} */ (runtime.details.engine) : null) ?? null
}

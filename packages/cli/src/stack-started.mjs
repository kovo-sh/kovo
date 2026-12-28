// The record of the stack setup's start job last brought up (`<kovoHome>/run/stack-started.json`). `stack-fingerprint.mjs` writes it.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

/** @param {string} home */
export const startedPath = home => join(home, 'run', 'stack-started.json')

/** The sandbox engine that last ran Kovo; null when none is recorded. @param {string} home @returns {string | null} */
export const startedEngine = home => readStarted(home)?.engine ?? null

/** @param {string} home @returns {{ fingerprint: string, engine?: string } | null} no `engine`: an older CLI wrote it */
export function readStarted(home) {
  try {
    return JSON.parse(readFileSync(startedPath(home), 'utf8'))
  } catch (error) {
    // Never started by setup (or an unreadable record): the start job runs in full and records it again.
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
}

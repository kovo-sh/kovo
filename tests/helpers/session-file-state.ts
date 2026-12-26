import assert from 'node:assert/strict'
import { readSessionFileState } from '../../src/server/boundary/custody/vault-credential-files.ts'
import type { MintedPersonaSession } from '../../src/server/boundary/custody/vault.ts'

/** The session the file at `path` holds; fails the test when it holds none. */
export function heldSessionOf(path: string): MintedPersonaSession {
  const state = readSessionFileState(path)
  assert.ok(state.kind === 'held', `session file is ${state.kind}`)
  return state.session
}

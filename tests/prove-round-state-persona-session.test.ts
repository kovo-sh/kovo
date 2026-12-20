/**
 * Rung-1 (<1s) guard for post-merge P0 pmr-fa53611f6761: `RoundState.personaSessionOf` is the round's ONE required
 * per-persona transport session resolver (`roundPersonaSessions`). A host replay (`prepareExchange`) and a script hop
 * of the same persona key the same session whichever path sends first; previously the replay read an optional field
 * whose fallback returned the upstream-login key for a persona with no earlier script hop (role never computed, never
 * registered), so a later script hop of that revoker rode the plain round jar: two credential bindings in one round.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  roundPersonaSessions,
  type RoundSessionPlan,
} from '../src/server/verify/coding-prove/prove-session-lifecycle-custody.ts'

const sessionEnding: RoundSessionPlan = {
  kind: 'session_ending',
  session: 'upstream:r1:1',
  roundJar: 'r1:1',
  lifecycle: { kind: 'session_ending', endingRole: 'revocationEvent', contracts: [] },
}

/** The subject's baseline read is the round's first authenticated hop, so every other persona is a revoker. */
const exchanges = [
  { exchangeId: 'x1', seq: 1, method: 'GET', actorPersona: 'sub' },
] as unknown as readonly RecordedProveExchange[]

/** Shared run personas and no provisioned subject: the structural read order alone decides each role. */
const structural = {
  provenanceOf: () => ({ kind: 'shared' }) as const,
  subjectCustody: () => 'no_provisioned_subject' as const,
}

test('a revoker keyed first by a host replay rides the same session on its later script hop', () => {
  const sessions = roundPersonaSessions(sessionEnding, {
    exchanges: () => exchanges,
    boundRevocationKind: () => 'account_disable',
    ...structural,
  })
  // Host replay first (`prepareExchange` -> `state.personaSessionOf`): the revoker's role is computed and keyed.
  const replay = sessions.sessionOf('owner')
  assert.equal(
    replay,
    'r1:1',
    'an account_disable revoker rides the plain round jar, never a fresh login',
  )
  // The script hop of the same persona (`scopeSessionEndingLogins` send) reuses that exact binding.
  assert.equal(sessions.sessionOf('owner'), replay)
  assert.equal(
    sessions.keyed.get('owner'),
    replay,
    'the replay registered the jar for the round-end release',
  )
  // The subject always rides its own upstream login.
  assert.equal(sessions.sessionOf('sub'), 'upstream:r1:1')
})

test('a persona keyed once never re-keys when the round binds a different revocationKind later', () => {
  let bound: unknown = 'account_disable'
  const sessions = roundPersonaSessions(sessionEnding, {
    exchanges: () => exchanges,
    boundRevocationKind: () => bound,
    ...structural,
  })
  const first = sessions.sessionOf('owner')
  bound = 'logout'
  assert.equal(sessions.sessionOf('owner'), first)
})

test('a session-preserving round keys every persona on the round session', () => {
  const sessions = roundPersonaSessions(
    { kind: 'round_jar', session: 'r1:2' },
    { exchanges: () => exchanges, boundRevocationKind: () => undefined, ...structural },
  )
  assert.equal(sessions.sessionOf('owner'), 'r1:2')
  assert.equal(sessions.sessionOf('sub'), 'r1:2')
  assert.equal(sessions.keyed.size, 0)
})

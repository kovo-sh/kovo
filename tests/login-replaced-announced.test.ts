/**
 * A login that replaces another is announced, whoever made it: an account signed in again on resume or after a scope edit
 * counts as signed in. Twins: a start whose sign-in failed, or that found only a session past its end, heals nothing.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { LAB_ORIGIN } from './helpers/persona-broker-lab.ts'
import { PERIODIC } from './helpers/refresh-trigger.ts'
import { signedInRunLab } from './helpers/signed-in-run-lab.ts'
import { ok } from '../src/server/core/fx/result.ts'

const HEALED = 'broker.persona_auth.healed'
const FENCED = 'refused persona_degraded'

/** Alice's session died and the app let nobody sign in again. */
async function degradedRun(t: TestContext) {
  const lab = await signedInRunLab(t, {
    handles: ['alice'],
    route: ({ isLive }) => ({ status: isLive ? 200 : 401 }),
  })
  assert.equal(await lab.get('alice', '/api/notes'), '200')
  lab.live.clear()
  lab.app.letsIn = false
  assert.match(await lab.get('alice', '/api/notes'), /^401/)
  assert.equal(lab.count('broker.persona_auth.degraded'), 1)
  assert.equal(await lab.get('alice', '/api/notes'), FENCED)
  return lab
}

const threeReads = async (lab: Awaited<ReturnType<typeof degradedRun>>) => [
  await lab.get('alice', '/api/notes'),
  await lab.get('alice', '/api/board'),
  await lab.get('alice', '/api/notes'),
]

test('a run that signs its accounts in again ends their degraded state', async t => {
  const lab = await degradedRun(t)
  lab.app.letsIn = true
  await lab.signIn()
  assert.equal(lab.count(HEALED), 1)
  assert.deepEqual(await threeReads(lab), ['200', '200', '200'])
  const renewals = lab.count('broker.persona_auth.pool_rotation_synced')
  assert.equal(renewals, 0, 'a sign-in is no renewal')
})

test('a login put into an entry that is still there is announced too', async t => {
  const lab = await degradedRun(t)
  lab.live.add('opaque-alice-new')
  const session: MintedPersonaSession = {
    ...{ headerType: 'bearer', value: 'opaque-alice-new', adapterUsed: 'json' },
  }
  const before = lab.pool.generation('alice', lab.runId)
  lab.pool.register('alice', { session, allowlist: [LAB_ORIGIN] }, lab.runId)
  assert.equal(lab.pool.generation('alice', lab.runId), before + 1)
  assert.equal(lab.count(HEALED), 1)
  assert.deepEqual(await threeReads(lab), ['200', '200', '200'])
})

test('twin: a start whose sign-in is refused leaves the account refused', async t => {
  const lab = await degradedRun(t)
  await assert.rejects(lab.signIn())
  assert.equal(lab.count(HEALED), 0)
  assert.match(await lab.get('alice', '/api/notes'), /^refused/)
})

test('twin: a stored session past its end signs nobody in, and its renewal does', async t => {
  const lab = await degradedRun(t)
  let renewed: MintedPersonaSession | null = null
  const session: MintedPersonaSession = {
    ...{ headerType: 'bearer', value: 'opaque-alice-old', adapterUsed: 'json', expiresAt: 1_000 },
  }
  const refresh = async () => {
    if (!renewed) throw new Error('The renewal stored no session.')
    return ok(renewed)
  }
  lab.pool.register('alice', { session, allowlist: [LAB_ORIGIN], refresh }, lab.runId)
  assert.equal(await lab.pool.refresh('alice', PERIODIC, lab.runId), 'failed')
  assert.equal(lab.count(HEALED), 0)
  assert.equal(await lab.get('alice', '/api/notes'), FENCED)

  lab.live.add('opaque-alice-new')
  renewed = { headerType: 'bearer', value: 'opaque-alice-new', adapterUsed: 'json' }
  lab.later()
  assert.equal(await lab.pool.refresh('alice', PERIODIC, lab.runId), 'refreshed')
  assert.equal(lab.count(HEALED), 1)
  assert.deepEqual(await threeReads(lab), ['200', '200', '200'])
})

/**
 * A write is blamed only for the death of a login it can have met: one accepted before the login began is not, whoever
 * sent it. Twins: a write accepted on the login that died is still blamed, and the dead login stays refused.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { signedInRunLab } from './helpers/signed-in-run-lab.ts'

const QUARANTINED = 'broker.session_self_brick_quarantined'

const openRun = async (t: TestContext) => {
  const lab = await signedInRunLab(t, {
    handles: ['alice', 'bob'],
    route: ({ isLive }) => ({ status: isLive ? 200 : 401 }),
  })
  assert.equal(await lab.get('alice', '/api/notes'), '200')
  lab.later(10)
  return lab
}

/** Alice's login dies and the app lets nobody in: refused, and no answer of it counts. */
async function aliceDies(lab: Awaited<ReturnType<typeof openRun>>) {
  lab.later(10)
  for (const token of lab.live) if (token.includes('alice')) lab.live.delete(token)
  lab.app.letsIn = false
  assert.match(await lab.get('alice', '/api/notes'), /^401/)
  assert.equal(await lab.get('alice', '/api/notes'), 'refused persona_degraded')
  assert.equal(lab.count('broker.persona_auth.degraded'), 1)
}

async function everybodySignsIn(lab: Awaited<ReturnType<typeof openRun>>) {
  lab.app.letsIn = true
  lab.later()
  await lab.signIn()
}

for (const writer of ['alice', 'bob']) {
  test(`a write of ${writer} on the login before is not blamed for the death of the next one`, async t => {
    const lab = await openRun(t)
    assert.equal(await lab.save(writer), '200')
    await lab.renew('alice')
    await aliceDies(lab)
    assert.equal(lab.count(QUARANTINED), 0)
    assert.equal(lab.count('broker.persona_credential_died'), 0)
    await everybodySignsIn(lab)
    assert.equal(await lab.save(writer), '200')
  })

  test(`twin: a write of ${writer} on the login that died is blamed`, async t => {
    const lab = await openRun(t)
    await lab.renew('alice')
    assert.equal(await lab.save(writer), '200')
    await aliceDies(lab)
    assert.equal(lab.find(QUARANTINED)?.detail.blamedPersona, writer)
    await everybodySignsIn(lab)
    assert.equal(await lab.save(writer), 'quarantined')
  })
}

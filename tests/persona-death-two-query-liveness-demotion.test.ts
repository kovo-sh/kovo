/**
 * Death corroboration on a one-script app with exactly TWO private pages (real in-process `RequestBroker` + real
 * custody, a table-driven app transport, no network): `?q=home` is the persona's liveness template, `?q=report` starts
 * answering 401. The still-answering `?q=home` is the only witness, so it must be asked before the session is declared
 * dead. When both pages answer 401 the death is still confirmed.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

const HOME = '/index.php?q=home'
const REPORT = '/index.php?q=report'

/** Both pages answered `2xx`, then a mutation succeeded, then every page in `refused` answers the persona 401. */
async function refuseAfterMutation(t: TestContext, refused: readonly string[]) {
  const state = { refused: [] as readonly string[] }
  const lab = personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', 'sid=live')],
    route: req => ({
      status: req.cookie !== 'sid=live' || state.refused.includes(req.pathAndQuery) ? 401 : 200,
    }),
  })
  const send = async (method: 'GET' | 'POST', pathAndQuery: string) => {
    const { status } = await lab.send('member', method, pathAndQuery)
    await tick()
    return status
  }
  assert.equal(await send('GET', HOME), 200)
  assert.equal(await send('GET', REPORT), 200)
  assert.equal(await send('POST', '/save.php'), 200)
  state.refused = refused
  const mark = lab.mark()
  assert.equal(await send('GET', REPORT), 401)
  return { ...lab, send, probed: lab.credentialedSince(mark) }
}

test('one query answering 401 never kills a session its only sibling query still proves alive', async t => {
  const app = await refuseAfterMutation(t, [REPORT])
  assert.equal(app.count('broker.persona_dead'), 0, 'the live session is not declared dead')
  assert.equal(app.count('broker.persona_auth.degraded'), 0)
  assert.equal(app.count('broker.session_self_brick_quarantined'), 0, 'no mutation is blamed')
  assert.ok(app.probed.includes(HOME), 'the sibling query is asked')
  assert.equal(await app.send('GET', HOME), 200, 'the live persona is not fenced')
})

test('clean twin: both queries answering 401 still confirm the death', async t => {
  const app = await refuseAfterMutation(t, [HOME, REPORT])
  assert.equal(app.count('broker.persona_dead'), 1)
  assert.equal(app.count('broker.persona_auth.degraded'), 1)
  assert.equal(app.count('broker.session_self_brick_quarantined'), 1)
})

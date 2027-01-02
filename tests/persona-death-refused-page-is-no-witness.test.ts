/**
 * Two pages lose access one after the other while the session stays valid (in-process, no network). The page refused
 * first already answers 401 for its own reason, so it must not be the only witness asked when the second is refused.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

const PAGES = ['/home', '/profile', '/reports', '/billing']

for (const sessionEnds of [false, true])
  test(`/reports then /billing answer 401, the other pages ${sessionEnds ? 'too: dead' : 'still answer: alive'}`, async t => {
    const refused = new Set<string>()
    const lab = personaBrokerLab(t, {
      personas: [labPersona('member', 'cookie', 'sid=live')],
      route: ({ cookie, pathAndQuery }) => ({
        status: cookie !== 'sid=live' || refused.has(pathAndQuery) ? 401 : 200,
      }),
    })
    const send = async (method: 'GET' | 'POST', path: string) => {
      const { status } = await lab.send('member', method, path)
      await tick()
      return status
    }
    for (const page of PAGES) assert.equal(await send('GET', page), 200)
    assert.equal(await send('POST', '/save'), 200)

    refused.add('/reports')
    assert.equal(await send('GET', '/reports'), 401)
    assert.equal(lab.count('broker.persona_dead'), 0, 'one restricted page never kills the persona')

    for (const page of sessionEnds ? PAGES : ['/billing']) refused.add(page)
    const mark = lab.mark()
    assert.equal(await send('GET', '/billing'), 401)
    const asked = lab.credentialedSince(mark).join(' ')
    const deaths = sessionEnds ? 1 : 0
    assert.equal(lab.count('broker.persona_dead'), deaths, `persona_dead; asked: ${asked}`)
    assert.equal(lab.count('broker.session_self_brick_quarantined'), deaths)
    if (!sessionEnds) {
      assert.equal(await send('GET', '/home'), 200, 'the app still accepts the session')
      assert.equal(await send('GET', '/profile'), 200, 'the app still accepts the session')
    }
  })

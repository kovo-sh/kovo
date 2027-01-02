/**
 * A role change closes two pages at the same moment while the session stays valid (in-process, no network). The first
 * refusal is checked on the newest page that last answered 2xx, which is the other closed page. Two other pages still
 * answer, so the login is alive.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

const PAGES = ['/home', '/profile', '/reports', '/billing']

for (const sessionEnds of [false, true])
  test(`/reports and /billing are refused together, the other pages ${sessionEnds ? 'too: dead' : 'still answer: alive'}`, async t => {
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

    for (const page of sessionEnds ? PAGES : ['/reports', '/billing']) refused.add(page)
    const mark = lab.mark()
    assert.equal(await send('GET', '/reports'), 401)
    const asked = lab.credentialedSince(mark).join(' ')
    const deaths = sessionEnds ? 1 : 0
    assert.equal(lab.count('broker.persona_dead'), deaths, `persona_dead; asked: ${asked}`)
    if (!sessionEnds) assert.equal(await send('GET', '/home'), 200, 'the app accepts the session')
  })

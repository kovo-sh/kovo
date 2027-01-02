/**
 * A death walk cut short by its caller remembers what it asked, but a page that refused during an outage may answer
 * again by the next refusal (in-process, no network; only the wire answers and the caller's signal are faked). A
 * remembered refusal therefore never ends a session unless the page refuses once more. Twins: a session that did end is
 * still found dead, however often the walk is cut short.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { credentialGeneration } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  type LivenessProbeOutcome,
  PersonaAuthCustody,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { LAB_ORIGIN, labPersona } from './helpers/persona-broker-lab.ts'

const REPLY = { headers: {}, body: '{}', mediaType: 'application/json' }

const exchange = (template: string, status: number, startedAt: number): CustodyExchange => ({
  ...{ runKey: 'run', personaKey: 'run\0m', handle: 'm' },
  ...{ persona: labPersona('m', 'bearer', 'tok_mmmmmmmmmmmm'), origin: LAB_ORIGIN },
  ...{ method: 'GET', mutating: false, template, pathAndQuery: template, status, startedAt },
  ...{
    servedGeneration: credentialGeneration(0),
    callerAuthHeaders: [],
    withheldAuthHeaders: [],
    declared: false,
  },
  wireCookies: { sent: new Map(), jarAdopts: false },
})

/** The real custody of a persona that cannot re-mint and has read `pages`, then saved something. */
function custodyOf(pages: readonly string[]) {
  const custody = new PersonaAuthCustody()
  const events: string[] = []
  const asked: string[] = []
  let now = 100
  let left = 0
  let answer: (path: string) => LivenessProbeOutcome = () => 'alive'
  const host: CustodyHost = {
    probe: async t => {
      left -= 1
      if (left < 0) return 'inconclusive'
      asked.push(t.template)
      return answer(t.template)
    },
    probeAnonymous: async () => ({ status: 401, redirect: null, expiry: null }),
    registerSecret: () => assert.fail('no credential is adopted here'),
    event: kind => void events.push(kind),
    reauthSignal: () => new AbortController().signal,
    callerAborted: () => left <= 0,
    now: () => now,
  }
  for (const path of pages) custody.observe(exchange(path, 200, ++now), REPLY, host)
  const save = { ...exchange('/save', 200, ++now), method: 'POST', mutating: true }
  custody.observe(save, REPLY, host)
  return {
    asked,
    /** `path` answers 401; the caller gives up once `answers` pages answered. */
    refuse: async (
      path: string,
      answers: number,
      answerOf: (path: string) => LivenessProbeOutcome,
    ) => {
      left = answers
      answer = answerOf
      const x = exchange(path, 401, ++now)
      await custody.recover(x, 'http_401', undefined, undefined, false, () => {}, host)
    },
    deaths: () => events.filter(kind => kind === 'broker.persona_dead').length,
    quarantined: () => custody.selfBrickDenial('run\0m', 'POST', '/save') !== null,
  }
}

for (const during of ['dead', 'as_signed_out'] as const)
  for (const healed of [true, false])
    test(`/b answered ${during} in a walk cut short; at the next refusal it ${healed ? 'answers: alive' : 'is dead: dead'}`, async () => {
      const app = custodyOf(['/c', '/b', '/a'])
      await app.refuse('/a', 1, () => during)
      assert.deepEqual([app.asked, app.deaths()], [['/b'], 0])
      // /a and /c stay refused for a reason of their own.
      const later = (path: string) => (healed && path === '/b' ? 'alive' : 'dead')
      await app.refuse('/a', Infinity, later)
      assert.deepEqual(app.asked, ['/b', '/c', '/b'])
      assert.deepEqual([app.deaths(), app.quarantined()], healed ? [0, false] : [1, true])
    })

test('the only other page healed after the walk was cut short: alive', async () => {
  const app = custodyOf(['/b', '/a'])
  await app.refuse('/a', 1, () => 'dead')
  await app.refuse('/a', Infinity, () => 'alive')
  assert.deepEqual([app.asked, app.deaths(), app.quarantined()], [['/b', '/b'], 0, false])
})

test('twin: a session that ended is found dead though every walk is cut short, no page asked more than twice', async () => {
  const pages = Array.from({ length: 40 }, (_, i) => `/p${i}`)
  const app = custodyOf(pages)
  // Each refusal gets 7 answers, so no single walk can ask all 39 other pages.
  for (let i = 0; i < pages.length && app.deaths() === 0; i++)
    await app.refuse('/p39', 7, () => 'dead')
  assert.deepEqual([app.deaths(), app.quarantined()], [1, true])
  const times = [...Map.groupBy(app.asked, path => path).values()].map(all => all.length)
  assert.equal(times.length, pages.length - 1, 'every other page was asked')
  assert.ok(Math.max(...times) <= 2)
})

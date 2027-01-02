/**
 * A worker's copy of a persona's session, by the order in which it is logged out, disposed, unregistered and renewed.
 * Each case drives a real pool through its public methods and checks what the copy still serves and answers.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type {
  PersonaSessionClone,
  RenewedSession,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { ok } from '../src/server/core/fx/result.ts'

const APP = 'https://app.example.test'
const session = (sid: string): MintedPersonaSession => ({
  headerType: 'cookie',
  value: `sid=${sid}`,
  adapterUsed: 'json',
})

/** A registered persona, one copy with a cookie of its own, and a renewal that ends when the test says so. */
function lab() {
  const pool = new PersonaSessionPool()
  const renewal = Promise.withResolvers<RenewedSession>()
  let renewals = 0
  pool.register('alice', {
    session: session('shared'),
    allowlist: [APP],
    refresh: () => {
      renewals += 1
      return renewal.promise
    },
  })
  const copy = pool.clone('alice', 'w1')!
  copy.applySetCookie(APP, ['own=1; Path=/'])
  assert.equal(copy.headersFor(APP)?.Cookie, 'sid=shared; own=1')
  return {
    pool,
    copy,
    renew: () => renewal.resolve(ok(session('renewed'))),
    renewals: () => renewals,
  }
}

function assertServesNothing(copy: PersonaSessionClone): void {
  copy.applySetCookie(APP, ['late=1; Path=/'])
  assert.equal(copy.headersFor(APP), null)
  assert.deepEqual(copy.cookiesFor(APP), [])
  assert.equal(copy.storageFor(APP), null)
}

type Step = 'logout' | 'dispose' | 'unregister'
const ENDINGS: readonly { steps: readonly Step[]; loggedOut: boolean }[] = [
  { steps: ['logout'], loggedOut: true },
  { steps: ['logout', 'logout'], loggedOut: true },
  { steps: ['logout', 'dispose'], loggedOut: true },
  { steps: ['logout', 'unregister'], loggedOut: true },
  { steps: ['dispose'], loggedOut: false },
  { steps: ['dispose', 'dispose'], loggedOut: false },
  { steps: ['dispose', 'logout'], loggedOut: true },
  { steps: ['dispose', 'unregister'], loggedOut: false },
  { steps: ['unregister'], loggedOut: false },
  { steps: ['unregister', 'logout'], loggedOut: true },
]

const apply = (pool: PersonaSessionPool, copy: PersonaSessionClone, step: Step): void =>
  step === 'unregister' ? pool.unregister('alice') : copy[step]()

for (const { steps, loggedOut } of ENDINGS) {
  test(`${steps.join(', then ')}: serves nothing and answers ${loggedOut ? 'logged-out' : 'unknown'}`, async () => {
    const { pool, copy, renewals } = lab()
    const sibling = pool.clone('alice', 'w2')!
    for (const step of steps) apply(pool, copy, step)
    assertServesNothing(copy)
    assert.equal(copy.isLoggedOut(), loggedOut)
    assert.equal(await copy.reportUnauthorized(), loggedOut ? 'logged-out' : 'unknown')
    assert.equal(renewals(), 0, 'an ended copy starts no renewal')
    const siblingCookie = steps.includes('unregister') ? undefined : 'sid=shared'
    assert.equal(sibling.headersFor(APP)?.Cookie, siblingCookie)
  })

  if (!steps.includes('unregister'))
    test(`${steps.join(', then ')} while its renewal runs: the renewal still ends as refreshed`, async () => {
      const { pool, copy, renew } = lab()
      const report = copy.reportUnauthorized()
      for (const step of steps) apply(pool, copy, step)
      renew()
      assert.equal(await report, 'refreshed')
      assert.deepEqual([copy.generation, copy.servedGeneration, copy.poolGeneration], [2, 2, 2])
      assert.equal(copy.isLoggedOut(), loggedOut)
      assertServesNothing(copy)
      assert.equal(pool.clone('alice')!.headersFor(APP)?.Cookie, 'sid=renewed')
    })
}

test('an ended copy keeps the generation it last served, until it is asked to follow the pool', () => {
  for (const step of ['logout', 'dispose'] as const) {
    const { pool, copy } = lab()
    copy[step]()
    pool.rotate('alice', session('rotated'))
    assertServesNothing(copy)
    assert.deepEqual([copy.generation, copy.servedGeneration, copy.poolGeneration], [1, 1, 2])
    assert.equal(copy.syncServedGeneration(), 2)
    assert.equal(copy.servedGeneration, 2)
  }
})

test('a cookie set after a renewal joins the new credential, not the cookies from before it', async () => {
  const { copy, renew } = lab()
  const report = copy.reportUnauthorized()
  copy.applySetCookie(APP, ['during=1; Path=/'])
  assert.equal(copy.headersFor(APP)?.Cookie, 'sid=shared; own=1; during=1')
  renew()
  assert.equal(await report, 'refreshed')
  copy.applySetCookie(APP, ['after=1; Path=/'])
  assert.equal(copy.headersFor(APP)?.Cookie, 'sid=renewed; after=1')
})

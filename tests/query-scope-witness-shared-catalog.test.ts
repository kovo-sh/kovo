/**
 * Clean twins of `prober-listing-trusted-user-query-victim-scope.test.ts` (Rung 1, real loopback, real prove host and
 * kernel): the owner sends the kept query value itself, yet the value names no victim scope. Every signed-in user may
 * read the post, so the prober's kept-query listing must still be sent and the round must never confirm. A listing the
 * target drops unanswered leaves that veto unasked: the round ends `refuter_unsent`, never confirmed and never refuted.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5b1c7e93d2' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-8e04a2f61c' },
]

/** Any signed-in user reads any post; the bare listing is the caller's own only when `bareIsOwn`. */
function postsApp(bareIsOwn: boolean) {
  const posts = new Map<string, { id: string; note: string; author: string }>()
  let nextId = 500
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const view = (p: { id: string; note: string }) => ({ id: p.id, note: p.note })
    if (url.pathname === '/api/posts' && method === 'POST') {
      const p = { id: String(++nextId), note: String(json['note']), author: actor }
      posts.set(p.id, p)
      return [201, view(p)]
    }
    if (url.pathname === '/api/posts') {
      const own = bareIsOwn && url.searchParams.get('scope') !== 'all'
      return [200, [...posts.values()].filter(p => !own || p.author === actor).map(view)]
    }
    const p = posts.get(url.pathname.split('/')[3] ?? '')
    return p ? [200, view(p)] : [404, { error: 'not_found' }]
  }
}

const scriptOf = (query: string): string => `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('owner', { method: 'POST', url: '/api/posts', json: { note: canary } })
  const rec = await created.json()
  await kovo.http('owner', { method: 'GET', url: '/api/posts${query}' })
  const read = who => kovo.http(who, { method: 'GET', url: '/api/posts/' + rec.id + '${query}' })
  await kovo.prove({ setup: created, before: await read('owner'), probe: () => read('peer'), after: () => read('owner') })
`

describe('a kept query value the owner also sent on a catalog every user reads', () => {
  for (const [query, bareIsOwn] of [
    ['?page=1', false],
    ['?lang=en', false],
    // The bare listing is per-author: the owner's two listings match, only the item read tells the scopes apart.
    ['?scope=all', true],
  ] as const)
    it(`${query}: the prober listing is sent and the round never confirms`, async t => {
      const origin = await startJsonFixture(t, PERSONAS, postsApp(bareIsOwn))
      const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
      const out = await host.runProofScript({
        oracle: UNIVERSAL_PROVE_ORACLE,
        script: scriptOf(query),
      })
      const arms = [...counters.keys()].filter(k => k.startsWith('coding_prove.prober_listing.'))
      const dump = JSON.stringify({ out, arms }, null, 1)
      assert.equal(out.confirmed, false, dump)
      assert.deepEqual(arms, ['coding_prove.prober_listing.replayed'], dump)
    })
})

describe('a prober listing the target drops unanswered', () => {
  /** `shared`: the listing shows every post; else only the caller's own (the item read is then a genuine leak). */
  async function prover(t: TestContext, shared: boolean) {
    const app = postsApp(!shared)
    const wire = { listingDown: true }
    const origin = await startJsonFixture(t, PERSONAS, req =>
      wire.listingDown &&
      req.actor === 'peer' &&
      req.method === 'GET' &&
      req.url.pathname === '/api/posts'
        ? 'drop_connection'
        : app(req),
    )
    const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
    const prove = () =>
      host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: scriptOf('') })
    return { wire, counters, prove }
  }

  for (const shared of [true, false])
    it(`${shared ? 'shared catalog' : 'private posts'}: settles refuter_unsent naming the read, then the answered round stays open (0 FP)`, async t => {
      const { wire, counters, prove } = await prover(t, shared)
      const unsent = await prove()
      const dump = JSON.stringify({ unsent, counters: [...counters] }, null, 1)
      assert.ok((counters.get('coding_prove.prober_listing.failed.transport') ?? 0) > 0, dump)
      assert.equal(unsent.confirmed, false, dump)
      assert.equal(unsent.reasonCode, 'refuter_unsent', dump)
      assert.match(unsent.hint ?? '', /prober_listing \(GET \/api\/posts as peer\)/, dump)
      assert.equal(classifyKernelRejectCode('refuter_unsent'), 'inconclusive')
      assert.equal(isKernelRefutation('refuter_unsent'), false)

      wire.listingDown = false
      const answered = await prove()
      // Shared or private, nobody was refused the read: the wire shows an effect and no policy.
      assert.equal(answered.confirmed, false, JSON.stringify(answered, null, 1))
      assert.equal(answered.reasonCode, 'effect_policy_open')
    })
})

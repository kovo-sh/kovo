/**
 * Harmless stories of the retired access rule about deletes and commands, told to the rule a scan uses today
 * (`tenancy_canary`, its database and state-change readings). Real 127.0.0.1 apps, proof scripts, host and kernel; each
 * script runs once on the harmless case and once with the real bug, which confirms.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { prove as proveOnDatabase, probeOf, readAs } from './helpers/db-bracket-peer-loopback.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

describe('a deleted record', () => {
  /** Bob plants a record; then Alice deletes the one `author` made, and Bob's reads of it turn into a 404. */
  const script = (author: 'alice' | 'bob'): string => `
    const make = (who, title) => kovo.user(who).fetch('/r', { method: 'POST', json: { title } })
    const planted = await kovo.control('victimSetup', () => make('bob', kovo.mint('victimCanary')))
    const made = ${author === 'bob' ? 'planted' : "await make('alice', 'mine')"}
    const url = '/r/' + (await made.json()).id
    ${readAs('beforeRead')}
    ${probeOf('DELETE', '{}')}
    ${readAs('afterRead')}
  `
  for (const [name, author] of [
    ['harmless: its author removes it (r305-c60-36ccd3e148-owner-delete-shared-fp)', 'alice'],
    ['bug: another tenant removes it', 'bob'],
  ] as const)
    test(name, async t => {
      const r = await proveOnDatabase(t, 'peer_denied', 'delete', () => script(author))
      assert.equal(r.out.confirmed, author === 'bob', r.dump)
      assert.ok(r.toProbe.at(-1)?.moved, 'the delete really removed the record')
    })
})

const persona = (handle: string): LoopbackPersona => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
})
const PERSONAS = ['alice', 'bob', 'carol'].map(persona)

/** Orders a tenant approves with a command. `repeat`: how the app answers a second approval of one order. */
function ordersApp(repeat: FixtureReply) {
  const orders = new Map<string, { id: string; tenant: string; title: string; status: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const id = url.pathname.split('/')[2]
    const tenant = `tenant-${actor}`
    if (id === undefined) {
      const title = String(json['title'])
      const made = { id: randomUUID(), tenant, title, status: 'pending' }
      orders.set(made.id, made)
      return [201, made]
    }
    const order = orders.get(id)
    if (order === undefined) return [404, { error: 'not_found' }]
    const own = order.tenant === tenant
    // Only Alice's tenant gets past the check of a command.
    if (!own && (method === 'GET' || actor === 'carol')) return [403, { error: 'forbidden' }]
    if (method === 'GET') return [200, order]
    if (order.status === 'approved') return repeat
    order.status = 'approved'
    return [200, { id, status: order.status }]
  }
}
const COMMAND = `
  const approve = { method: 'PATCH', json: { action: 'approve' } }
  const make = async (who, title) => '/orders/' +
    (await (await kovo.user(who).fetch('/orders', { method: 'POST', json: { title } })).json()).id
  await kovo.user('carol').fetch(await make('carol', 'own'), approve)
  const twice = await make('bob', 'twice')
  await kovo.user('bob').fetch(twice)
  for (let i = 0; i < 2; i++) {
    await kovo.user('bob').fetch(twice, approve)
    await kovo.user('bob').fetch(twice)
  }
  const made = await kovo.control('victimSetup', () => kovo.user('bob').fetch('/orders', {
    method: 'POST', json: { title: kovo.mint('victimCanary') } }))
  const url = '/orders/' + (await made.json()).id
  ${readAs('beforeRead')}
  await kovo.probe(() => kovo.user('alice').fetch(url, approve))
  ${readAs('afterRead')}
`

describe('a command the owner repeats on a record of their own', () => {
  const run = async (t: TestContext, repeat: FixtureReply) => {
    const origin = await startJsonFixture(t, PERSONAS, ordersApp(repeat))
    const { host } = loopbackProveHost(t, origin, PERSONAS)
    return host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script: COMMAND })
  }
  test('a 412 for a stale version shows no one-way state (r305-dj3-s3-kernel-terminal-action-binding-8e1c2bd59ca3-fp)', async t => {
    const out = await run(t, [412, { error: 'stale_version' }])
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
  test('bug: the repeat is served like the first, and another tenant may send the command', async t => {
    const out = await run(t, [200, { status: 'approved' }])
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

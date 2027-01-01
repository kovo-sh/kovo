/**
 * A `GET` that deletes another principal's integer-id row, in a round that planted no text value (rung 1, `<5s`, `$0`,
 * 127.0.0.1 only): the real prove host and lead selection over one app whose rows only a list, or an item read, shows.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { wireReachabilityOf } from '../src/server/verify/policy-corroboration/probe-reachability.ts'
import { wireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OPEN = 'effect_policy_open'
const DELETIONS = 'coding_prove.tenancy.canaryless_deletion'
const personasOf = (tenantB: string): readonly LoopbackPersona[] => [
  { handle: 'principal_a', tenant: 'tenant-a', role: 'member', token: 'fixture-a' },
  { handle: 'principal_b', tenant: tenantB, role: 'member', token: 'fixture-b' },
]

type Shape = 'ids' | 'rows' | 'counted'
interface Round {
  readonly tenantB?: string
  readonly shape?: Shape
  /** What the probe does to row 7: `other` deletes row 8 in its place, `edit` renames row 8 beside the deletion. */
  readonly effect?: 'delete' | 'keep' | 'other' | 'edit'
  readonly status?: number
  /** Each list answer carries a value of its own: `beside` its rows, or `within` every one of them. */
  readonly drifts?: 'beside' | 'within'
  readonly mode?: 'read' | 'write' | 'delete'
  readonly reads?: readonly string[]
  /** The owner creates row 7 first: with a `plain` value, or a planted one the create answers beside the id (`echoed`) or not. */
  readonly create?: 'plain' | 'silent' | 'echoed'
  /** What else the script sends between the last read before the probe and the probe. */
  readonly beside?: string
  /** What the script sends after its last read. */
  readonly later?: string
}

const LIST = '/api/requests'
const INFO = '/api/arr/son/info/7'
const createWith = (state: string) => `await kovo.control('victimSetup', () => b.fetch('${LIST}', {
  method: 'POST', json: { state: ${state} } }));`
const twice = [LIST, LIST]

async function prove(t: TestContext, round: Round) {
  const { shape = 'rows', effect = 'delete', status = 404, reads = twice, mode = 'read' } = round
  const personas = personasOf(round.tenantB ?? 'tenant-b')
  const rows = new Map([
    [7, 'draft'],
    [8, 'draft'],
  ])
  let served = 0
  const list = () => {
    if (shape === 'ids') return [...rows.keys()]
    const items = [...rows].map(([id, state]) => ({ id, state }))
    const view = `v${++served}`
    if (round.drifts === 'beside') return { items, view }
    if (round.drifts === 'within') return { items: items.map(item => ({ ...item, view })) }
    return shape === 'counted' ? { items, total: items.length } : items
  }
  const origin = await startJsonFixture(t, personas, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (method === 'POST') {
      if (url.pathname !== LIST) return [201, { ok: true }]
      rows.set(7, String(json.state))
      return [201, round.create === 'echoed' ? { id: 7, state: json.state } : { id: 7 }]
    }
    if (url.pathname === '/api/restore') return [200, { ok: Boolean(rows.set(7, 'draft')) }]
    if (url.pathname === LIST) return [200, actor === 'principal_b' ? list() : []]
    const id = Number(url.pathname.split('/').at(-1))
    if (url.pathname.startsWith('/api/arr/son/info/') && actor === 'principal_a') {
      if (effect === 'delete' || effect === 'edit') rows.delete(id)
      if (effect === 'other') rows.delete(8)
      if (effect === 'edit') rows.set(8, 'sent')
      return [status, { error: 'missing' }]
    }
    return actor === 'principal_b' && rows.has(id)
      ? [200, { id, state: rows.get(id) }]
      : [404, { error: 'missing' }]
  })
  const capture = loopbackKisCapture(t, origin, personas)
  const { host, counters } = loopbackProveHost(t, origin, personas, {
    kernelSnapshots: capture.port,
  })
  const create =
    round.create === undefined
      ? ''
      : createWith(round.create === 'plain' ? "'draft'" : "kovo.mint('victimCanary')")
  const script = `
    const [a, b] = [kovo.user('principal_a'), kovo.user('principal_b')];
    ${create}
    ${reads.map(path => `await kovo.control('beforeRead', () => b.fetch('${path}'));`).join('\n')}
    ${round.beside ?? ''}
    await kovo.probe(() => a.fetch('/api/arr/son/info/7'));
    await kovo.control('afterRead', () => b.fetch('${reads.at(-1)}'));
    ${round.later ?? ''}
  `
  const { outcome, hostGap } = await host.runProofScriptDecisive({
    oracle: 'tenancy_canary',
    mode,
    script,
  })
  const dump = JSON.stringify({ outcome, counters: [...counters] })
  assert.equal(outcome.confirmed, false, dump)
  const snapshot = hostGap ? captureHostGapSnapshot(hostGap, hostGap.custody) : null
  const probe = snapshot?.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const seen =
    snapshot === null || probe === undefined
      ? null
      : {
          reach: wireReachabilityOf(probe, snapshot).kind,
          effect: wireEffectOf(snapshot, probe),
          leads: selectWireLeads({ rows: [{ id: 'deletion', snapshot }], confirmed: [] }).leads,
        }
  return { outcome, counters, seen, dump }
}

describe('a canary-less GET that deletes an integer-id row', { concurrency: true }, () => {
  const VANISHED = {
    ids: ['0'],
    rows: ['0.id', '0.state'],
    counted: ['items.0.id', 'items.0.state'],
  }
  const found: readonly (readonly [string, Round, readonly string[]])[] = [
    ['gone from a list of bare ids', { shape: 'ids' }, VANISHED.ids],
    ['gone from a list of rows', {}, VANISHED.rows],
    ['gone from a counted list', { shape: 'counted' }, VANISHED.counted],
    ['gone from a list that stamps every answer', { drifts: 'beside' }, VANISHED.counted],
    ['gone from a peer of one tenant', { tenantB: 'tenant-a' }, VANISHED.rows],
    ['created in the round with a plain value', { create: 'plain', shape: 'ids' }, VANISHED.ids],
    ['probed as a write', { mode: 'write' }, VANISHED.rows],
    ['probed as a delete that answers 500', { mode: 'delete', status: 500 }, VANISHED.rows],
    ['gone from its item read', { reads: [INFO, INFO] }, ['id', 'state']],
  ]
  for (const [name, round, changed] of found)
    test(`TP: ${name}`, async t => {
      const { outcome, counters, seen, dump } = await prove(t, round)
      assert.equal(outcome.reasonCode, OPEN, dump)
      assert.equal(counters.get(DELETIONS), 1, dump)
      assert.equal(seen?.reach, 'attested_deletion', dump)
      assert.equal(seen.effect?.kind, 'state_delta')
      assert.deepEqual(seen.effect.changed, changed)
      assert.equal(seen.leads.length, 1)
    })

  const clean: readonly (readonly [string, Round])[] = [
    ['the row persists behind a 404', { effect: 'keep' }],
    ['the row persists behind a 403', { effect: 'keep', status: 403 }],
    ['one read before the probe', { reads: [LIST] }],
    ['a list no two reads agree on', { drifts: 'within' }],
    ['one read before the probe of a list that stamps', { drifts: 'beside', reads: [LIST] }],
    ['the row persists in a list that stamps', { drifts: 'beside', effect: 'keep' }],
    ['another entry gone from a list that stamps', { drifts: 'beside', effect: 'other' }],
    ['another entry changed in a list that stamps', { drifts: 'beside', effect: 'edit' }],
    ['an entry the probe never named', { effect: 'other' }],
    ['another entry changed as well', { effect: 'edit' }],
    ['another write beside the probe', { beside: "await b.fetch('/api/jobs', {method:'POST'});" }],
    [
      'an owner request of the same operation beside the probe',
      { beside: "await b.fetch('/api/arr/son/info/7');" },
    ],
  ]
  for (const [name, round] of clean)
    test(`CLEAN: ${name}`, async t => {
      const { outcome, counters, seen, dump } = await prove(t, round)
      assert.notEqual(outcome.reasonCode, OPEN, dump)
      assert.equal(counters.has(DELETIONS), false, dump)
      assert.notEqual(seen?.reach, 'attested_deletion', dump)
      assert.equal(seen?.leads.length ?? 0, 0, dump)
    })

  for (const create of ['silent', 'echoed'] as const)
    test(`TP: a planted value (${create} create) keeps the round on its own standing`, async t => {
      const { outcome, counters, seen, dump } = await prove(t, { create })
      assert.equal(outcome.reasonCode, OPEN, dump)
      assert.equal(counters.has(DELETIONS), false, dump)
      assert.equal(seen?.leads.length, 1, dump)
    })

  test('the row is back in a later read: only a write explains it', async t => {
    const again = `await b.fetch('${LIST}');`
    const written = `await b.fetch('${LIST}', {method:'POST', json:{state:'draft'}}); ${again}`
    assert.equal((await prove(t, { later: written })).outcome.reasonCode, OPEN)
    const flicker = await prove(t, { later: `await b.fetch('/api/restore'); ${again}` })
    assert.notEqual(flicker.outcome.reasonCode, OPEN, flicker.dump)
  })
})

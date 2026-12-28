/**
 * Near misses of the counterparty witness (rung 1, pure, `<1s`): each clean round differs from a witnessed one by a
 * single recorded fact, so a relaxed comparison (per-request leaves, role line, write custody) never credits own data.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

interface Who {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const ACTOR: Who = { persona: 'actor', tenant: 'tenant-a', role: 'member' }
const OWNER: Who = { persona: 'owner', tenant: 'tenant-b', role: 'member' }
const ADMIN: Who = { persona: 'admin', tenant: 'tenant-a', role: 'admin' }
const VIEWER: Who = { persona: 'viewer', tenant: 'tenant-a', role: 'viewer' }

type Step = Pick<KisFact, 'method' | 'path' | 'status'> & Partial<KisFact> & { readonly who: Who }
const get = (who: Who, path: string, body: unknown, query: Record<string, string> = {}): Step => ({
  who,
  method: 'GET',
  path,
  query,
  status: 200,
  responseBody: JSON.stringify(body),
  responseJson: body,
})
const post = (who: Who, requestBody: unknown, status = 201): Step => ({
  who,
  method: 'POST',
  path: '/api/records',
  requestBody,
  status,
  responseJson: { ok: true },
})

/** The witness of the last step, the steps recorded in order. */
function witnessOf(...steps: readonly Step[]) {
  const facts = steps.map(({ who, ...over }, i): KisFact => ({
    exchangeId: `x${i}`,
    seq: i,
    origin: 'http://app-a.test',
    requestHeaders: {},
    actorPersona: who.persona,
    actorTenant: who.tenant,
    actorRole: who.role,
    isAnonymous: false,
    ...over,
  }))
  const probe = facts.at(-1)!
  return counterpartyWitnessOf(exportSnapshotOf(facts, probe.exchangeId), probe)
}
const at = (second: number): string => `2026-01-05T10:00:0${second}Z`

describe('per-request leaves of the same object', () => {
  const invoice = (id: string, customer: string, over: object) => ({ id, customer, ...over })
  const path = '/api/invoices/inv_42'

  test('a request id one principal saw change between two equal requests is per-request', () => {
    const acme = (requestId: string) => invoice('inv_42', 'Acme Holdings', { requestId })
    const theirs = get(OWNER, path, acme('q-aa'))
    const probe = get(ACTOR, path, acme('q-cc'))
    assert.equal(witnessOf(theirs, get(OWNER, path, acme('q-bb')), probe), 'same_object_served')
    assert.equal(witnessOf(theirs, probe), null, 'nothing attests the leaf as per-request')
    assert.equal(
      witnessOf(theirs, post(OWNER, { note: 'edit' }), get(OWNER, path, acme('q-bb')), probe),
      null,
      'a write between the two reads may have changed the object',
    )
  })

  const list = '/api/items'
  const asked = { user: 'owner' }
  const view = (title: string, status: string, second: number) => ({
    rows: [{ title, status }],
    generatedAt: at(second),
  })

  test('an ignored selector serving another page of own rows shares only a status', () => {
    assert.equal(
      witnessOf(
        get(OWNER, list, view('Their memo', 'archived', 0), asked),
        get(ACTOR, list, view('Own memo', 'open', 1), { page: '2' }),
        get(ACTOR, list, view('Own older memo', 'archived', 2), asked),
      ),
      null,
    )
  })

  test('a clock does not excuse a view the actor itself changed since its baseline', () => {
    const row = (status: string, second: number) => ({ rows: [{ status, createdAt: at(second) }] })
    const steps = [
      get(OWNER, list, row('open', 0), asked),
      get(ACTOR, list, row('archived', 1)),
      get(ACTOR, list, row('open', 4), asked),
    ] as const
    assert.equal(witnessOf(...steps), 'same_object_served')
    assert.equal(witnessOf(steps[0], steps[1], post(ACTOR, {}), steps[2]), null)
  })

  test('a baseline sealed as a null JSON value with no body text is unreadable, unlike an empty list', () => {
    const rows = [{ title: 'Their memo' }]
    const round = (baseline: Step) =>
      witnessOf(get(OWNER, list, rows, asked), baseline, get(ACTOR, list, rows, asked))
    assert.equal(round(get(ACTOR, list, [])), 'same_object_served')
    const { responseBody: _, ...bodiless } = get(ACTOR, list, null)
    assert.equal(round(bodiless), null)
  })

  test('two empty views answered in the same second share only their clock', () => {
    const empty = (second: number) => ({ rows: [], generatedAt: at(second) })
    assert.equal(
      witnessOf(
        get(OWNER, list, empty(4), asked),
        get(ACTOR, list, empty(1)),
        get(ACTOR, list, empty(4), asked),
      ),
      null,
    )
  })
})

describe('a foreign read with no actor baseline', () => {
  const memo = { id: 42, title: 'Globex merger memo' }
  const byPath = '/api/records/42'
  const round = (path: string, query: Record<string, string>, theirs: object, mine: object) =>
    witnessOf(get(OWNER, path, theirs, query), get(ACTOR, path, mine, query))

  test('a path id names the object, whatever filter or format argument rides along', () => {
    assert.equal(round(byPath, {}, memo, memo), 'same_object_served')
    assert.equal(
      round(byPath, { format: 'full', archived: 'false' }, memo, memo),
      'same_object_served',
    )
  })

  test('an argument that alone selects the object still needs the baseline', () => {
    const list = '/api/records'
    assert.equal(round(list, { id: '42' }, memo, memo), null)
    const asked = { id: '42' }
    assert.equal(
      witnessOf(get(OWNER, list, memo, asked), get(ACTOR, list, []), get(ACTOR, list, memo, asked)),
      'same_object_served',
    )
  })

  test('an id-shaped segment does not excuse two matching empty views under an ignored selector', () => {
    const report = '/api/reports/202601'
    const asked = { account: 'owner' }
    const empties: Record<string, object> = {
      'a count': { rows: [], total: 0 },
      'a status label': { rows: [], status: 'ready' },
      'a label and no list': { total: 0, status: 'ready' },
      'the period and a label': { period: 202601, rows: [], status: 'ready' },
      'the period, a count and a flag': { period: 202601, total: 0, hasMore: false },
    }
    for (const [name, empty] of Object.entries(empties))
      assert.equal(round(report, asked, empty, empty), null, name)
    // The noisy true positive beside them: the record itself, nested under its id, with counts and flags around it.
    const record = {
      data: { id: 42, attributes: { title: 'Globex merger memo' } },
      total: 1,
      ok: true,
    }
    assert.equal(round('/api/orgs/7/records/42', asked, record, record), 'same_object_served')
    // An own baseline that lacks the leaves still settles a body that does not state the path id.
    const rows = { rows: [{ title: 'Globex merger memo' }] }
    assert.equal(round(report, asked, rows, rows), null)
    assert.equal(
      witnessOf(
        get(OWNER, report, rows, asked),
        get(ACTOR, '/api/reports/202512', { rows: [] }),
        get(ACTOR, report, rows, asked),
      ),
      'same_object_served',
    )
  })

  test('an empty side field of the record the path id names does not make it an empty view', () => {
    const asked = { format: 'full' }
    const sideFields = { tags: [], attachments: [], metadata: {} }
    for (const body of [
      { ...memo, ...sideFields },
      { data: { ...memo, author: { name: 'Ines Okafor', badges: [] } }, total: 1 },
    ])
      assert.equal(round(byPath, asked, body, body), 'same_object_served')
    // The clean twins: the empty list is beside the record that states the id, or the record holds no text of its own.
    const report = '/api/reports/202601'
    for (const empty of [
      { period: { id: 202601, name: 'January' }, rows: [] },
      { id: 202601, rows: [], total: 0 },
      { id: 7, rows: [], period: { id: 202601, name: 'January' } },
      { period: 202601, status: 'ready', page: { rows: [] } },
    ])
      assert.equal(round(report, { account: 'owner' }, empty, empty), null, JSON.stringify(empty))
  })

  test('rows of a child collection need not repeat the parent id; an empty child view is still no witness', () => {
    const path = '/api/users/17/invoices'
    const asked = { page: '1' }
    const rows = [
      { id: 'inv_42', title: 'Globex merger memo', tags: [] },
      { id: 'inv_43', title: 'Board travel booking', tags: ['travel'] },
    ]
    for (const body of [rows, { invoices: rows, total: 2 }])
      assert.equal(round(path, asked, body, body), 'same_object_served')
    assert.equal(round(path, asked, rows, [{ ...rows[0], title: 'Lunch menu' }, rows[1]!]), null)
    // The clean twins: a period as the parent and two callers' own empty views under an ignored selector.
    const report = '/api/periods/202601/report'
    for (const empty of [
      { rows: [], total: 0, status: 'ready' },
      { total: 0, status: 'ready' },
      { rows: [], total: 3, status: 'ready' },
      { columns: [{ id: 'title', label: 'Title' }], rows: [] },
      { columns: [{ id: 1, label: 'Title' }], rows: [] },
      { buckets: [{ id: 'open', label: 'Open now', count: 0 }] },
      { buckets: [{ label: 'Open now', count: 0 }] },
    ])
      assert.equal(round(report, { account: 'owner' }, empty, empty), null, JSON.stringify(empty))
  })

  test('a path id excuses no other body, no other path id, no refusal and no same-tenant reader', () => {
    const asked = { format: 'full' }
    const probe = get(ACTOR, byPath, memo, asked)
    assert.equal(round(byPath, asked, memo, { id: 42, title: 'Lunch menu' }), null)
    assert.equal(witnessOf(get(OWNER, '/api/records/43', memo, asked), probe), null)
    assert.equal(witnessOf({ ...get(OWNER, byPath, memo, asked), status: 403 }, probe), null)
    assert.equal(witnessOf(get(ADMIN, byPath, memo, asked), probe), null)
  })
})

describe('role line of a request that names no object', () => {
  const path = '/api/admin/audit-log'
  const log = { entries: [{ actor: 'Ines Okafor', action: 'role changed' }] }
  const refused = (who: Who, status = 403): Step => ({ who, method: 'GET', path, status })

  /** Two reads that rank `who` above the actor on the wire. */
  const ranks = (who: Who): readonly Step[] => [
    get(who, '/api/admin/keys', { keys: 3 }),
    { who: ACTOR, method: 'GET', path: '/api/admin/keys', status: 403 },
  ]

  test('needs a refused same-tenant principal and a reader the wire ranks above the actor', () => {
    const probe = get(ACTOR, path, log)
    // The config role decides nothing either way.
    for (const role of ['admin', 'member', 'viewer']) {
      const reader = { ...ADMIN, role }
      const served = get(reader, path, log)
      const round = [...ranks(reader), served, refused(VIEWER), probe]
      assert.equal(witnessOf(...round), 'same_object_served', role)
      assert.equal(witnessOf(served, refused(VIEWER), probe), null, `${role}: unranked`)
    }
    const read = [...ranks(ADMIN), get(ADMIN, path, log)]
    assert.equal(witnessOf(...read, probe), null)
    assert.equal(witnessOf(...read, refused(VIEWER, 401), probe), null)
    const refusedWrite: Step = { ...refused(VIEWER), method: 'POST' }
    assert.equal(witnessOf(...read, refusedWrite, probe), null, 'another operation')
  })

  test('a read that names an object, a write, or an answer both principals got ranks nobody', () => {
    const [served, denied] = ranks(ADMIN) as [Step, Step]
    const round = [get(ADMIN, path, log), refused(VIEWER), get(ACTOR, path, log)]
    const near: Record<string, readonly Step[]> = {
      'own object': [served, denied].map(s => ({ ...s, path: '/api/users/2' })),
      selector: [served, denied].map(s => ({ ...s, query: { user: '2' } })),
      write: [served, denied].map(s => ({ ...s, method: 'POST' })),
      'lapsed session': [served, { ...denied, status: 401 }],
      mutual: [served, denied, { ...denied, who: ADMIN }, { ...served, who: ACTOR }],
      'another origin': [served, denied].map(s => ({ ...s, origin: 'http://app-b.test' })),
    }
    for (const [name, steps] of Object.entries(near))
      assert.equal(witnessOf(...steps, ...round), null, name)
  })

  test('two empty logs, or entries the actor wrote, are not another principal data', () => {
    const empty = { entries: [], total: 0 }
    assert.equal(
      witnessOf(...ranks(ADMIN), get(ADMIN, path, empty), refused(VIEWER), get(ACTOR, path, empty)),
      null,
    )
    const mine = { entries: [{ title: 'Lunch menu' }] }
    assert.equal(
      witnessOf(
        ...ranks(ADMIN),
        post(ACTOR, { title: 'Lunch menu' }),
        get(ADMIN, path, mine),
        refused(VIEWER),
        get(ACTOR, path, mine),
      ),
      null,
    )
  })
})

describe('write custody of a counterparty value', () => {
  const list = '/api/items'
  const round = (between: readonly Step[], served: object) =>
    witnessOf(
      post(OWNER, { title: 'Globex merger memo', status: 'open' }),
      get(ACTOR, list, []),
      ...between,
      get(ACTOR, list, [served], { user: 'owner' }),
    )
  const ownRow = { title: 'Lunch menu', status: 'open' }

  test('a write that leaves the field out, blank or out of one batch row may default it', () => {
    const writes = [
      { title: 'Lunch menu' },
      { title: 'Lunch menu', status: '' },
      { title: 'Lunch menu', status: null },
    ]
    for (const body of writes) assert.equal(round([post(ACTOR, body)], ownRow), null)
    const batch = [{ title: 'Lunch menu' }, { title: 'Tea list', status: 'draft' }]
    assert.equal(
      witnessOf(
        post(OWNER, { records: [{ title: 'Globex merger memo', status: 'open' }] }),
        get(ACTOR, list, []),
        post(ACTOR, { records: batch }),
        get(ACTOR, list, [ownRow], { user: 'owner' }),
      ),
      null,
    )
  })

  test('a same-tenant peer write may default it too; a refused or foreign write may not', () => {
    const theirs = { title: 'Globex merger memo', status: 'open' }
    assert.equal(round([post(ADMIN, { title: 'Lunch menu' })], ownRow), null)
    assert.equal(round([post(ACTOR, { note: 'x' }, 422)], theirs), 'counterparty_written_value')
    assert.equal(round([post(OWNER, { note: 'x' })], theirs), 'counterparty_written_value')
  })

  test('a value written only after the probe was not served by it', () => {
    const probe = get(ACTOR, list, [ownRow], { user: 'owner' })
    const facts = [probe, post(OWNER, { status: 'open' }), get(ACTOR, list, [])].map(
      ({ who, ...over }, i): KisFact => ({
        exchangeId: `x${i}`,
        seq: i,
        origin: 'http://app-a.test',
        actorPersona: who.persona,
        actorTenant: who.tenant,
        actorRole: who.role,
        ...over,
      }),
    )
    assert.equal(counterpartyWitnessOf(exportSnapshotOf(facts, 'x0'), facts[0]!), null)
  })
})

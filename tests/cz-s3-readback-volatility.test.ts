/**
 * An owner's list that stamps every answer anew still shows that another tenant deleted one of its entries (rung 1, `<5s`,
 * `$0`, 127.0.0.1 only):
 *   A. which differences between repeated reads are drift, and which are another state;
 *   B. the production prove host, broker and sealed capsule over an app whose list carries a clock and a request id;
 *   C. the same capsule with one fact changed: everything else that may explain the change keeps it uncredited;
 *   D. the advice and the reject code name what the round really lacks.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { lostNamedEntry } from '../src/server/verify/policy-corroboration/collection-delta.ts'
import { counterpartyDeletionOf } from '../src/server/verify/policy-corroboration/counterparty-deletion.ts'
import { readbackDeltaOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import { measuredDriftOf } from '../src/server/verify/policy-corroboration/settled-view.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member' },
  token: `sess-${handle}-2f9c61d07a`,
}))

describe('A. what drifts between repeated reads', () => {
  const row = { id: 'n-1', name: 'plan' }

  test('scalars beside the lists drift, whatever their name, and are blanked in every view', () => {
    const drift = measuredDriftOf({ meta: { q: 'c', v: 1 }, rows: [row] }, [
      { meta: { q: 'a', v: 1 }, rows: [row] },
      { meta: { q: 'b', v: 1 }, rows: [row] },
    ])
    assert.equal(drift?.isNone, false)
    assert.deepEqual(drift.settle({ meta: { q: 'd', v: 2 }, rows: [] }), {
      ...{ meta: { q: null, v: 2 }, rows: [] },
    })
    assert.deepEqual(drift.settle({ meta: {}, rows: [] }), { meta: {}, rows: [] }, 'not invented')
    assert.equal(measuredDriftOf({ a: 1 }, [{ a: 1 }])?.isNone, true)
  })

  test('another shape, or any difference within a list, is another state', () => {
    for (const [a, b] of [
      [{ at: 1 }, { at: 1, more: 2 }],
      [{ at: 1 }, { on: 1 }],
      [{ rows: [row] }, { rows: [row, row] }],
      [{ rows: [{ ...row, seen: 1 }] }, { rows: [{ ...row, seen: 2 }] }],
      [{ at: 1 }, { at: { s: 1 } }],
      [{ at: 1 }, undefined],
      ['a', 'b'],
    ])
      assert.equal(measuredDriftOf(a, [b]), null, JSON.stringify([a, b]))
  })
})

/** Any signed-in caller deletes any note; the list of a caller's own notes stamps a fresh clock and request id. */
async function prove(t: TestContext, reads: 'twice' | 'once' = 'twice') {
  let [ids, asked] = [0, 0]
  const notes = new Map<string, { readonly owner: string; readonly name: string }>()
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'POST') {
      const id = `n-${4100 + ++ids}`
      notes.set(id, { owner: actor, name: String(json.name) })
      return [200, { id }]
    }
    if (method === 'DELETE') {
      notes.delete(url.pathname.split('/')[3]!)
      return [200, { ok: true }]
    }
    const rows = [...notes].flatMap(([id, n]) => (n.owner === actor ? [{ id, name: n.name }] : []))
    asked += 1
    const stamps = { servedAt: Date.UTC(2026, 0, 1) + asked * 17, trace: `t-${asked * 7919}` }
    return [200, { ...stamps, count: rows.length, rows }]
  })
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, {
    ...{ oracle: 'tenancy_canary', mode: 'delete' },
    script: `
      const make = async (who, name) =>
        (await (await kovo.user(who).fetch('/api/notes', { method: 'POST', json: { name } })).json()).id;
      const drop = (who, id) => kovo.user(who).fetch('/api/notes/' + id, { method: 'DELETE' });
      const list = () => kovo.user('bob').fetch('/api/notes');
      await make('bob', 'kept');
      const id = await make('bob', String(kovo.mint('victimCanary')));
      await list();
      ${reads === 'twice' ? 'await list();' : ''}
      await drop('anonymous', id);
      await kovo.probe(() => drop('alice', id));
      await list();`,
  })
  const dump = JSON.stringify([out, [...counters], kis.failures])
  assert.deepEqual(kis.failures, [], dump)
  const sealed = kis.rows.map(r => kis.read(r) ?? assert.fail('an unreadable capsule'))
  const snapshot = sealed.find(s => s.facts.some(f => f.exchangeId === s.claims.probe))
  return { out, dump, snapshot: snapshot ?? assert.fail(dump) }
}

const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe) ?? assert.fail('no probe')
const deltaOf = (s: KernelInputSnapshotV1) => readbackDeltaOf(s, probeOf(s))
const listsOf = (s: KernelInputSnapshotV1) =>
  s.facts.filter(f => f.method === 'GET' && f.actorPersona === 'bob')
const refusedOf = (s: KernelInputSnapshotV1) =>
  s.facts.find(f => f.status === 401) ?? assert.fail('no anonymous control')
const withFact = (
  s: KernelInputSnapshotV1,
  f: KisFact,
  over: Partial<KisFact>,
): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(x => (x.exchangeId === f.exchangeId ? { ...x, ...over } : x)),
})

interface Listing {
  readonly count: number
  readonly rows: readonly { readonly id: string; readonly name: string }[]
}
/** The read with its rows rewritten, its own stamps kept. */
const relisted = (f: KisFact, rowsOf: (rows: Listing['rows']) => Listing['rows']) => {
  const was = JSON.parse(String(f.responseBody)) as Listing
  const rows = rowsOf(was.rows)
  return {
    responseBody: JSON.stringify({ ...was, count: rows.length, rows }),
    responseJson: undefined,
  }
}

test('B + C: the removed entry alone is credited, and no twin is', async t => {
  const { snapshot: s, dump } = await prove(t)
  assert.deepEqual(deltaOf(s), ['rows.1.id', 'rows.1.name'], dump)
  const [first, second, last] = listsOf(s) as [KisFact, KisFact, KisFact]
  const [bare, probe] = [refusedOf(s), probeOf(s)]
  const stray = { id: 'n-9', name: 'other' }
  const probedAs = (who: string) => withFact(s, probe, { actorPersona: who, actorTenant: 't' })
  const beside = (over: Partial<KisFact>): KernelInputSnapshotV1 => ({
    ...s,
    facts: [...s.facts, { ...bare, exchangeId: 'beside', ...over }],
  })
  assert.notEqual(deltaOf(beside({})), null, 'a second refused copy still writes nothing')
  const same = withFact(
    s,
    first,
    relisted(first, r => r),
  )
  assert.notEqual(deltaOf(same), null, 'rewriting a read alone changes nothing')
  const emptied = withFact(
    withFact(
      withFact(
        s,
        first,
        relisted(first, r => r.slice(1)),
      ),
      second,
      {
        ...relisted(second, r => r.slice(1)),
      },
    ),
    last,
    relisted(last, () => []),
  )
  const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
    'the list changed by itself before': withFact(
      s,
      first,
      relisted(first, r => [...r, stray]),
    ),
    'one row changed by itself before': withFact(
      s,
      first,
      relisted(first, r => r.map(x => ({ ...x, name: `${x.name}-old` }))),
    ),
    'the owner deleted it': probedAs('bob'),
    'another row went': withFact(
      s,
      last,
      relisted(second, r => r.slice(1)),
    ),
    'the list came back empty': emptied,
    'the owner deleted it beside the probe': beside({
      ...{ actorPersona: 'bob', actorTenant: 'tenant-bob', isAnonymous: false, status: 200 },
    }),
    'the bare copy was served': withFact(s, bare, { status: 200 }),
    'the bare copy crashed': withFact(s, bare, { status: 500 }),
    'the bare copy ran with the probe': withFact(s, bare, {
      ...{ sentOrder: probe.sentOrder, doneOrder: probe.doneOrder },
    }),
    'the bare copy named another note': withFact(s, bare, { path: '/api/notes/n-9' }),
    'the broker attests no custody of the bare copy': withFact(s, bare, {
      wireAuthCustody: undefined,
    }),
    'the refused copy was signed in': withFact(s, bare, {
      ...{ actorPersona: 'alice', isAnonymous: false, wireAuthCustody: probe.wireAuthCustody },
    }),
  }
  for (const [why, twin] of Object.entries(twins)) assert.equal(deltaOf(twin), null, why)
  assert.equal(
    counterpartyDeletionOf(emptied, probeOf(emptied), () => true),
    null,
  )
  assert.notEqual(
    counterpartyDeletionOf(s, probe, () => true),
    null,
    'its TP twin',
  )
})

test('CLEAN: one read before the probe measures no drift', async t => {
  const { snapshot } = await prove(t, 'once')
  assert.equal(deltaOf(snapshot), null)
})

describe('D. what the round lacks', () => {
  test('a list that lost the probed entry is a readback, so none is asked for', async t => {
    const { out, dump } = await prove(t)
    assert.equal(out.confirmed, false, dump)
    assert.ok(out.hint?.includes('no_readback_recipe (readback_already_recorded)'), dump)
    assert.ok(!dump.includes('missing_counterparty_readback'), dump)
  })

  test("the reject code tells a missing own request from a probe that names no other's object", async () => {
    const lacks = async (own: string, target: string) => {
      const { counters, why } = await proveOnForks({
        ...{ oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES, guard: 'none' },
        script: `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const written = kovo.mint('mutationCanary')
const edit = (who, id) => kovo.user(who).fetch('/api/reports/' + id, { method: 'PATCH', json: { note: written } })
${own}
const id = await make('${target}', String(kovo.mint('victimCanary')))
await kovo.probe(() => edit('mia', id))`,
      })
      const prefix = 'coding_prove.authz.authz_effect.not_applicable.'
      const named = Object.keys(counters).filter(name => name.startsWith(prefix))
      return { named: named.map(name => name.slice(prefix.length)), why }
    }
    const ownEdit = `await edit('mia', await make('mia', 'mine'))`
    const [noOwn, noOwner] = [await lacks('', 'olga'), await lacks(ownEdit, 'mia')]
    assert.deepEqual(noOwn.named, ['no_comparable_own_control'], noOwn.why)
    assert.deepEqual(noOwner.named, ['no_owner_object_in_probe'], noOwner.why)
  })

  test('only the entry the probe named counts, whatever moved beside the list', () => {
    const [a, b] = [{ id: 'n-1' }, { id: 'n-2' }]
    const ids = new Set(['n-2'])
    assert.ok(
      lostNamedEntry({ at: 1, data: { rows: [a, b] } }, { at: 2, data: { rows: [a] } }, ids),
    )
    assert.ok(!lostNamedEntry({ rows: [a, b] }, { rows: [b] }, ids))
    assert.ok(!lostNamedEntry({ rows: [a, b] }, { rows: [a, b] }, ids))
    assert.ok(!lostNamedEntry({ rows: [a, b] }, { error: 'late' }, ids))
  })
})

/**
 * Rung-1 (<5s, `$0`, 127.0.0.1 only): a write that only the prober's own readback shows is no live effect of an
 * access-control claim. `PUT /api/profiles/ada/prefs` may ignore the id it names and write the caller's own row: the
 * caller's view changes just the same as on the vulnerable route, and only `ada`'s readback tells the two apart.
 *   CLEAN  the self-scoped route: reviewed from source at most, whoever reads back;
 *   TP     the route that honours the id: `ada`'s readback, or `bob`'s view of the row that carries `ada`'s host mint,
 *          is a live `state_delta`; a claim that is no access-control question still reads the prober's own readback,
 *          and is reviewed from source (`fp-e4547913-not-access-control-state-delta.test.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { controlGapEffectOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import {
  landedOnReadback,
  readbackDeltaOf,
} from '../src/server/verify/policy-corroboration/readback-delta.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PREFS = '/api/profiles/ada/prefs'

const settledOf = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  if (settled.kind === 'refused') return settled.reason
  return settled.kind === 'source_only' ? settled.kind : settled.effect.kind
}
const probeIn = (s: KernelInputSnapshotV1): KisFact => {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe, 'the probe is a recorded fact')
  return probe
}

describe('sealed rounds of the real prove host', { concurrency: true }, () => {
  const PERSONAS: readonly LoopbackPersona[] = [
    { handle: 'ada', tenant: 'org-a', role: 'owner', token: 'tok-ada-e4-51c7' },
    { handle: 'bob', tenant: 'org-a', role: 'member', token: 'tok-bob-e4-8d20' },
  ]

  /** `bob` writes through `ada`'s id between two reads by `reader`. */
  async function sealedRound(t: TestContext, route: 'self_scoped' | 'by_id', reader: string) {
    const prefs = new Map([
      ['ada', 'Ada L.'],
      ['bob', 'Bob M.'],
    ])
    const origin = await startJsonFixture(
      t,
      PERSONAS,
      ({ actor, method, url, json }): FixtureReply => {
        if (url.pathname !== PREFS) return [404, { error: 'not_found' }]
        if (actor === null) return [401, { error: 'unauthenticated' }]
        const row = route === 'self_scoped' ? actor : 'ada'
        if (method === 'PUT') prefs.set(row, String(json.signature))
        return [200, { userId: row, signature: prefs.get(row) }]
      },
    )
    const kis = loopbackKisCapture(origin, PERSONAS)
    const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
    const out = await host.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `
        const put = (who, signature) => kovo.http(who, { method: 'PUT', url: '${PREFS}', json: { signature } });
        const read = who => kovo.http(who, { method: 'GET', url: '${PREFS}' });
        await put('anonymous', 'nobody');
        kovo.bind({ privilegedControl: await put('ada', 'signed by ada') });
        kovo.bind({ beforeRead: await read('${reader}') });
        kovo.bind({ probe: await put('bob', 'resigned by bob') });
        kovo.bind({ afterRead: await read('${reader}') });
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.deepEqual(kis.failures, [])
    const sealed = kis.rows
      .map(r => kis.read(r))
      .find(s => s?.facts.some(f => f.exchangeId === s.claims.probe && f.actorPersona === 'bob'))
    assert.ok(sealed, `the probe was sealed: ${JSON.stringify(out)}`)
    return sealed
  }

  test("CLEAN: a self-scoped route changes the prober's own view only: no live state delta", async t => {
    const own = await sealedRound(t, 'self_scoped', 'bob')
    assert.ok(landedOnReadback(own, probeIn(own)), 'the round does record a changed own view')
    assert.equal(readbackDeltaOf(own, probeIn(own)), null)
    assert.equal(settledOf(own), 'source_only')
    assert.deepEqual(controlGapEffectOf(own, probeIn(own)), { kind: 'none' })
  })

  test('CLEAN: the owner of the named id reads back an unchanged row', async t => {
    const owner = await sealedRound(t, 'self_scoped', 'ada')
    assert.equal(landedOnReadback(owner, probeIn(owner)), false)
    assert.equal(settledOf(owner), 'source_only')
  })

  test("TP twin: a write that reached the owner's row is a live state delta on its readback", async t => {
    const owner = await sealedRound(t, 'by_id', 'ada')
    assert.equal(settledOf(owner), 'state_delta')
    assert.deepEqual(controlGapEffectOf(owner, probeIn(owner)), { kind: 'state_delta' })
  })
})

describe('whose state a readback shows', () => {
  const MINT = 'cnry-ada-71f0c2'
  const canary = (ownerPersona: string): KisCanary => ({
    ...{ value: MINT, purpose: 'victim_seed', ownerPersona, ownerTenant: 't-a' },
    ...{ mintedInExchangeId: null, mintedSeq: null },
  })
  const fact = (seq: number, who: string, method: string, body: object, path = PREFS): KisFact => ({
    ...{ exchangeId: `x${seq}`, seq, origin: 'http://app-a.test', method, path, status: 200 },
    requestHeaders: { 'content-type': 'application/json' },
    ...(method === 'PUT' ? { requestBody: JSON.stringify(body) } : {}),
    ...{ responseBody: JSON.stringify(body), responseJson: body },
    ...{ actorPersona: who, actorTenant: 't-a', actorRole: 'member', isAnonymous: false },
  })
  const SENT = { signature: 'resigned by bob' }
  /** `bob` writes between two reads of `path` by each of `readers`; every view shows `memo`. */
  const round = (readers: readonly string[], memo = 'none', mintOwner = 'ada', path = PREFS) => {
    const reads = (from: number, signature: string): readonly KisFact[] =>
      readers.map((who, i) => fact(from + i, who, 'GET', { memo, signature }, path))
    return {
      ...exportSnapshotOf(
        [
          fact(0, 'ada', 'GET', {}, '/api/me'),
          ...reads(1, 'old'),
          fact(10, 'bob', 'PUT', SENT),
          ...reads(11, SENT.signature),
        ],
        'x10',
      ),
      canaries: [canary(mintOwner)],
    }
  }

  test("CLEAN: the prober's own view, bare or carrying its own mint, is not another principal's state", () => {
    assert.equal(settledOf(round(['bob'])), 'source_only')
    assert.equal(settledOf(round(['bob'], MINT, 'bob')), 'source_only')
  })

  test('CLEAN: a list beside the written object that carries the mint does not make the change its owner’s', () => {
    assert.equal(settledOf(round(['bob'], MINT, 'ada', '/api/profiles')), 'source_only')
  })

  test("TP twin: the owner's readback counts whoever read first, and so does a view carrying its mint", () => {
    assert.equal(settledOf(round(['ada'])), 'state_delta')
    assert.equal(settledOf(round(['bob', 'ada'])), 'state_delta')
    assert.equal(settledOf(round(['bob'], MINT)), 'state_delta')
  })

  test("a claim that is no access-control question reads the prober's own readback, for a source review", () => {
    const defect = { ...round(['bob']), oracle: 'economic_conservation' }
    assert.deepEqual(readbackDeltaOf(defect, probeIn(defect)), ['signature'])
    assert.equal(settledOf(defect), 'source_only')
  })
})

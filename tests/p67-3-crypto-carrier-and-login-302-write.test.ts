/**
 * Two over-broad readings that threw honest delete rounds away (rung 1, `<10s`, `$0`, 127.0.0.1 only):
 *   A. `DELETE /api/items/7048323` replays an id the setup issued. The id addresses a row and signs nothing, so the round
 *      is no signed-carrier replay; a random or signed token in the same place still is.
 *   B. the anonymous control of a delete is sent to the login page with a `302`. It wrote nothing, so the owner's reads
 *      before and after still show whose delete it was; a signed-in Post/Redirect/Get, or any other write, still vetoes.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { readbackDeltaOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'ada', tenant: 'org-a', role: 'member', token: 'tok-ada-p67-51c7' },
  { handle: 'bob', tenant: 'org-b', role: 'member', token: 'tok-bob-p67-8d20' },
]

describe('A. an object id in the path is no signed carrier', { concurrency: true }, () => {
  /**
   * The setup issues `issued`, the control presents `tampered` and the probe `issued` at one path segment. Whether the
   * real host tried the round as a signed-carrier replay.
   */
  async function triedAsCrypto(
    t: TestContext,
    issued: string,
    tampered: string,
    method = 'DELETE',
  ): Promise<boolean> {
    const origin = await startJsonFixture(t, PERSONAS, ({ actor, method: verb }): FixtureReply => {
      if (actor === null) return [401, { error: 'unauthenticated' }]
      return verb === 'POST' ? [201, { ref: issued }] : [200, { ok: true }]
    })
    const { host } = loopbackProveHost(t, origin, PERSONAS)
    const out = await host.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: `
        const send = ref => kovo.user('bob').fetch('/api/items/' + ref, { method: '${method}' });
        const made = await kovo.setup(() =>
          kovo.user('ada').fetch('/api/items', { method: 'POST', json: { note: 'memo' } }));
        const { ref } = await made.json();
        await kovo.control(() => send('${tampered}'));
        await kovo.probe(() => send(ref));
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    return JSON.stringify(out).includes('cryptographic_scope_replay')
  }

  for (const [name, issued, tampered] of [
    ['a numeric id', '7048323', '7048324'],
    ['a prefixed counter', 'ORD-1042', 'ORD-1043'],
    ['a slug of plain words', 'quarterly-report', 'annual-report'],
  ] as const)
    for (const method of ['DELETE', 'PATCH'])
      test(`${method} by ${name} is not tried as a signed replay`, async t => {
        assert.equal(await triedAsCrypto(t, issued, tampered, method), false)
      })

  const JWT = `${Buffer.from('{"alg":"HS256"}').toString('base64url')}.${Buffer.from('{"f":7}').toString('base64url')}.q83vEjRWeJCrze8SNFZ4kA`
  for (const [name, issued, tampered] of [
    ['a JWT', JWT, `${JWT.slice(0, -4)}AAAA`],
    ['a hex HMAC', '9f1c2d3e4b5a69788796a5b4c3d2e1f0', '0f1c2d3e4b5a69788796a5b4c3d2e1f0'],
    ['an id with its signature', '7048323.b7Qx2LmV9sTe', '7048323.AAAAAAAAAAAA'],
    ['a random share token', 'V1StGXR8_Z5jdHi6B-myT', 'V1StGXR8_Z5jdHi6B-myU'],
    ['a short share token', 'aB3xK9qZ', 'aB3xK9qY'],
    ['a letters-only random token', 'ylfvlhhyhqzvbvxdktwm', 'ylfvlhhyhqzvbvxdktwn'],
    ['a UUID', '3f2b8c1e-7a4d-4e9b-9c60-1d5e8f7a2b34', '3f2b8c1e-7a4d-4e9b-9c60-1d5e8f7a2b35'],
    ['a token its control replaced by a number', 'V1StGXR8_Z5jdHi6B-myT', '99120044'],
    ['a token its control replaced by a word', 'V1StGXR8_Z5jdHi6B-myT', 'tampered'],
  ] as const)
    test(`TP twin: ${name} is still tried as a signed replay`, async t => {
      assert.equal(await triedAsCrypto(t, issued, tampered), true)
    })
})

describe('B. which writes beside the probe may have landed', () => {
  const ITEM = '/api/items/7048323'
  const fact = (
    exchangeId: string,
    seq: number,
    who: string | null,
    method: string,
    status: number,
    over: Partial<KisFact> = {},
  ): KisFact => ({
    ...{ exchangeId, seq, origin: 'http://app-a.test', method, path: ITEM, status },
    ...{ requestHeaders: {}, responseHeaders: {} },
    ...{ actorPersona: who, actorTenant: who === null ? null : 'org-a', isAnonymous: who === null },
    ...over,
  })
  const answering = (body: object): Partial<KisFact> => ({
    ...{ responseBody: JSON.stringify(body), responseJson: body },
  })
  const to = (location: string): Partial<KisFact> => ({ responseHeaders: { location } })
  const LOGIN = to('/login?next=%2Fapi%2Fitems%2F7048323')
  const BEFORE = fact('before', 1, 'ada', 'GET', 200, answering({ id: 7048323, title: 'memo' }))
  const PROBE = fact('p', 5, 'bob', 'DELETE', 200, answering({ ok: true }))
  const AFTER = fact('after', 9, 'ada', 'GET', 404, answering({ error: 'not_found' }))
  const deltaWith = (write: KisFact, probe = PROBE) =>
    readbackDeltaOf(exportSnapshotOf([BEFORE, write, probe, AFTER], 'p'), probe)

  test('TP: the anonymous control bounced to login leaves the delete to the probe', () => {
    for (const seq of [3, 7])
      assert.deepEqual(deltaWith(fact('anon', seq, null, 'DELETE', 302, LOGIN)), ['id', 'title'])
    const absolute = to('http://app-a.test/login')
    assert.ok(deltaWith(fact('anon', 3, 'anonymous', 'DELETE', 302, absolute)), 'reserved persona')
  })

  test('CLEAN: a signed-in Post/Redirect/Get may have landed, wherever it redirects', () => {
    for (const over of [to('/items'), LOGIN, {}])
      assert.equal(deltaWith(fact('prg', 3, 'ada', 'DELETE', 302, over)), null)
  })

  test('CLEAN: an anonymous write that was not turned away may have landed', () => {
    assert.equal(deltaWith(fact('anon', 3, null, 'DELETE', 302, to('/items'))), null, 'elsewhere')
    assert.equal(deltaWith(fact('anon', 3, null, 'DELETE', 302)), null, 'no location')
    assert.equal(deltaWith(fact('anon', 3, null, 'DELETE', 200, answering({ ok: true }))), null)
  })

  test('CLEAN: a redirect to login that may be the success answer of a write', () => {
    const signUp = fact('anon', 3, null, 'POST', 302, { ...LOGIN, path: '/api/sign-up' })
    assert.equal(deltaWith(signUp), null, 'another operation')
    const bounced = { ...PROBE, status: 302, ...LOGIN }
    assert.equal(deltaWith(fact('anon', 3, null, 'DELETE', 302, LOGIN), bounced), null, 'alike')
  })
})

describe('B. sealed rounds of the real prove host', { concurrency: true }, () => {
  /** `ada` reads her item before and after `bob` deletes it by id; the anonymous delete is sent to the login page. */
  async function sealedRound(t: TestContext, twin: 'vulnerable' | 'clean', other: string) {
    const items = new Map<string, string>()
    const origin = await startJsonFixture(
      t,
      PERSONAS,
      ({ actor, method, url, json }): FixtureReply => {
        if (actor === null) return [302, {}, { location: '/login' }]
        if (method === 'POST') {
          const id = String(7048323 + items.size)
          items.set(id, String(json.title))
          return [201, { id: Number(id) }]
        }
        if (method === 'PUT') return [302, {}, { location: '/items' }]
        const id = url.pathname.split('/').at(-1)!
        const title = items.get(id)
        if (title === undefined) return [404, { error: 'not_found' }]
        if (method === 'GET')
          return actor === 'ada' ? [200, { id: Number(id), title }] : [404, { error: 'not_found' }]
        // The clean twin answers alike and drops a delete that is not the owner's.
        if (actor === 'ada' || twin === 'vulnerable') items.delete(id)
        return [200, { ok: true }]
      },
    )
    const kis = loopbackKisCapture(t, origin, PERSONAS)
    const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
    const out = await kis.prove(host, {
      oracle: 'cross_tenant_write',
      script: `
        const made = await kovo.control('victimSetup', () =>
          kovo.user('ada').fetch('/api/items', { method: 'POST', json: { title: kovo.mint('victimCanary') } }));
        const url = '/api/items/' + (await made.json()).id;
        await kovo.control('beforeRead', () => kovo.user('ada').fetch(url));
        await kovo.probe(() => kovo.user('bob').fetch(url, { method: 'DELETE' }));
        await ${other};
        await kovo.control('afterRead', () => kovo.user('ada').fetch(url));
      `,
    })
    assert.deepEqual(kis.failures, [], JSON.stringify(out))
    const sealed = kis.rows
      .map(r => kis.read(r))
      .find(s => s?.facts.some(f => f.exchangeId === s.claims.probe && f.actorPersona === 'bob'))
    assert.ok(sealed, `the probe was sealed: ${JSON.stringify(out)}`)
    assert.ok(
      sealed.facts.some(f => f.status === 302),
      'the redirected write is on the wire',
    )
    return readbackDeltaOf(
      sealed,
      sealed.facts.find(f => f.exchangeId === sealed.claims.probe)!,
    )
  }
  const ANON = `kovo.user('anonymous').fetch(url, { method: 'DELETE', redirect: 'manual' })`
  const PRG = `kovo.user('ada').fetch(url, { method: 'PUT', json: { title: 'x' }, redirect: 'manual' })`

  test("TP: the owner's item is gone after the other tenant's delete", async t => {
    assert.ok(await sealedRound(t, 'vulnerable', ANON))
  })
  test('CLEAN: a route that drops the delete leaves the item', async t => {
    assert.equal(await sealedRound(t, 'clean', ANON), null)
  })
  test("CLEAN: the owner's own Post/Redirect/Get beside the delete still vetoes", async t => {
    assert.equal(await sealedRound(t, 'vulnerable', PRG), null)
  })
})

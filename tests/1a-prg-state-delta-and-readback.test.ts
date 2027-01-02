/**
 * Form writes answered by a redirect, and rows gone from a page read again after the write (rung 1, `<5s`, `$0`,
 * 127.0.0.1 only):
 *   A. a member's served `302` / `303` write nobody else read around names the superior readback that witnesses it; a
 *      login bounce, or a write already read around, names none;
 *   B. a leaf merely gone from a `200` page is no state delta: an error page served with a `200` lacks it too. The
 *      object turning `404` / `410`, or a later row moving into the deleted one's place, still is one.
 * Lead admission of the same redirects: `lead-redirected-write-readback-delta.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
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
  { handle: 'owner', tenant: 'org-a', role: 'owner', token: 'tok-owner-cf1-4be1' },
  { handle: 'mia', tenant: 'org-a', role: 'member', token: 'tok-mia-cf1-97cd' },
]
const SETTINGS = '/workspace/settings'

describe('A. a redirected write names the superior readback', { concurrency: true }, () => {
  async function hintOf(t: TestContext, status: number, location: string, isReadAround = false) {
    let title = 'draft'
    const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, json }): FixtureReply => {
      if (actor === null) return [401, { error: 'unauthenticated' }]
      if (method !== 'POST') return [200, { id: 'ws_1', title }]
      title = String(json.title)
      return [status, {}, { location }]
    })
    const kis = loopbackKisCapture(t, origin, PERSONAS)
    const { host } = loopbackProveHost(t, origin, PERSONAS, {
      ...{ kernelSnapshots: kis.port, redirects: 'recorded' },
    })
    const read = isReadAround ? `await kovo.user('owner').fetch('${SETTINGS}')` : ''
    const out = await kis.prove(host, {
      oracle: 'intra_tenant_rbac',
      script: `
        const post = (who, title) => kovo.user(who).fetch('${SETTINGS}', { method: 'POST', json: { title } });
        await kovo.control('privilegedControl', () => post('owner', 'set by owner'));
        ${read}
        await kovo.probe(() => post('mia', 'set by mia'));
        ${read}
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    return out.hint ?? ''
  }
  const RECIPE = 'missing_superior_readback'

  for (const status of [302, 303])
    test(`TP: a ${status} to the saved page`, async t => {
      const hint = await hintOf(t, status, '/workspace')
      assert.ok(hint.includes(RECIPE), hint)
      assert.ok(hint.includes('no read by anyone but mia shows'), hint)
      assert.ok(hint.includes('{ observe: () => kovo.user("owner").fetch(readUrl) }'), hint)
    })

  test('CLEAN: a login bounce, or a write the owner already read around', async t => {
    const bounced = await hintOf(t, 302, '/login')
    assert.ok(!bounced.includes(RECIPE), bounced)
    const seen = await hintOf(t, 303, '/workspace', true)
    assert.ok(!seen.includes(RECIPE), seen)
  })
})

describe('B. a row gone from the page read after the write', () => {
  const PATH = '/projects/7/members'
  const fact = (seq: number, who: string, method: string, over: Partial<KisFact>): KisFact => ({
    ...{ exchangeId: `x${seq}`, seq, origin: 'http://app-a.test', method, path: PATH, status: 200 },
    ...{ requestHeaders: {}, responseHeaders: {} },
    ...{ actorPersona: who, actorTenant: 'org-a', isAnonymous: false },
    ...over,
  })
  const page = (body: unknown): Partial<KisFact> => ({
    ...{ responseBody: JSON.stringify(body), responseJson: body },
  })
  const html = (body: string): Partial<KisFact> => ({ responseBody: body })
  const PROBE = fact(5, 'bob', 'DELETE', page({ ok: true }))
  /** The delta when two reads show `before` and, after the probe, one read shows each of `after`. */
  const deltaOf = (before: Partial<KisFact>, ...after: readonly Partial<KisFact>[]) => {
    const reads = (from: number, views: readonly Partial<KisFact>[]): readonly KisFact[] =>
      views.map((view, i) => fact(from + i, 'ada', 'GET', view))
    const facts = [...reads(1, [before, before]), PROBE, ...reads(9, after)]
    return readbackDeltaOf(exportSnapshotOf(facts, 'x5'), PROBE)
  }
  const list = (...names: readonly string[]) =>
    `<h1>Members</h1><ul>${names.map(n => `<li>${n}</li>`).join('')}</ul>`
  const FAILED = '<p>Failed to load</p>'

  test('CLEAN: a JSON error beside an empty collection (pmr-e7c5269d0ba1)', () => {
    const full = { version: 'v1', members: ['ada', 'eve'] }
    const error = { version: 'v1', members: [], error: 'load failed' }
    assert.equal(deltaOf(page(full), page(error)), null)
    const text = (body: unknown) => html(JSON.stringify(body))
    assert.equal(deltaOf(text(full), text(error)), null, 'undecoded')
    assert.equal(
      deltaOf(page(full), page({ version: 'v1', error: 'load failed' })),
      null,
      'no list',
    )
  })

  test('CLEAN: an error under the heading the page keeps (pmr-15cc339d766d)', () => {
    const error = html(`<h1>Members</h1>${FAILED}`)
    assert.equal(deltaOf(html(list('ada', 'eve')), error), null)
    assert.equal(deltaOf(html(list('ada', 'eve')), error, error), null, 'twice')
  })

  test("CLEAN: an error inside the app's own layout (pmr-c3393604a4d3)", () => {
    const layout = (main: string) =>
      html(
        '<!doctype html><html lang="en"><head><title>App A</title></head><body><div><h1>App A</h1>' +
          `<nav><a href="/">Home</a></nav><main>${main}</main></div><footer>App A Inc</footer></body></html>`,
      )
    const rows = '<ul><li>ada</li><li>eve</li></ul>'
    assert.equal(deltaOf(layout(rows), layout(FAILED)), null, "only the site's heading")
    assert.equal(deltaOf(layout(list('ada', 'eve')), layout(FAILED)), null, 'its own heading gone')
    assert.equal(deltaOf(layout(rows), layout('')), null, 'nothing in the page')
  })

  test('CLEAN: a leaf that is only absent from a 200 page', () => {
    const members = (...names: readonly string[]) => page({ project: 'atlas', members: names })
    const full = members('ada', 'eve')
    assert.equal(deltaOf(full, members('ada')), null, 'the last row')
    assert.equal(deltaOf(full, members('ada'), members('ada')), null, 'twice')
    assert.equal(deltaOf(full, members()), null, 'every row')
    assert.equal(deltaOf(page(['eve']), page([])), null, 'an empty list')
    assert.equal(deltaOf(html(list('ada', 'eve')), html(list('ada'))), null, 'a markup page')
    for (const over of [
      { status: 500 },
      { status: 206 },
      { responseBody: '', responseJson: undefined },
    ])
      assert.equal(deltaOf(full, { ...members('ada'), ...over }), null, JSON.stringify(over))
    assert.equal(deltaOf(full, html('<h1>Sign in</h1>')), null, 'a sign-in page')
  })

  test('TP: the object the probe deleted answers 404 or 410', () => {
    for (const status of [404, 410])
      assert.deepEqual(
        deltaOf(page({ id: 'p7', name: 'atlas' }), { ...page({ error: 'gone' }), status }),
        ['id', 'name'],
      )
  })

  test('TP: a later row moves into the place of the deleted one', () => {
    const members = (...names: readonly string[]) => page({ project: 'atlas', members: names })
    assert.deepEqual(deltaOf(members('ada', 'eve', 'zoe'), members('ada', 'zoe')), ['members.1'])
    const moved = deltaOf(html(list('ada', 'eve', 'zoe')), html(list('ada', 'zoe')))
    assert.equal(moved?.length, 1, 'a markup page')
    assert.ok(moved?.[0].includes('/li[1]'), moved?.[0])
  })
})

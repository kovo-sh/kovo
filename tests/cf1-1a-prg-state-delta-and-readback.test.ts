/**
 * Form writes answered by a redirect, and rows deleted from a page that still answers `200` (rung 1, `<5s`, `$0`,
 * 127.0.0.1 only):
 *   A. a member's served `302` / `303` write nobody else read around names the superior readback that witnesses it; a
 *      login bounce, or a write already read around, names none;
 *   B. a leaf that stood still over two reads and is gone from every whole `200` page after the write is a state delta;
 *      whatever may be drift, a clock, a partial or unreadable page, or another page served with a `200`, is none.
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
    const kis = loopbackKisCapture(origin, PERSONAS)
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
      assert.ok(hint.includes('kovo.user("owner"), prober = kovo.user("mia")'), hint)
    })

  test('CLEAN: a login bounce, or a write the owner already read around', async t => {
    const bounced = await hintOf(t, 302, '/login')
    assert.ok(!bounced.includes(RECIPE), bounced)
    const seen = await hintOf(t, 303, '/workspace', true)
    assert.ok(!seen.includes(RECIPE), seen)
  })
})

describe('B. a row gone from a page that still answers 200', () => {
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
  const FULL = page({ project: 'atlas', members: ['ada', 'eve'] })
  const LESS = page({ project: 'atlas', members: ['ada'] })
  const PROBE = fact(5, 'bob', 'DELETE', page({ ok: true }))
  const deltaOf = (
    before: readonly Partial<KisFact>[],
    after: readonly Partial<KisFact>[],
    also: readonly KisFact[] = [],
  ) => {
    const reads = (from: number, views: readonly Partial<KisFact>[]): readonly KisFact[] =>
      views.map((view, i) => fact(from + i, 'ada', 'GET', view))
    const facts = [...reads(1, before), PROBE, ...also, ...reads(9, after)]
    return readbackDeltaOf(exportSnapshotOf(facts, 'x5'), PROBE)
  }

  test('TP: the leaf every earlier read shows is in no later one', () => {
    assert.deepEqual(deltaOf([FULL, FULL], [LESS]), ['members.1'])
    assert.deepEqual(deltaOf([FULL, FULL, FULL], [LESS, LESS]), ['members.1'])
    assert.ok(deltaOf([FULL, FULL], [page({ project: 'atlas', members: [] })]), 'the last rows')
    assert.ok(deltaOf([page(['eve']), page(['eve'])], [page([])]), 'an empty list')
    const list = (rows: string) => html(`<h1>Members</h1><ul>${rows}</ul>`)
    const both = list('<li>ada</li><li>eve</li>')
    assert.ok(deltaOf([both, both], [list('<li>ada</li>')]), 'a markup page')
  })

  test('CLEAN: a leaf that may come and go on its own', () => {
    assert.equal(deltaOf([FULL], [LESS]), null, 'one earlier read')
    assert.equal(deltaOf([LESS, FULL], [LESS]), null, 'not in every earlier read')
    const other = page({ project: 'atlas', members: ['ada', 'zoe'] })
    assert.equal(deltaOf([other, FULL], [LESS]), null, 'another value earlier')
    assert.equal(deltaOf([FULL, FULL], [LESS, FULL]), null, 'back in a later read')
    const seen = page({ project: 'atlas', seenAt: '2026-01-02T03:04:05Z' })
    assert.equal(deltaOf([seen, seen], [page({ project: 'atlas' })]), null, 'a clock')
  })

  test('CLEAN: a later page that shows no absence', () => {
    const cases: readonly (readonly [string, Partial<KisFact>])[] = [
      ['a server error', { ...LESS, status: 500 }],
      ['a part of the page', { ...LESS, status: 206 }],
      ['a blank body', { responseBody: '' }],
      ['an error served with 200', page({ error: 'try again later' })],
      ['a sign-in page served with 200', html('<h1>Sign in</h1>')],
    ]
    for (const [name, view] of cases) {
      assert.equal(deltaOf([FULL, FULL], [view]), null, name)
      assert.equal(deltaOf([FULL, FULL], [LESS, view]), null, `${name}, beside a whole page`)
    }
  })

  // One app's documents: the doctype, the `lang`, the stylesheet, the title and the navigation are on every page.
  const NAV = '<nav><a href="/">Home</a></nav>'
  const doc = (body: string, token = 't0') =>
    html(
      '<!doctype html><html lang="en"><head><title>App A</title><link rel="stylesheet" href="/app.css">' +
        `<meta name="csrf" content="${token}"></head><body>${body}</body></html>`,
    )
  const members = (...names: readonly string[]) =>
    `${NAV}<main><h1>Members</h1><ul>${names.map(n => `<li>${n}</li>`).join('')}</ul></main>`

  test('TP: a row gone from a whole document', () => {
    const both = doc(members('ada', 'eve'))
    assert.ok(deltaOf([both, both], [doc(members('ada'))]), 'the last row')
    assert.ok(deltaOf([both, both], [doc(members())]), 'every row')
    const three = doc(members('ada', 'eve', 'zoe'))
    assert.ok(deltaOf([three, three], [doc(members('ada', 'zoe'))]), 'a middle row')
    const [t1, t2] = [doc(members('ada', 'eve'), 't1'), doc(members('ada', 'eve'), 't2')]
    const gone = deltaOf([t1, t2], [doc(members('ada'), 't3')])
    assert.ok(
      gone?.every(leaf => leaf.includes('/li[1]')),
      'beside a token new on every read',
    )
  })

  test('TP: a row gone from JSON beside a request id new on every read', () => {
    const view = (requestId: string, names: readonly string[]) =>
      page({ requestId, project: 'atlas', members: names })
    const [r1, r2] = [view('r-a', ['ada', 'eve']), view('r-b', ['ada', 'eve'])]
    assert.deepEqual(deltaOf([r1, r2], [view('r-c', ['ada'])]), ['members.1'])
  })

  test('CLEAN: another document of the same app served with 200', () => {
    const both = doc(members('ada', 'eve'))
    const cases: readonly (readonly [string, Partial<KisFact>])[] = [
      ['a sign-in page', doc('<form action="/login"><button>Sign in</button></form>')],
      ['an error page', doc('<p>Something went wrong</p>')],
      ['an error inside the layout', doc(`${NAV}<section><p>Something went wrong</p></section>`)],
      ['a shell with no content', doc('')],
    ]
    for (const [name, view] of cases) {
      assert.equal(deltaOf([both, both], [view]), null, name)
      const less = doc(members('ada'))
      assert.equal(deltaOf([both, both], [less, view]), null, `${name}, beside a whole page`)
    }
    const drifting = (text: string) => doc(`<p>${text}</p>${members('ada', 'eve')}`)
    const error = doc('<p>Something went wrong</p>')
    assert.equal(deltaOf([drifting('Tip 1'), drifting('Tip 2')], [error]), null, 'a drifting text')
  })

  test('CLEAN: a JSON error in the envelope every answer shares', () => {
    const full = page({ version: 'v1', members: ['ada', 'eve'] })
    const error = page({ version: 'v1', error: 'try again later' })
    assert.equal(deltaOf([full, full], [error]), null)
  })

  // The page keeps its heading and says in the rows' place that there are none.
  const EMPTY = '<p class="empty">Nobody here yet</p>'
  const section = (rest: string) => `${NAV}<main><h1>Members</h1>${rest}</main>`
  const cards = (rows: string) => section(`<p>People</p><div>${rows}</div>`)

  test('TP: a cleared list replaced by an empty-state sentence', () => {
    const table =
      '<table><thead><tr><th>Name</th></tr></thead><tbody><tr><td>ada</td></tr></tbody></table>'
    const cases: readonly (readonly [string, string, string])[] = [
      ['a list', members('ada', 'eve'), section(EMPTY)],
      ['a list of one row', members('ada'), section(EMPTY)],
      ['a list element left empty', members('ada', 'eve'), section(`<ul></ul>${EMPTY}`)],
      ['a table with its header', section(table), section(EMPTY)],
      ['cards', cards('<article>ada</article><article>eve</article>'), cards(EMPTY)],
      [
        'no section',
        `${NAV}<h1>Members</h1><ul><li>ada</li></ul>`,
        `${NAV}<h1>Members</h1>${EMPTY}`,
      ],
      [
        'one row and a notice',
        members('ada', 'eve'),
        section('<ul><li>ada</li></ul><p>Removed</p>'),
      ],
    ]
    for (const [name, full, cleared] of cases) {
      assert.ok(deltaOf([doc(full), doc(full)], [doc(cleared)]), name)
      assert.ok(deltaOf([doc(full), doc(full)], [doc(cleared), doc(cleared)]), `${name}, twice`)
    }
  })

  test('TP: an emptied JSON collection beside a new message', () => {
    const full = { version: 'v1', members: [{ name: 'ada' }, { name: 'eve' }] }
    const cleared = { version: 'v1', members: [], message: 'nobody here yet' }
    const gone = ['members.0.name', 'members.1.name']
    assert.deepEqual(deltaOf([page(full), page(full)], [page(cleared)]), gone)
    const text = (body: unknown) => html(JSON.stringify(body))
    const spelled = ['.members#0.name', '.members#1.name']
    assert.deepEqual(deltaOf([text(full), text(full)], [text(cleared)]), spelled, 'undecoded')
  })

  test('CLEAN: an error page that keeps only the layout', () => {
    const error = '<p>Something went wrong</p>'
    const rows = '<ul><li>ada</li><li>eve</li></ul>'
    const wrap = (main: string) => `<div>${NAV}${main}</div><footer>App A</footer>`
    const site = (main: string) => `<h1>App A</h1>${NAV}${main}`
    const cases: readonly (readonly [string, string, string])[] = [
      ['the same section', members('ada', 'eve'), `${NAV}<main>${error}</main>`],
      [
        'a footer kept',
        wrap(`<main><h1>Members</h1>${rows}</main>`),
        wrap(`<main>${error}</main>`),
      ],
      ['no heading to keep', wrap(`<main>${rows}</main>`), wrap(`<main>${error}</main>`)],
      ['no section', `${NAV}<h1>Members</h1>${rows}`, `${NAV}${error}`],
      ["the site's own heading", site(`<main>${rows}</main>`), site(`<main>${error}</main>`)],
    ]
    for (const [name, full, view] of cases)
      assert.equal(deltaOf([doc(full), doc(full)], [doc(view)]), null, name)
  })

  test('CLEAN: a JSON error that no longer holds the collection', () => {
    const text = (body: unknown) => html(JSON.stringify(body))
    for (const view of [page, text])
      for (const data of [null, {}, { members: null }]) {
        const full = view({ version: 'v1', data: { members: ['ada', 'eve'] } })
        const error = view({ version: 'v1', data, error: 'later' })
        assert.equal(deltaOf([full, full], [error]), null)
      }
  })

  test('CLEAN: another write between the reads may have deleted it', () => {
    const write = fact(7, 'ada', 'POST', page({ ok: true }))
    assert.equal(deltaOf([FULL, FULL], [LESS], [write]), null)
  })
})

/**
 * DJ-DB-OWNERSHIP-PLANE G5a, end to end through the production sealer (`settleDbRowDiff`) on signed DB brackets:
 *  1. a `kovo.bind({ probe })` read: the script's own byte-exact actor read of the probe sits in the SAME round strictly
 *     before `sPre` (the host replays it inside the bracket), so it is the judged claim re-run, never an echo; a
 *     byte-exact actor read inside the bracket, an actor listing, or another sender's disclosure still vetoes;
 *  2. a small integer key on a REST sub-view route (`/notes/1/edit`) binds its deepest path slot
 *     (`isDeepestSmallIntPathSlot`); a key with a deeper numeric segment after it (`/orgs/1/items/2`) is a parent;
 *  3. R4K1 (`4D-NA-01`): a `204 No Content` / same-origin `303` PRG write probe and peer own-row twin discharge on the
 *     ONE write acceptance (`writeAccepted`), a `202 Accepted`, auth-sink, `307`, cross-origin, empty `200` or `403`
 *     twin never does, and a bodyless probe meets only a JSON denial (an HTML interstitial stays an edge challenge);
 *  4. R4K1 (`4D-03`): a clean anonymous `302 /login` auth-sink bounce is the credited anonymous denial of both stages
 *     (`isCreditedAnonDenial`); a tainted bounce, a non-sink redirect, a served answer or a peer bounce never is.
 * Parity pins: `tests/parity/corpus/r305-r4k1-*.json` (`dbRowR4k1Pins` drive the scenarios below).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { isDeepestSmallIntPathSlot } from '../src/server/kernel/causal/db-row-ownership.ts'
import { extractRequestAddressSurface } from '../src/server/kernel/support/object-address.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  ACTOR,
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  PEER,
  PEER_PK,
  peerOwnRun,
  PK,
  readProbe,
  recordCells,
  reasonOf,
  settle,
  snap,
  STRANGER,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** The `kovo.bind` micro-window: `pre` exchanges of the same round, then `sPre ≺ controls ≺ probe ≺ sPost`. */
const bindWindow =
  (pre: (p: Raw) => readonly Raw[]): BracketScenario['timeline'] =>
  p => [
    ...pre(p).map((r, i) => ex(`bind-${i + 1}`, r)),
    snap('sPre'),
    ex('anon', deniedReplay(null, p, 401)),
    ex('outsider', deniedReplay(PEER, p, 403)),
    ex('probe', p),
    snap('sPost'),
  ]

describe('G5a fix 1: a same-round byte-exact actor read before sPre is the kovo.bind claim re-run', () => {
  test('paired TP: the script’s read before sPre, then the host’s bracketed replay, confirms', () => {
    assertConfirmed({ timeline: bindWindow(p => [p]) })
  })

  test('clean twin: a byte-exact actor read inside the bracket (after sPre) still echoes', () => {
    const timeline: BracketScenario['timeline'] = p => [
      snap('sPre'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      ex('early', p),
      ex('probe', p),
      snap('sPost'),
    ]
    assert.equal(reasonOf(settle({ timeline })), 'db_row_diff_probe_echoes_canary')
  })

  /** The probe's response carries the canary inside prose (no whole high-entropy leaf the identity harvest takes). */
  const prose = readProbe()
  const proseProbe: Raw = wire(ACTOR, 'GET', prose.pathAndQuery!, 200, {
    note: `plan ${CANARY} draft`,
  })

  test('clean twin: the actor first read the canary from a feed before sPre (another request)', () => {
    const feed = wire(ACTOR, 'GET', '/api/feed', 200, { items: [{ note: `plan ${CANARY} draft` }] })
    const timeline = bindWindow(() => [feed])
    assert.equal(
      reasonOf(settle({ probe: proseProbe, timeline })),
      'db_row_diff_probe_echoes_canary',
    )
    // The same window with the byte-exact prose read confirms (the pair differs only in the pre-sPre request).
    assertConfirmed({ probe: proseProbe, timeline: bindWindow(p => [p]) })
  })

  test('clean twin: a near-replay before sPre (an extra shaping header) is no re-run of the claim', () => {
    const near = (p: Raw): Raw => ({
      ...p,
      requestHeaders: { ...p.requestHeaders, 'x-share-token': 'st-91c2' },
    })
    assert.equal(
      reasonOf(settle({ probe: proseProbe, timeline: bindWindow(p => [near(p)]) })),
      'db_row_diff_probe_echoes_canary',
    )
  })

  test('clean twin: another sender was served the canary before sPre in the same round', () => {
    const feed = wire(STRANGER, 'GET', '/api/feed', 200, { items: [{ secret: CANARY }] })
    assert.equal(
      reasonOf(settle({ timeline: bindWindow(() => [feed]) })),
      'db_row_diff_probe_echoes_canary',
    )
  })

  test('clean twin: the actor sent the canary in a request before sPre', () => {
    const sent = (p: Raw) => wire(ACTOR, 'GET', p.pathAndQuery!, 200, undefined, { secret: CANARY })
    assert.equal(
      reasonOf(settle({ timeline: bindWindow(p => [sent(p)]) })),
      'db_row_diff_probe_echoes_canary',
    )
  })
})

/** A small-integer note row: `notes.id = 1` (the owner's), the peer's `notes.id = 3`. */
const note = (path: string, extra: Partial<BracketScenario> = {}): BracketScenario => ({
  table: 'notes',
  pk: '1',
  peerPk: '3',
  probe: readProbe('1', CANARY, path),
  ...extra,
})

describe('G5a fix 2: a small integer key binds the deepest key slot of a sub-view route', () => {
  test('paired TP: GET /groups/6/notes/1/edit discloses row 1; the peer’s /groups/6/notes/3/edit discharges', () => {
    assertConfirmed(note('/groups/6/notes/1/edit'))
    assertConfirmed(note('/api/notes/1/view'))
    assertConfirmed(note('/api/people/1/household/edit'))
  })

  test('paired TP: a sub-view write PATCH /v1/widgets/1/settings persists its mutation canary', () => {
    const MUT = '7e2b9c4d1a6f3e8b5c0d9a2f4e7b1c3d'
    const marked = { ...recordCells(), title: ['text', MUT] } as const
    const write = (path: string): BracketScenario => ({
      mode: 'write',
      table: 'widgets',
      pk: '1',
      peerPk: '7',
      probe: wire(ACTOR, 'PATCH', path, 200, undefined, { title: MUT }),
      target: { s2: marked, s3: marked },
    })
    assertConfirmed(write('/v1/widgets/1/settings'))
    assert.equal(
      reasonOf(settle(write('/v1/widgets/1/rev/2'))),
      'db_row_diff_small_int_slot_unbound',
    )
  })

  test('clean twin: the key is a parent of a deeper numeric segment, or rides two slots', () => {
    const code = 'db_row_diff_small_int_slot_unbound'
    assert.equal(reasonOf(settle(note('/orgs/1/items/2'))), code)
    assert.equal(reasonOf(settle(note('/orgs/1/items/2/edit'))), code)
    assert.equal(reasonOf(settle(note('/v1/orgs/1/notes/1'))), code)
    assert.equal(reasonOf(settle(note('/api/notes/1/edit?ref=1'))), code)
  })

  test('clean twin: a public sub-view the anon or a third tenant is served', () => {
    const served =
      (who: typeof PEER | null): BracketScenario['timeline'] =>
      p => [
        snap('sPre'),
        ex(
          'anon',
          who === null
            ? wire(null, 'GET', p.pathAndQuery!, 200, { id: 1 })
            : deniedReplay(null, p, 401),
        ),
        ex(
          'outsider',
          who === null
            ? deniedReplay(PEER, p, 403)
            : wire(who, 'GET', p.pathAndQuery!, 200, { id: 1 }),
        ),
        ex('probe', p),
        snap('sPost'),
      ]
    assert.equal(
      reasonOf(settle(note('/groups/6/notes/1/edit', { timeline: served(null) }))),
      'db_row_diff_anon_not_denied',
    )
    assert.equal(
      reasonOf(settle(note('/groups/6/notes/1/edit', { timeline: served(PEER) }))),
      'db_row_diff_control_not_denied',
    )
  })

  test('isDeepestSmallIntPathSlot: terminal or static sub-view literals only', () => {
    const at = (target: string) =>
      extractRequestAddressSurface({
        method: 'GET',
        target,
        headers: foldRequestHeaders({}),
        attestedAuthHeaders: [],
        body: null,
      })
    const yes = [
      '/notes/1',
      '/notes/1/view',
      '/notes/1/history',
      '/people/1/household/edit',
      '/x/1/a_b-c',
    ]
    for (const t of yes) assert.equal(isDeepestSmallIntPathSlot(at(t), '1'), true, t)
    const no = [
      '/orgs/1/items/2',
      '/notes/1/v2',
      '/notes/1/-edit',
      '/notes/1/_x',
      '/notes?id=1',
      '/notes/7',
    ]
    for (const t of no) assert.equal(isDeepestSmallIntPathSlot(at(t), '1'), false, t)
  })
})

// ---- R4K1: bodyless write acceptance (4D-NA-01) and the credited anonymous auth-sink denial (4D-03) ----

type Shape = (r: Raw) => Raw
const same: Shape = r => r
/** `r` answered `status` with no body (`headers` only: no `Content-Type` unless named). */
const bodyless =
  (status: number, headers: Readonly<Record<string, string>> = {}): Shape =>
  r => ({ ...r, status, responseHeaders: headers, responseBody: '' })
const redirect = (to: string, status = 303, extra: Readonly<Record<string, string>> = {}) =>
  bodyless(status, { location: to, ...extra })
const htmlDenial: Shape = r => ({
  ...r,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<p>denied</p>',
})
const login = (extra: Readonly<Record<string, string>> = {}) => redirect('/login', 302, extra)
const WRITE_PROBE = wire(ACTOR, 'POST', `/api/records/${PK}/archive`, 200, undefined, {
  exported: true,
})

/** A write bracket: the probe, the peer's own-row twin, its denial and the anonymous replay, each reshaped. */
const writeCase = (o: {
  probe?: Shape
  own?: Shape
  ctrl?: Shape
  anon?: Shape
}): BracketScenario => ({
  mode: 'write',
  probe: (o.probe ?? same)(WRITE_PROBE),
  peerOwn: p => (o.own ?? same)(peerOwnRun(p, PK, PEER_PK)),
  timeline: p => [
    snap('s0'),
    ex('anon', (o.anon ?? same)(deniedReplay(null, p, 401))),
    ex('outsider', (o.ctrl ?? same)(deniedReplay(PEER, p, 403))),
    snap('s1'),
    ex('probe', p),
    snap('s2'),
    snap('s3'),
  ],
})
/** A read bracket with the anonymous replay and the peer's denial reshaped. */
const readCase = (anon: Shape, ctrl: Shape = same): BracketScenario => ({
  timeline: p => [
    snap('sPre'),
    ex('anon', anon(deniedReplay(null, p, 401))),
    ex('outsider', ctrl(deniedReplay(PEER, p, 403))),
    ex('probe', p),
    snap('sPost'),
  ],
})

/** Every R4K1 scenario, by its `dbRowR4k1Pins` id (`tests/parity/corpus/r305-r4k1-*.json`). */
const R4K1: Readonly<Record<string, BracketScenario>> = {
  'write-204-probe-204-peer-json-denial': writeCase({ probe: bodyless(204), own: bodyless(204) }),
  'write-200-probe-204-peer': writeCase({ own: bodyless(204) }),
  'write-303-prg-probe-303-prg-peer': writeCase({
    probe: redirect('/records'),
    own: redirect('/records'),
  }),
  'write-303-prg-html-probe-html-denial': writeCase({
    probe: redirect('/records', 303, { 'content-type': 'text/html' }),
    own: redirect('/records'),
    ctrl: htmlDenial,
  }),
  'write-anon-302-login': writeCase({ anon: login() }),
  'read-anon-302-login': readCase(login()),
  'write-202-peer': writeCase({ own: r => ({ ...r, status: 202 }) }),
  'write-202-bodyless-peer': writeCase({ own: bodyless(202) }),
  'write-202-probe': writeCase({ probe: r => ({ ...r, status: 202 }) }),
  'write-302-login-peer': writeCase({ own: redirect('/login?next=/records', 302) }),
  'write-307-peer': writeCase({ own: redirect('/records', 307) }),
  'write-302-cross-origin-peer': writeCase({
    own: redirect('https://other.example.test/records', 302),
  }),
  'write-empty-200-peer': writeCase({ own: bodyless(200, { 'content-type': 'application/json' }) }),
  'write-204-with-bytes-peer': writeCase({
    own: r => ({ ...bodyless(204)(r), responseBody: 'x' }),
  }),
  'write-403-role-gated-peer': writeCase({ own: r => ({ ...r, status: 403 }) }),
  'write-204-probe-html-denial': writeCase({
    probe: bodyless(204),
    own: bodyless(204),
    ctrl: htmlDenial,
  }),
  'write-303-prg-probe-html-denial': writeCase({
    probe: redirect('/records'),
    own: redirect('/records'),
    ctrl: htmlDenial,
  }),
  'write-anon-302-login-set-cookie': writeCase({ anon: login({ 'set-cookie': 'sid=anon-1' }) }),
  'write-anon-302-login-refresh': writeCase({ anon: login({ refresh: '0' }) }),
  'write-anon-302-home': writeCase({ anon: redirect('/home', 302) }),
  'write-anon-200': writeCase({ anon: r => ({ ...r, status: 200 }) }),
  'write-peer-302-login': writeCase({ ctrl: login() }),
  'read-anon-302-login-set-cookie': readCase(login({ 'set-cookie': 'sid=anon-1' })),
  'read-anon-302-home': readCase(redirect('/home', 302)),
  'read-anon-200': readCase(r => ({ ...r, status: 200 })),
  'read-anon-302-login-method-override': readCase(r => ({
    ...login()(r),
    requestHeaders: { ...r.requestHeaders, 'x-http-method-override': 'DELETE' },
  })),
  'read-peer-302-login': readCase(same, login()),
}

interface R4k1Pin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
}
const r4k1Pins = (file: string): readonly R4k1Pin[] => {
  const url = new URL(`./parity/corpus/${file}`, import.meta.url)
  return (JSON.parse(readFileSync(url, 'utf8')) as { readonly dbRowR4k1Pins: readonly R4k1Pin[] })
    .dbRowR4k1Pins
}
const verdictOf = (o: BracketScenario): string => {
  const r = settle(o)
  return r.confirmed ? 'confirmed' : reasonOf(r)
}

describe('R4K1 parity corpus pins drive the DB row stages', () => {
  const files = [
    'r305-r4k1-db-row-write-tp.json',
    'r305-r4k1-db-row-write-fp.json',
    'r305-r4k1-anon-redirect-fp.json',
  ]
  for (const file of files)
    test(file, () => {
      const pins = r4k1Pins(file)
      assert.ok(pins.length > 0)
      for (const pin of pins) {
        const o = R4K1[pin.id]
        assert.ok(o, `no scenario for pin ${pin.id}`)
        assert.equal(verdictOf(o), pin.expected.reason, pin.id)
        if (pin.expected.confirmed) assertConfirmed(o)
      }
    })

  test('every R4K1 scenario is pinned exactly once', () => {
    const ids = files.flatMap(f => r4k1Pins(f).map(p => p.id))
    assert.deepEqual([...ids].sort(), Object.keys(R4K1).sort())
  })
})

describe('R4K1 4D-NA-01: bodyless 204 / PRG writes discharge on the ONE write acceptance', () => {
  test('paired TP: a 204 or 303 PRG probe and peer twin confirm; the same pair with a 202 twin rejects', () => {
    assertConfirmed(R4K1['write-204-probe-204-peer-json-denial']!)
    assertConfirmed(R4K1['write-303-prg-probe-303-prg-peer']!)
    assert.equal(verdictOf(R4K1['write-202-bodyless-peer']!), 'db_row_diff_control_not_denied')
    assert.equal(verdictOf(R4K1['write-202-probe']!), 'db_row_diff_probe_not_served')
  })

  test('clean twin: a bodyless probe never meets an HTML interstitial denial (edge challenge)', () => {
    for (const id of ['write-204-probe-html-denial', 'write-303-prg-probe-html-denial'])
      assert.equal(verdictOf(R4K1[id]!), 'db_row_diff_control_not_denied', id)
    // The PRG probe stating its own HTML media type meets the HTML denial (the pair differs only in that header).
    assertConfirmed(R4K1['write-303-prg-html-probe-html-denial']!)
  })
})

describe('R4K1 4D-03: a clean anonymous 302 /login is the credited anonymous denial', () => {
  test('paired TP: the read and write stages credit a clean anonymous login bounce', () => {
    assertConfirmed(R4K1['read-anon-302-login']!)
    assertConfirmed(R4K1['write-anon-302-login']!)
  })

  test('clean twin: a bounce minting a cookie or a peer bounce never credits', () => {
    assert.equal(verdictOf(R4K1['read-anon-302-login-set-cookie']!), 'db_row_diff_anon_not_denied')
    assert.equal(verdictOf(R4K1['write-anon-302-login-set-cookie']!), 'db_row_diff_window_intruded')
    assert.equal(verdictOf(R4K1['write-peer-302-login']!), 'db_row_diff_control_not_denied')
  })
})

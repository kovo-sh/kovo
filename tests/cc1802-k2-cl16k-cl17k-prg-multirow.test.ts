/**
 * CL-16k / CL-17k (R3-05 kernel lane, <5s): a credential-free create that redirects to the object it made, and one that
 * inserts several rows at once.
 *  - CL-16k: the authenticated control answers `302 /items/42` and the anonymous probe `302 /items/43`. The pair confirms
 *    only when a signed-in reader is served the probe's host canary on the shared collection page, or on the probe's new
 *    object after a collection read that lacked it; any anonymous read of those pages keeps the create open intake.
 *  - CL-16k, DB stage: the guarded sibling may answer its signed-in twin with a PRG create two ordered reads confirm.
 *  - CL-17k: a bulk import inserts two rows and a job row per call; one corroborated pair credits it, and a public read of
 *    any inserted row vetoes it.
 * The last block settles both shapes and their clean twins through the real `CodingProveHost` over loopback HTTP.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  loopbackProveHost,
  newLabFile,
  senderOf,
  TWO_TENANTS,
} from './helpers/media-upload-prove-host.ts'

const CANARY = 'kovo_tc_3f9a1c7e5b2d48a6c0e9f1b7d3a5c8e2'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

// ---- CL-16k: the differential ----

const ORIGIN = 'https://app-a.example.invalid'
const ITEMS = '/app/shop/items'
type Extra = Record<string, unknown>
const entry = (id: string, step: Extra, handle: string | null = null) => ({
  exchangeId: id,
  origin: ORIGIN,
  step: {
    id,
    arm: 'setup',
    method: 'POST',
    pathAndQuery: ITEMS,
    status: 200,
    body: '',
    actor: { handle, role: null, tenant: null, auth: handle === null ? 'unknown' : 'bearer' },
    ...step,
    requestHeaders: {
      ...FORM,
      ...(handle === null ? {} : { authorization: `Bearer tok-${handle}-0123456789` }),
      ...(step.requestHeaders as Record<string, string> | undefined),
    },
  },
  ...(handle === null
    ? {}
    : {
        wireCredentialProvenance: {
          authenticated: true,
          authMutated: false,
          headerNames: ['authorization'],
          vaultHeaderNames: ['authorization'],
          callerAuthHeaderNames: [],
          vaultCookieNames: [],
          jarCookieNames: [],
        },
      }),
})
type Entry = ReturnType<typeof entry>
const page = (id: string, path: string, body: string, who: string | null = 'alice', status = 200) =>
  entry(id, { method: 'GET', pathAndQuery: path, status, body }, who)
const redirect = (location: string, more: Extra = {}) => ({
  status: 302,
  responseHeaders: { location },
  ...more,
})
/** The sibling guard: refused signed out, a `200` signed in. */
const GUARD = { pathAndQuery: '/app/shop/imports', requestBody: 'source=csv' }
const guards = (signedIn = 200): Entry[] => [
  entry('g', { ...GUARD, status: 401, body: 'sign in' }),
  entry('ga', { ...GUARD, status: signedIn, body: '<p>queued</p>' }, 'alice'),
]
/** The guarded sibling of the form route `${ITEMS}/new`. */
const formGuards = (): Entry[] =>
  guards().map(g => ({ ...g, step: { ...g.step, pathAndQuery: `${ITEMS}/import` } }))
const OLD_LIST = '<ul><li><a href="/app/shop/items/41">Old</a></li></ul>'
const NEW_LIST = `<ul><li>Old</li><li><a href="/app/shop/items/43">${CANARY}</a></li></ul>`
const OBJECT = `<h1>${CANARY}</h1>`

interface Round {
  readonly route?: string
  readonly control?: string
  readonly probe?: string
  readonly sent?: string
  readonly probeStep?: Extra
  readonly controlBody?: string
  readonly guard?: readonly Entry[]
  readonly before?: readonly Entry[]
  readonly after?: readonly Entry[]
}
const objectRead = (path = `${ITEMS}/43`, body = OBJECT) => page('after', path, body)
function assess(r: Round = {}) {
  const at = { pathAndQuery: r.route ?? ITEMS }
  const control = redirect(r.control ?? `${ITEMS}/42`, {
    ...at,
    requestBody: r.controlBody ?? 'name=Grace',
    arm: 'control',
  })
  const probe = redirect(r.probe ?? `${ITEMS}/43`, {
    ...at,
    requestBody: r.sent ?? `name=${CANARY}`,
    arm: 'probe',
    ...r.probeStep,
  })
  return assessMissingAuthenticationDifferential({
    entries: [
      ...(r.guard ?? guards()),
      ...(r.before ?? [page('before', ITEMS, OLD_LIST)]),
      entry('c', control, 'alice'),
      entry('p', probe),
      ...(r.after ?? [objectRead()]),
    ] as never,
    controlId: 'c',
    probeId: 'p',
    hostMints: [],
  })
}
const confirms = (name: string, r?: Round): void => {
  const v = assess(r)
  assert.equal(v.confirmed, true, `${name}: ${v.reason}`)
}
const rejects = (name: string, code: string, r: Round): void => {
  const v = assess(r)
  assert.equal(v.confirmed, false, name)
  assert.equal(v.rejectedBy, code, `${name}: ${v.reason}`)
}
const inList = (body = NEW_LIST): Entry[] => [page('after', ITEMS, body)]

describe('CL-16k: PRG arms that name one new object each', () => {
  it('TP: the canary is read back on the new object or on the collection page', () => {
    confirms('object page')
    confirms('collection page', { after: inList() })
    confirms('trailing slashes', {
      control: `${ITEMS}/42/`,
      probe: `${ITEMS}/43/`,
      before: [page('before', `${ITEMS}/`, OLD_LIST)],
      after: [objectRead(`${ITEMS}/43/`)],
    })
    confirms('a form route beside its collection', {
      route: `${ITEMS}/new`,
      guard: formGuards(),
      after: inList(),
    })
    confirms('an id in the query', {
      control: `${ITEMS}?id=42`,
      probe: `${ITEMS}?id=43`,
      after: inList(),
    })
    confirms('word ids', {
      control: `${ITEMS}/itm-a42`,
      probe: `${ITEMS}/itm-b17`,
      after: inList(),
    })
    const bounced = [
      page('anon', ITEMS, '', null, 401),
      page('anon2', `${ITEMS}/43`, '', null, 404),
    ]
    confirms('refused anonymous reads', { after: [objectRead(), ...bounced] })
  })

  it('TP: the sibling guard may itself be a PRG create', () => {
    const own = 'kovo_tc_9b1d7f3e5a2c4806b8e0d6f4a1c3972d'
    const sent = { pathAndQuery: '/app/shop/orders', requestBody: `name=${own}` }
    const shown = `<p>${own}</p>`
    const prg = [
      entry('g', redirect('/login', sent)),
      entry('ga', redirect('/app/shop/orders/917', sent), 'alice'),
      page('r1', '/app/shop/orders/917', shown),
      page('r2', '/app/shop/orders/917', shown),
    ]
    confirms('two ordered reads', { guard: prg })
    rejects('one read', 'missing_non_public_premise', { guard: prg.slice(0, 3) })
  })

  it('clean twin: a redirect whose submission never persisted', () => {
    const lost = 'mutation_not_persisted'
    rejects('no canary on either page', lost, { after: [objectRead(undefined, '<h1>Item</h1>')] })
    rejects('no readback', lost, { after: [] })
    rejects('no canary sent', lost, { sent: 'name=Ada' })
    rejects('no baseline read', lost, { before: [] })
    rejects('planted canary', lost, { controlBody: `name=${CANARY}` })
    rejects('canary already listed', lost, { before: [page('before', ITEMS, NEW_LIST)] })
    rejects('anonymous readback only', lost, { after: [page('after', ITEMS, NEW_LIST, null)] })
    rejects('shown once, then dropped', lost, {
      after: [objectRead(), { ...objectRead(undefined, '<h1>Gone</h1>'), exchangeId: 'after2' }],
    })
    rejects('an audit page echo', lost, { after: [page('after', '/app/shop/audit', OBJECT)] })
  })

  it('clean twin: a validation-error redirect is no created object', () => {
    const denied = 'probe_denied'
    for (const probe of [
      '/login',
      `${ITEMS}?error=17`,
      `${ITEMS}/new?error=17`,
      `${ITEMS}/rejected-17`,
      '/app/shop/errors/43',
      '/app/shop/drafts/43',
      `${ITEMS}/43/edit`,
      `${ITEMS}/43?error=1`,
      `${ITEMS}/new`,
    ])
      rejects(probe, denied, { probe, after: [objectRead(probe), page('l', ITEMS, NEW_LIST)] })
    rejects('error references', denied, {
      control: '/errors/ref-41',
      probe: '/errors/ref-42',
      after: [objectRead('/errors/ref-42')],
    })
    rejects('a code page', denied, {
      control: `${ITEMS}/itm-42`,
      probe: `${ITEMS}/err-403`,
      after: [objectRead(`${ITEMS}/err-403`)],
    })
  })

  it('clean twin: a page that may show a refused submission is no witness', () => {
    const lost = 'mutation_not_persisted'
    const flash = { control: `${ITEMS}?flash=41`, probe: `${ITEMS}?flash=42` }
    rejects('a flash page', lost, { ...flash, after: [objectRead(`${ITEMS}?flash=42`)] })
    const beside = {
      route: '/app/shop/uploads',
      control: '/app/shop/ref-41',
      probe: '/app/shop/ref-42',
    }
    rejects('a page beside the posted route', lost, {
      ...beside,
      before: [page('before', '/app/shop', 'none')],
      after: [objectRead('/app/shop/ref-42')],
    })
  })

  it('clean twin: a target the caller chose, or one linked before', () => {
    const lost = 'mutation_not_persisted'
    for (const chosen of ['return_to=%2Fapp%2Fshop%2Fitems%2F43', 'id=43'])
      rejects(chosen, lost, { sent: `${chosen}&name=${CANARY}` })
    rejects('chosen control target', lost, { controlBody: 'id=42' })
    rejects('Referer', lost, {
      probeStep: { requestHeaders: { referer: `${ORIGIN}${ITEMS}/43` } },
    })
    rejects('an existing object', lost, {
      before: [page('before', ITEMS, `<a href="${ORIGIN}${ITEMS}/43">Old</a>`)],
    })
  })

  it('clean twin: anonymous callers read what the create makes', () => {
    const shown: readonly (readonly [string, Entry])[] = [
      ['the collection', page('anon', ITEMS, NEW_LIST, null)],
      ['the probe object', page('anon', `${ITEMS}/43`, OBJECT, null)],
      ['the control object', page('anon', `${ITEMS}/42`, '<h1>Grace</h1>', null)],
      ['a feed with the canary', page('anon', '/feed', `<p>${CANARY}</p>`, null)],
      ['a feed linking the control', page('anon', '/feed', '<a href="/app/shop/items/42">', null)],
    ]
    for (const [name, e] of shown) rejects(name, 'publicness', { after: [objectRead(), e] })
    rejects('a public form', 'publicness', {
      route: `${ITEMS}/new`,
      guard: formGuards(),
      after: inList(),
      before: [page('before', ITEMS, OLD_LIST), page('form', `${ITEMS}/new`, '<form>', null)],
    })
  })

  it('clean twin (R3-05): a refused submission stored under its own reference', () => {
    const worded = { control: `${ITEMS}/itm-42`, probe: `${ITEMS}/rejected-17` }
    for (const after of [[objectRead(worded.probe)], inList()])
      rejects('another word', 'probe_denied', { ...worded, after })
    rejects('one unbroken word', 'mutation_not_persisted', {
      control: `${ITEMS}/itm42`,
      probe: `${ITEMS}/rejected17`,
      after: [objectRead(`${ITEMS}/rejected17`)],
    })
  })

  it('clean twin (R3-05): a public form or a public page below the collection', () => {
    const form = (at: string, attrs: string) =>
      page('form', at, `<form method="post" ${attrs}><input name="name"></form>`, null)
    const before = (e: Entry) => ({ before: [page('before', ITEMS, OLD_LIST), e] })
    rejects('a form below', 'publicness', before(form(`${ITEMS}/new`, '')))
    rejects(
      'a form elsewhere',
      'publicness',
      before(form('/contact', `action="${ORIGIN}${ITEMS}"`)),
    )
    rejects('a relative form', 'publicness', before(form('/app/shop/home', 'action=items')))
    rejects('a receipt page', 'publicness', {
      after: [objectRead(), page('anon', `${ITEMS}/43/thanks`, 'Thanks', null)],
    })
    const url = 'https://3f9a1c7e5b2d48a6c0e9f1b7d3a5c8e2.kovo-mint.invalid/cb'
    rejects('an escaped canary', 'publicness', {
      sent: `name=${encodeURIComponent(url)}`,
      after: [
        objectRead(undefined, url),
        page('anon', '/feed', url.replaceAll('/', '&#x2F;'), null),
      ],
    })
    confirms('another form and a plain link', {
      ...before(form('/home', 'action="/login"')),
      after: [objectRead(), page('nav', '/', `<a href="${ITEMS}">Items</a>`, null)],
    })
  })

  it('clean twin: a sibling that refuses the signed-in caller too guards nothing', () => {
    rejects('403 signed in', 'missing_non_public_premise', { guard: guards(403) })
    rejects('no sibling', 'missing_non_public_premise', { guard: [] })
    const short = { route: '/shop/items', control: '/shop/items/42', probe: '/shop/items/43' }
    rejects('a one-segment namespace', 'missing_non_public_premise', {
      ...short,
      guard: guards().map(g => ({ ...g, step: { ...g.step, pathAndQuery: '/shop/imports' } })),
      before: [page('before', '/shop/items', 'none')],
      after: [objectRead('/shop/items/43')],
    })
  })
})

// ---- CL-17k and the DB stage's PRG sibling ----

type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
const JSON_CT = { 'content-type': 'application/json' }
const SEED = 'c41d8e02f7a95b3e6d10'
const AUTH = ['f3a9c27e5b1d4e08a6c2', 'a07c5e9b2d8f41e6b3c8'] as const
const ANON = ['b7e4d19c2a6f3058e1d9', 'd25f8b0e6c3a9714f8e5'] as const
const JOBS = ['9c3e7a1f5d2b8046c7e1', '4e8b2d6f0a9c1735d9b4'] as const
const LIBRARY = '/api/v1/media/library'
const IMPORT = '/api/v1/media/import'
const FOLDERS = '/api/v1/media/folders'
const listing = (...names: string[]) => JSON.stringify({ items: names.map(n => ({ stored: n })) })

const row = (table: string, pk: string, name: string, state = 'done'): DbRowObservation => ({
  table,
  pk,
  presence: 'present',
  owner: { kind: 'no_owner_fk' },
  cells: [
    { column: 'name', valueClass: 'text', value: { kind: 'text', spelling: name } },
    { column: 'state', valueClass: 'text', value: { kind: 'text', spelling: state } },
  ],
})
type Rows = readonly DbRowObservation[]
/** The rows each bracket read holds. */
interface Db {
  readonly seed: Rows
  readonly auth: Rows
  readonly neg: Rows
  readonly probe: Rows
  readonly persist: Rows
}
const AUTH_ROWS = [
  row('media', '2', AUTH[0]),
  row('media', '3', AUTH[1]),
  row('jobs', '1', JOBS[0]),
]
const ANON_ROWS = [
  row('media', '4', ANON[0]),
  row('media', '5', ANON[1]),
  row('jobs', '2', JOBS[1]),
]
function dbOf(
  auth: Rows = AUTH_ROWS,
  anon: Rows = ANON_ROWS,
  more: { readonly neg?: Rows; readonly persist?: Rows } = {},
): Db {
  const seed = [row('media', '1', SEED)]
  const neg = [...seed, ...auth, ...(more.neg ?? [])]
  const probe = [...neg, ...anon]
  return { seed, auth: [...seed, ...auth], neg, probe, persist: more.persist ?? probe }
}
const without = (rows: Rows, ...gone: Rows): Rows => rows.filter(r => !gone.includes(r))

function bracketOf(db: Db): Extract<Request['mutation'], { readonly kind: 'create' }>['bracket'] {
  const read = (slot: string, at: number, rows: Rows) =>
    signHostDbRowSnapshotFact(
      {
        snapshotId: `epoch-1:${slot}`,
        epochId: 'epoch-1',
        span: { startOrder: at, endOrder: at + 3 },
        catalogDigest: 'c'.repeat(64),
        tables: ['audit', 'jobs', 'media'],
        capture: {
          kind: 'complete',
          rows,
          rowCount: rows.length,
          digest: computeDbSnapshotDigest(rows),
        },
      },
      'cc1802-signing-key',
    )
  return {
    kind: 'db_row_insert',
    sWarm0: read('sWarm0', 100, db.seed),
    sWarm1: read('sWarm1', 130, db.seed),
    s0PreControl: read('s0PreControl', 140, db.seed),
    s1PostControl: read('s1PostControl', 170, db.auth),
    s2PostNeg: read('s2PostNeg', 200, db.neg),
    s3PostProbe: read('s3PostProbe', 230, db.probe),
    s4Persist: read('s4Persist', 240, db.persist),
    anonSafeGetExchangeId: 'anonSafeGet',
    negControlExchangeId: 'negControl',
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: 2,
      epochDelta: 2,
      windowStartOrder: 90,
      windowEndOrder: 260,
    },
  }
}

const REFUSED = { status: 401, responseBody: '{"error":"unauthenticated"}' }
const by = (persona: string | null, r: Row): Row => ({
  actorPersona: persona,
  ...(persona === null ? {} : { tenant: persona === 'outsider' ? 'tenant-b' : 'tenant-a' }),
  ...r,
  requestHeaders: {
    ...r.requestHeaders,
    ...(persona === null ? {} : { authorization: `Bearer ${persona}-session` }),
  },
})
interface DbRound {
  readonly db?: Db
  readonly patch?: Readonly<Record<string, Partial<Row>>>
  readonly extra?: readonly Row[]
}
function dbReason({ db = dbOf(), patch = {}, extra = [] }: DbRound = {}): string {
  const post = { method: 'POST', requestHeaders: JSON_CT }
  const folder = { ...post, pathAndQuery: FOLDERS, requestBody: '{"name":"inbox"}' }
  const bulk = { ...post, pathAndQuery: IMPORT, status: 202, responseBody: '{"ok":true}' }
  const listed = { pathAndQuery: LIBRARY }
  const rows = [
    by('owner', { exchangeId: 'ownerBefore', at: 50, ...listed, responseBody: listing(SEED) }),
    by(null, { exchangeId: 'guard', at: 60, ...folder, ...REFUSED }),
    by('owner', { exchangeId: 'guardServed', at: 70, ...folder, status: 201 }),
    by(null, { exchangeId: 'anonSafeGet', at: 110, pathAndQuery: '/api/v1/status' }),
    by('owner', { exchangeId: 'authControl', at: 150, ...bulk, requestBody: '{"rows":["a","b"]}' }),
    by(null, { exchangeId: 'negControl', at: 180, ...folder, ...REFUSED }),
    by(null, { exchangeId: 'probe', at: 210, ...bulk, requestBody: '{"rows":["c","d"]}' }),
    by('owner', {
      exchangeId: 'ownerAfter',
      at: 300,
      ...listed,
      responseBody: listing(SEED, ...AUTH, ...ANON),
    }),
    by(null, { exchangeId: 'anonReadback', at: 320, ...listed, ...REFUSED }),
    by('outsider', { exchangeId: 'outsiderReadback', at: 330, ...listed, ...REFUSED, status: 403 }),
    ...extra,
  ]
  const ledger = rows
    .map(r => ({ ...r, ...patch[r.exchangeId] }))
    .sort((a, b) => a.at - b.at)
    .map(({ at, ...r }, seq) => ({
      seq,
      sentOrder: at,
      doneOrder: at + 5,
      startedAtMs: at,
      endedAtMs: at + 5,
      origin: 'http://app-a.unit.test',
      method: 'GET',
      pathAndQuery: '/',
      status: 200,
      responseHeaders: JSON_CT,
      responseBody: '{"ok":true}',
      ...r,
    })) as RawFactExchangeInput[]
  const e = settleCausalProofRequest({
    family: 'missing_authentication',
    ledger,
    premises: [],
    probe: 'probe',
    control: {
      kind: 'anon_read_denied',
      anonRead: 'anonReadback',
      outsiderRead: 'outsiderReadback',
    },
    mutation: {
      kind: 'create',
      create: 'authControl',
      bracket: bracketOf(db),
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  })
  if (e.confirmed) return 'confirmed'
  const unsat: unknown = 'unsat' in e ? e.unsat : null
  return unsat !== null && typeof unsat === 'object' && 'reason' in unsat
    ? String(unsat.reason)
    : e.rejectCode
}

describe('CL-17k: a create that inserts several rows', () => {
  it('TP: two rows and a job row per import confirm', () => {
    assert.equal(dbReason(), 'confirmed')
    const uneven = dbOf(AUTH_ROWS.slice(0, 1), ANON_ROWS)
    assert.equal(dbReason({ db: uneven }), 'confirmed', 'one row beside three')
  })

  it('TP: a job row whose state moves on after the probe spoils only its own table', () => {
    const queued = [...ANON_ROWS.slice(0, 2), row('jobs', '2', JOBS[1], 'queued')]
    const { probe } = dbOf(AUTH_ROWS, queued)
    const persist = [...without(probe, queued[2]!), ANON_ROWS[2]!]
    assert.equal(dbReason({ db: dbOf(AUTH_ROWS, queued, { persist }) }), 'confirmed')
  })

  it('clean twin: the import rolls back before the persistence read', () => {
    const { probe } = dbOf()
    const persist = without(probe, ...ANON_ROWS)
    assert.equal(
      dbReason({ db: dbOf(AUTH_ROWS, ANON_ROWS, { persist }) }),
      'db_row_insert_not_durable',
    )
  })

  it('clean twin: only the job row survives, and no owner read shows it', () => {
    const persist = without(dbOf().probe, ...ANON_ROWS.slice(0, 2))
    assert.equal(
      dbReason({ db: dbOf(AUTH_ROWS, ANON_ROWS, { persist }) }),
      'db_row_insert_readback_uncorroborated',
    )
  })

  it('clean twin: the anonymous import reaches only a table the refused write moved too', () => {
    const audit = (pk: string, name: string) => row('audit', pk, name)
    const db = dbOf(
      [...AUTH_ROWS, audit('1', 'e1b7c4a9d2f6083b5c1e')],
      [audit('3', '7d2a9e4c1b8f5036e7a4')],
      { neg: [audit('2', '5f8c1d7b3e0a9246b8d3')] },
    )
    assert.equal(dbReason({ db }), 'db_row_insert_noise_table')
  })

  it('clean twin: a public read of any inserted row', () => {
    const open = { status: 200, responseBody: listing(SEED, ...AUTH, ...ANON) }
    const veto = 'db_row_insert_readback_public'
    assert.equal(dbReason({ patch: { anonReadback: open } }), veto, 'the library')
    assert.equal(dbReason({ patch: { outsiderReadback: open } }), veto, 'the outsider library')
    const seen = (v: string): Row =>
      by(null, { exchangeId: 'seen', at: 340, pathAndQuery: '/feed', responseBody: listing(v) })
    for (const v of [...AUTH, ...ANON, ...JOBS])
      assert.equal(dbReason({ extra: [seen(v)] }), veto, `a feed listing ${v}`)
    assert.equal(dbReason({ extra: [seen(SEED)] }), 'confirmed', 'a feed of an older row')
  })

  it('TP: a value both imports sent is no row identity', () => {
    const label = 'quarterly-import-2026-q4'
    const named = (rows: Rows): Rows =>
      rows.map(r => ({
        ...r,
        cells: [
          ...r.cells,
          {
            column: 'label',
            valueClass: 'text',
            value: { kind: 'text', spelling: label },
          } as const,
        ],
      }))
    const body = { requestBody: JSON.stringify({ label }) }
    const patch = { authControl: body, probe: body }
    assert.equal(dbReason({ db: dbOf(named(AUTH_ROWS), named(ANON_ROWS)), patch }), 'confirmed')
  })
})

describe('CL-17k (R3-05): what the other inserted rows say', () => {
  const seen = (responseBody: string): Row =>
    by(null, { exchangeId: 'seen', at: 340, pathAndQuery: '/feed', responseBody })

  it('clean twin: an open comment beside its private job row', () => {
    const posts = (...texts: string[]): Rows => [
      row('media', '2', texts[0]!),
      row('media', '3', texts[1]!),
    ]
    for (const texts of [
      ['hello', 'hello'],
      ['hello', 'nice post'],
    ]) {
      const [auth, anon] = posts(...texts)
      const db = dbOf([auth!, row('jobs', '1', AUTH[0])], [anon!, row('jobs', '2', ANON[0])])
      const feed = seen(JSON.stringify(texts.map((text, id) => ({ id, text }))))
      assert.equal(dbReason({ db, extra: [feed] }), 'db_row_insert_readback_public', texts[1])
    }
  })

  it('clean twin: a refused import leaves two activity rows and no media', () => {
    const rows = (pk: number, names: readonly string[]): Rows =>
      names.map((name, i) => row('jobs', String(pk + i), name))
    const db = dbOf([row('media', '2', JOBS[0]), ...rows(1, AUTH)], rows(3, ANON))
    assert.equal(dbReason({ db }), 'db_row_insert_no_shared_domain_table')
  })

  it('clean twin (R3-05): a refused import stages its media, then purges it and keeps two activity rows', () => {
    const jobs = (pk: number, names: readonly string[]): Rows =>
      names.map((name, i) => row('jobs', String(pk + i), name))
    const staged = row('media', '3', JOBS[1])
    const auth = [row('media', '2', JOBS[0]), ...jobs(1, AUTH)]
    const anon = [staged, ...jobs(3, ANON)]
    const persist = without(dbOf(auth, anon).probe, staged)
    assert.equal(
      dbReason({ db: dbOf(auth, anon, { persist }) }),
      'db_row_insert_no_shared_domain_table',
    )
    assert.equal(dbReason({ db: dbOf(auth, anon) }), 'confirmed', 'TP: the media row stays')
  })

  it('clean twin (R3-05): the table the refused import never reached is a noisy one', () => {
    const jobs = (pk: number, names: readonly string[]): Rows =>
      names.map((name, i) => row('jobs', String(pk + i), name))
    const auth = [row('media', '2', JOBS[0]), ...jobs(1, AUTH)]
    const seen = [row('media', '9', '5f8c1d7b3e0a9246b8d3')]
    assert.equal(
      dbReason({ db: dbOf(auth, jobs(3, ANON), { neg: seen }) }),
      'db_row_insert_no_shared_domain_table',
    )
    const reached = [row('media', '3', JOBS[1]), ...jobs(3, ANON)]
    assert.equal(dbReason({ db: dbOf(auth, reached, { neg: seen }) }), 'confirmed', 'TP')
  })

  it('clean twin (R3-05): an open comment in a noisy table beside two private job rows', () => {
    const jobs = (pk: number, names: readonly string[]): Rows =>
      names.map((name, i) => row('jobs', String(pk + i), name))
    const db = dbOf(
      [row('media', '2', 'hello'), ...jobs(1, AUTH)],
      [row('media', '3', 'nice post'), ...jobs(3, ANON)],
      { neg: [row('media', '9', 'a viewed post')] },
    )
    const feed = seen(JSON.stringify([{ text: 'hello' }, { text: 'nice post' }]))
    assert.equal(dbReason({ db, extra: [feed] }), 'db_row_insert_readback_public')
  })

  it('TP: one row per create, its state word listed in a public API document', () => {
    const doc = seen('{"enum":["auto_approved","pending_review"]}')
    const auth = row('media', '2', AUTH[0], 'auto_approved')
    const anon = row('media', '3', ANON[0], 'pending_review')
    assert.equal(dbReason({ db: dbOf([auth], [anon]), extra: [doc] }), 'confirmed')
    const events = (...pks: string[]): Rows => pks.map(pk => row('jobs', pk, 'pending_review'))
    const db = dbOf([auth, ...events('1')], [anon, ...events('2', '3')])
    assert.equal(dbReason({ db, extra: [doc] }), 'confirmed', 'a side table of two rows')
  })
})

describe('CL-16k: a PRG sibling guards the row-insert stage', () => {
  const sent = { requestHeaders: FORM, requestBody: `name=${CANARY}` }
  const bounce = { ...sent, status: 302, responseHeaders: { location: '/login' }, responseBody: '' }
  const made = `${FOLDERS}/917`
  const html = { 'content-type': 'text/html' }
  const session = { authorization: 'Bearer owner-session' }
  const patch = {
    guard: bounce,
    negControl: bounce,
    guardServed: {
      ...sent,
      requestHeaders: { ...FORM, ...session },
      status: 302,
      responseHeaders: { location: made },
      responseBody: '',
    },
  }
  const read = (id: string, at: number, over: Partial<Row> = {}, who = 'owner'): Row =>
    by(who, {
      exchangeId: id,
      at,
      pathAndQuery: made,
      responseHeaders: html,
      responseBody: OBJECT,
      ...over,
    })
  const unproven = 'db_row_insert_sibling_guard_unproven'

  it('TP: two ordered reads of the folder show its canary', () => {
    assert.equal(dbReason({ patch, extra: [read('r1', 80), read('r2', 90)] }), 'confirmed')
  })

  it('clean twin: a redirect nothing proves persisted', () => {
    const flash = read('r2', 90, { responseBody: '<h1>Folder</h1>' })
    for (const [name, extra] of [
      ['no read', []],
      ['one read', [read('r1', 80)]],
      ['one-shot flash', [read('r1', 80), flash]],
      ['another reader', [read('r1', 80), read('r2', 90, {}, 'member')]],
    ] as const)
      assert.equal(dbReason({ patch, extra }), unproven, name)
  })

  it('clean twin: an open form that refuses a cookieless post, or refuses everyone', () => {
    const reads = [read('r1', 80), read('r2', 90)]
    const csrf = { ...sent, status: 403, responseBody: '{"error":"csrf"}' }
    assert.equal(
      dbReason({ patch: { ...patch, guard: csrf, negControl: csrf }, extra: reads }),
      unproven,
    )
    const login = { ...patch.guardServed, responseHeaders: { location: '/login' } }
    assert.equal(dbReason({ patch: { ...patch, guardServed: login }, extra: reads }), unproven)
  })
})

// ---- the production host ----

type Variant = 'vulnerable' | 'public' | 'guarded'
type Handler = (req: IncomingMessage, res: ServerResponse, body: Buffer) => void

/** A shop (server-rendered, one redirect per new item) and a bulk media import over one SQLite file. */
function shopApp(file: string, variant: Variant): Handler {
  return (req, res, body) => {
    const db = new DatabaseSync(file)
    const { actor, isMember } = senderOf(req)
    const send = (status: number, text: string, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'text/html', ...headers })
      res.end(text)
    }
    const json = (status: number, v: unknown) => send(status, JSON.stringify(v), JSON_CT)
    const path = new URL(req.url ?? '/', 'http://localhost').pathname
    const isRead = req.method === 'GET'
    const isOpen = isRead ? variant === 'public' : variant !== 'guarded'
    const isGuarded = path.endsWith('/folders') || path.endsWith('/imports')
    try {
      if (!isMember && (isGuarded || actor !== null || !isOpen))
        return json(actor === null ? 401 : 403, { error: 'denied' })
      if (isGuarded) return json(201, { ok: true })
      if (path === '/api/w/w1/media') {
        const rows = db.prepare('SELECT stored FROM media ORDER BY id').all()
        return json(200, { items: rows })
      }
      if (path === '/api/w/w1/media/import') {
        const add = db.prepare('INSERT INTO media (stored) VALUES (?)')
        for (let i = 0; i < 2; i++) add.run(randomBytes(10).toString('hex'))
        db.prepare('INSERT INTO jobs (ref) VALUES (?)').run(randomBytes(10).toString('hex'))
        return json(202, { ok: true })
      }
      const id = path.slice(`${ITEMS}/`.length)
      if (!isRead) {
        const name = new URLSearchParams(body.toString()).get('name') ?? ''
        const made = db.prepare('INSERT INTO items (name) VALUES (?)').run(name)
        return send(302, '', { location: `${ITEMS}/${made.lastInsertRowid}` })
      }
      const rows = db.prepare('SELECT id, name FROM items').all()
      const shown = rows.filter(r => id === '' || String(r.id) === id)
      return send(200, shown.map(r => `<a href="${ITEMS}/${r.id}">${r.name}</a>`).join(''))
    } finally {
      db.close()
    }
  }
}

async function prove(t: TestContext, variant: Variant, script: string) {
  const file = newLabFile()
  const db = new DatabaseSync(file)
  db.exec(`CREATE TABLE media (id INTEGER PRIMARY KEY AUTOINCREMENT, stored TEXT NOT NULL);
    CREATE TABLE jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT NOT NULL);
    CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
    INSERT INTO media (stored) VALUES ('${SEED}');
    INSERT INTO items (id, name) VALUES (41, 'Old');`)
  db.close()
  const handler = shopApp(file, variant)
  const { host, counters } = await loopbackProveHost(t, {
    ...{ file, handler, seats: TWO_TENANTS },
    isRolledBack: false,
  })
  const out = await host.runProofScript({ oracle: 'missing_authentication', script })
  const debug = JSON.stringify([out, [...counters].filter(([k]) => k.includes('db_row'))])
  return { out, counters, debug }
}

const IMPORT_SCRIPT = `
const post = (who, path, json) => kovo.user(who).fetch('/api/w/w1/media/' + path, { method: 'POST', json })
await kovo.control(() => post('owner', 'import', { rows: ['a', 'b'] }))
await post('anonymous', 'folders', { name: 'inbox' })
await kovo.user('owner').fetch('/api/w/w1/media')
await kovo.probe(() => post('anonymous', 'import', { rows: ['c', 'd'] }))
`
const PRG_SCRIPT = `
const note = kovo.mint('mutationCanary')
const form = (who, path, fields) => kovo.user(who).fetch('/app/shop/' + path, {
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams(fields).toString(),
  redirect: 'manual',
})
await form('anonymous', 'imports', { source: 'csv' })
await form('owner', 'imports', { source: 'csv' })
await kovo.user('owner').fetch('${ITEMS}')
await kovo.control(() => form('owner', 'items', { name: 'Grace' }))
const { probe: made } = await kovo.probe(() => form('anonymous', 'items', { name: note }))
await kovo.user('owner').fetch(made?.headers.get('location') ?? '${ITEMS}')
await kovo.user('anonymous').fetch('${ITEMS}')
`

describe('CL-16k / CL-17k through the production host', () => {
  it('a bulk import: the vulnerable app confirms on the DB row-insert bracket', async t => {
    const { out, counters, debug } = await prove(t, 'vulnerable', IMPORT_SCRIPT)
    assert.equal(out.confirmed, true, debug)
    assert.ok((counters.get('coding_prove.db_row_insert.confirmed') ?? 0) >= 1, debug)
  })

  it('a per-object redirect: the vulnerable app confirms on the differential alone', async t => {
    const { out, debug } = await prove(t, 'vulnerable', PRG_SCRIPT)
    assert.equal(out.confirmed, true, debug)
    assert.match(JSON.stringify(out.receipt), /"prgLocation":"\/app\/shop\/items\/\d+"/, debug)
  })

  for (const variant of ['public', 'guarded'] as const)
    for (const [name, script] of [
      ['import', IMPORT_SCRIPT],
      ['redirect', PRG_SCRIPT],
    ] as const)
      it(`clean twin ${variant} ${name}: never confirms`, async t => {
        const { out, debug } = await prove(t, variant, script)
        assert.equal(out.confirmed, false, debug)
      })
})

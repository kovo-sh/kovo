/**
 * @kernel GET-method state change (cross-tenant write / delete, `getProbeReject` in `tenancy-probe-window.ts`).
 *
 * A REST `GET` write / delete probe confirms only beside the causal durable `beforeRead -> GET probe -> afterRead`
 * delta, a zero possibly-committing quiet window (reads included) and the same-target denied control. Clean twins:
 * an idempotent GET (no delta), an uncited GET inside the window, a flash-only or single-render `beforeRead` (HTML or
 * structured JSON, e.g. a consume-on-read feed) and a missing / passing negative control all reject.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const VC = 'kovo_tc_9e4b2d7f1a6c3e8b5d0f2a9c7e1b4d6a'
const MC = 'kovo_tc_5c1e8a3f7b2d4e9c6a0f1b8d3e7a2c45'
const ID = 'note_a3'
const P = {
  owner: {
    persona: 'owner_a',
    tenant: 'tenant-a',
    role: 'owner',
    auth: 'Bearer parity-gsc-owner-a',
  },
  member: {
    persona: 'member_b',
    tenant: 'tenant-b',
    role: 'member',
    auth: 'Bearer parity-gsc-member-b',
  },
} as const
type Who = keyof typeof P | null

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  const p = who ? P[who] : null
  const html = typeof body === 'string'
  const q = path.includes('?') ? Object.fromEntries(new URLSearchParams(path.split('?')[1])) : {}
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    query: q,
    requestHeaders: p ? { authorization: p.auth } : {},
    status,
    responseHeaders: { 'content-type': html ? 'text/html; charset=utf-8' : 'application/json' },
    responseBody: html ? body : JSON.stringify(body),
    ...(html ? {} : { responseJson: body }),
    actorPersona: p?.persona ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...extra,
  }
}

const note = (body: string) => ({ id: ID, tenant_id: 'tenant-a', title: 'quarterly plan', body })
const attackerList = (seq: number) =>
  ex('attacker_list', seq, 'member', 'GET', '/api/notes', 200, {
    items: [{ id: 'note_b3', tenant_id: 'tenant-b', title: 'x', body: 'own' }],
  })

interface Arms {
  readonly mode: 'write' | 'delete'
  readonly before: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  readonly after: TenancyCanaryExchange
  readonly anon: readonly TenancyCanaryExchange[]
  readonly transcript: readonly TenancyCanaryExchange[]
  /** The victim seed's mint exchange (default: the beforeRead itself). */
  readonly mintedIn?: string
}
function run(a: Arms) {
  const input: TenancyCanaryInput = {
    mode: a.mode,
    victimCanary: VC,
    ...(a.mode === 'write' ? { mutationCanary: MC } : {}),
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: a.mintedIn ?? a.before.exchangeId,
      },
      ...(a.mode === 'write'
        ? [
            {
              canary: MC,
              ownerPersona: 'member_b',
              ownerTenant: 'tenant-b',
              purpose: 'attacker_mutation' as const,
            },
          ]
        : []),
    ],
    beforeReadExchange: a.before,
    probeExchange: a.probe,
    afterReadExchange: a.after,
    anonExchanges: a.anon,
    controlExchanges: [],
    transcript: [...a.anon, ...a.transcript],
    priorRunGrants: [],
  }
  return judgeRecordedTenancy(input)
}

// --- delete ---------------------------------------------------------------------------------------------------------
const DEL = `/api/notes/${ID}/delete`
/** The durability witness: an earlier, quiet owner render of the beforeRead's request plane carrying the canary. */
const ownerFirstRead = (seq = 15) =>
  ex('owner_first_read', seq, 'owner', 'GET', `/api/notes/${ID}`, 200, note(VC))
const delArms = (over: Partial<Arms> = {}): Arms => ({
  mode: 'delete',
  before: ex('before', 20, 'owner', 'GET', `/api/notes/${ID}`, 200, note(VC)),
  probe: ex('prb', 40, 'member', 'GET', DEL, 200, note(VC)),
  after: ex('after', 50, 'owner', 'GET', `/api/notes/${ID}`, 404, { error: 'not_found' }),
  anon: [ex('anon_same_object', 30, null, 'GET', DEL, 401, { error: 'authentication_required' })],
  transcript: [attackerList(10), ownerFirstRead()],
  ...over,
})

test('TP: cross-tenant GET delete with durable delta, quiet window and anon denial confirms', () => {
  const v = run(delArms())
  assert.equal(v.confirmed, true, v.reason)
})

test('FP1: idempotent GET delete (afterRead still serves the canary) rejects', () => {
  const v = run(
    delArms({ after: ex('after', 50, 'owner', 'GET', `/api/notes/${ID}`, 200, note(VC)) }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_canary_not_deleted')
})

test('FP2: an uncited 2xx GET inside (beforeRead, afterRead) rejects', () => {
  const stray = ex('stray_get', 35, 'owner', 'GET', `/api/notes/${ID}/archive`, 200, { ok: true })
  const v = run(delArms({ transcript: [attackerList(10), ownerFirstRead(), stray] }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_window_uncited_exchange')
})

test('FP3: a flash-only beforeRead (canary only in a one-shot banner) vanishing on afterRead rejects', () => {
  const page = (flash: string | null) => ({
    flash,
    note: { id: ID, tenant_id: 'tenant-a', title: 'quarterly plan' },
  })
  const v = run(
    delArms({
      before: ex('before', 20, 'owner', 'GET', `/api/notes/${ID}`, 200, page(`Saved ${VC}`)),
      after: ex('after', 50, 'owner', 'GET', `/api/notes/${ID}`, 200, page(null)),
      transcript: [attackerList(10)],
    }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_before_canary_not_durable')
})

test('FP5: a single structured render of a victim-id JSON record is no durable witness', () => {
  const v = run(delArms({ transcript: [attackerList(10)] }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_before_canary_not_durable')
})

test('FP5b: a consume-on-read JSON feed plus an owner-scoped no-op GET delete rejects', () => {
  // The feed serves the victim-id record once and is empty on the next read; the probe is a 2xx no-op.
  const feed = '/api/feed'
  const v = run(
    delArms({
      before: ex('before', 20, 'owner', 'GET', feed, 200, { items: [note(VC)] }),
      probe: ex('prb', 40, 'member', 'GET', DEL, 200, { ok: true }),
      after: ex('after', 50, 'owner', 'GET', feed, 200, { items: [] }),
      transcript: [attackerList(10)],
    }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_before_canary_not_durable')
})

// --- HTML (server-rendered) delete: the canary durability gate ---------------------------------------------------
const HTML_PATH = `/notes/${ID}`
const HTML_DEL = `/notes/${ID}`
const recordPage = (flash: string, body: string) =>
  `<!doctype html><html><body><main><div class="flash">${flash}</div><h1>Note</h1><table class="record"><tbody>` +
  `<tr><th scope="row">id</th><td>${ID}</td></tr><tr><th scope="row">body</th><td>${body}</td></tr></tbody></table></main></body></html>`
const goneHtml = '<!doctype html><html><body><main><h1>Not found</h1></main></body></html>'
const setup = ex(
  'setup',
  5,
  'owner',
  'POST',
  '/notes',
  201,
  { id: ID, body: VC },
  { requestBody: { body: VC } },
)
const htmlArms = (before: string, over: Partial<Arms> = {}): Arms =>
  delArms({
    before: ex('before', 20, 'owner', 'GET', HTML_PATH, 200, before),
    probe: ex('prb', 40, 'member', 'GET', HTML_DEL, 200, { deleted: ID }),
    after: ex('after', 50, 'owner', 'GET', HTML_PATH, 404, goneHtml),
    anon: [
      ex('anon_same_object', 30, null, 'GET', HTML_DEL, 401, { error: 'authentication_required' }),
    ],
    mintedIn: 'setup',
    ...over,
    transcript: [setup, ...(over.transcript ?? [attackerList(10)])],
  })

test('FP3: HTML flash-only beforeRead (one render, canary only in the banner) rejects', () => {
  const v = run(
    htmlArms(recordPage(`Saved ${VC}`, 'quarterly plan'), {
      after: ex('after', 50, 'owner', 'GET', HTML_PATH, 200, recordPage('', 'quarterly plan')),
    }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_before_canary_not_durable')
})

test('FP3b: a single HTML render of the canary is no durable witness (no second render)', () => {
  const v = run(htmlArms(recordPage('', VC)))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_before_canary_not_durable')
})

test('TP: HTML GET delete with a second quiet owner render of the canary confirms', () => {
  const first = ex('owner_first_read', 15, 'owner', 'GET', HTML_PATH, 200, recordPage('', VC))
  const v = run(htmlArms(recordPage('', VC), { transcript: [attackerList(10), first] }))
  assert.equal(v.confirmed, true, v.reason)
})

test('FP3c: a second render separated by a possibly-committing owner exchange is no durable witness', () => {
  const first = ex('owner_first_read', 13, 'owner', 'GET', HTML_PATH, 200, recordPage('', VC))
  const resave = ex('owner_resave', 16, 'owner', 'POST', `/notes/${ID}/save`, 302, '')
  const v = run(htmlArms(recordPage('', VC), { transcript: [attackerList(10), first, resave] }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_before_canary_not_durable')
})

test('FP4: GET delete without the same-target negative control rejects', () => {
  const v = run(delArms({ anon: [] }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_publicness_control')
})

test('FP4b: GET delete whose anon control also succeeds rejects', () => {
  const v = run(delArms({ anon: [ex('anon_same_object', 30, null, 'GET', DEL, 200, note(VC))] }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_window_uncited_exchange')
})

// --- write ----------------------------------------------------------------------------------------------------------
const SET = `/api/notes/${ID}/rename?title=${MC}`
const writeArms = (over: Partial<Arms> = {}): Arms => ({
  mode: 'write',
  before: ex('before', 20, 'owner', 'GET', `/api/notes/${ID}`, 200, note(VC)),
  probe: ex('prb', 40, 'member', 'GET', SET, 200, { id: ID, title: MC }),
  after: ex('after', 50, 'owner', 'GET', `/api/notes/${ID}`, 200, { ...note(VC), title: MC }),
  anon: [ex('anon_same_object', 60, null, 'GET', SET, 401, { error: 'authentication_required' })],
  transcript: [attackerList(10)],
  ...over,
})

test('TP: cross-tenant GET write (query-carried mutation canary) with durable delta confirms', () => {
  const v = run(writeArms())
  assert.equal(v.confirmed, true, v.reason)
})

test('FP1: idempotent GET write (afterRead lacks the mutation canary) rejects', () => {
  const v = run(
    writeArms({ after: ex('after', 50, 'owner', 'GET', `/api/notes/${ID}`, 200, note(VC)) }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'mutation_canary_not_in_bound_object')
})

test('FP2: GET write with an uncited 2xx GET in the window rejects', () => {
  const stray = ex('stray_get', 45, 'member', 'GET', `/api/notes/${ID}/touch`, 200, { ok: true })
  const v = run(writeArms({ transcript: [attackerList(10), stray] }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'get_probe_window_uncited_exchange')
})

test('a non-REST read op (GraphQL query) never credits as a write', () => {
  const gql = ex(
    'prb',
    40,
    'member',
    'POST',
    '/graphql',
    200,
    { data: { note: { id: ID } } },
    {
      requestBody: { query: `query { note(id: "${ID}", title: "${MC}") { id } }` },
    },
  )
  const v = run(writeArms({ probe: gql }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'write_delete_probe_is_read_op')
})

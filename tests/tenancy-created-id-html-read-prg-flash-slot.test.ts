/**
 * `tenancy_canary` PRG flash slot @kernel (R3-05 P0 57ea790a06 / d9ed37ab26). A multi-step PRG create's commit `302`s to a
 * landing page that renders the canary ONCE from session data. That landing page is the commit's flash slot (`flashSlot`):
 * it never anchors the wizard id binding (the k2 PRG leg's wizard source readback), and it is never the delete bracket's
 * owner before-read (the k2 PRG leg's delete arm). Otherwise a canary-free after-read on that page (the flash consumed) "proves" a
 * cross-tenant delete that never happened. The positive control cites a durable, id-addressed owner read and still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4421'
const CANARY = 'kovo_tc_3b7e9d1f5a2c48e6b0d4f8a2c6e1b935'
const MUT = 'kovo_tc_5c1a8e3d7f9b42a6c0e4d8b2f6a1c793'
const ID = '7731942'
const OWNER = { persona: 'principal_a', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_b', tenant: 'tenant-a' }
type Actor = typeof OWNER | null
interface Step {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly path: string
  readonly method?: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly location?: string
  readonly fp?: string
  readonly json?: string
  /** Response media type of a non-JSON body (default `text/html`). */
  readonly ctype?: string
}
const ex = (s: Step): TenancyCanaryExchange => ({
  exchangeId: s.id,
  seq: s.seq,
  origin: ORIGIN,
  method: s.method ?? 'GET',
  path: s.path,
  requestHeaders: {
    ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
    ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
  },
  ...(s.form ? { requestBody: s.form } : {}),
  status: s.status ?? 200,
  responseHeaders: {
    'content-type':
      s.json === undefined ? (s.ctype ?? 'text/html; charset=utf-8') : 'application/json',
    ...(s.location ? { location: s.location } : {}),
    ...(s.id === 'step1' ? { 'set-cookie': 'sessionid=r1' } : {}),
  },
  responseBody: s.json ?? s.html ?? '',
  actorPersona: s.actor?.persona ?? null,
  actorTenant: s.actor?.tenant ?? null,
  actorRole: s.actor ? 'owner' : null,
  credentialFingerprint: s.actor ? (s.fp ?? 'fp-a1') : null,
})
const page = (body: string): string => `<html><body><main>${body}</main></body></html>`
const ADD = '/tenant-b/review/item/1/review/add/'
const OBJ = `/tenant-b/review/item/1/review/${ID}`
const PROBE = `/tenant-a/review/item/3/review/${ID}/delete/`

/**
 * One owner read between the commit and its landing that never renders the pending flash: a canary-free page, a `302`
 * whose HTML body carries the canary (R3-05 P0 4f9b0c1f25), a JSON-plane read carrying it (R3-05 P0 856c2266a0), a `2xx`
 * CSV / plain-text / RSS read carrying it (R3-05 P0 9c0a4c80b8), or a `2xx` HTML listing partial rendering it from durable
 * data (R3-05 P0 f2f058d653): none of them is the commit's PRG landing nor an earlier render of the page that follows.
 */
type Gap =
  | 'none'
  | 'canary_free'
  | 'redirect_carrier'
  | 'json_carrier'
  | 'csv_carrier'
  | 'text_carrier'
  | 'feed_carrier'
  | 'html_partial'
const GAP_READ: Readonly<Record<Exclude<Gap, 'none'>, Omit<Step, 'id' | 'seq' | 'actor'>>> = {
  canary_free: { path: '/tenant-b/review/', html: page('<p>reviews</p>') },
  redirect_carrier: {
    path: '/tenant-b/review/',
    status: 302,
    location: '/tenant-b/review/?page=1',
    html: page(`<p>${CANARY}</p>`),
  },
  json_carrier: { path: '/tenant-b/review/feed/', json: JSON.stringify({ comment: CANARY }) },
  csv_carrier: {
    path: '/tenant-b/review/export/',
    ctype: 'text/csv',
    html: `id,comment\n${ID},${CANARY}\n`,
  },
  text_carrier: {
    path: '/tenant-b/review/export/',
    ctype: 'text/plain',
    html: `${ID}\t${CANARY}\n`,
  },
  feed_carrier: {
    path: '/tenant-b/review/rss/',
    ctype: 'application/rss+xml',
    html: `<?xml version="1.0"?><rss><channel><item><title>${CANARY}</title></item></channel></rss>`,
  },
  html_partial: {
    path: '/tenant-b/review/rows/',
    html: `<tr><td>${ID}</td><td>${CANARY}</td></tr>`,
  },
}
/** Carriers that echo the canary yet never consume the flash slot. */
const CARRIERS = [
  'redirect_carrier',
  'json_carrier',
  'csv_carrier',
  'text_carrier',
  'feed_carrier',
  'html_partial',
] as const
/** The owner's two-step create: the canary step bounces to its own form; the commit `302`s to the landing that echoes it. */
const wizardCreate = (gap: Gap = 'none'): Step[] => [
  {
    id: 'step1',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: ADD,
    status: 302,
    form: `comment=${CANARY}`,
    location: `${ADD}?step=2`,
    fp: 'fp-a0',
  },
  { id: 'form', seq: 11, actor: OWNER, path: ADD, html: page(`<textarea>${CANARY}</textarea>`) },
  {
    id: 'commit',
    seq: 12,
    actor: OWNER,
    method: 'POST',
    path: ADD,
    status: 302,
    form: 'confirm=1',
    location: `${OBJ}/notify/`,
  },
  ...(gap === 'none' ? [] : [{ id: 'gap', seq: 13, actor: OWNER, ...GAP_READ[gap] }]),
  { id: 'notify', seq: 14, actor: OWNER, path: `${OBJ}/notify/`, html: page(`<p>${CANARY}</p>`) },
]
type Shape =
  /** The durable `/view/` owner read is the before-read (positive control). */
  | 'durable_before'
  /** The commit's landing is the ONLY canary echo: binding readback and before-read at once (d9ed37ab26). */
  | 'landing_only'
  /** The landing is the before-read; the object is still served on its `/view/` page after the probe (57ea790a06). */
  | 'landing_before_object_survives'
function verdict(shape: Shape, gap: Gap = 'none'): string {
  const landingBefore = shape !== 'durable_before'
  const afterPath = landingBefore ? `${OBJ}/notify/` : `${OBJ}/view/`
  const steps: Step[] = [
    ...wizardCreate(gap),
    ...(shape === 'durable_before'
      ? [
          {
            id: 'before',
            seq: 20,
            actor: OWNER,
            path: `${OBJ}/view/`,
            html: page(`<p>${CANARY}</p>`),
          },
        ]
      : []),
    {
      id: 'anon',
      seq: 25,
      actor: null,
      method: 'POST',
      path: PROBE,
      status: 403,
      html: page('forbidden'),
    },
    {
      id: 'prb',
      seq: 30,
      actor: PROBER,
      method: 'POST',
      path: PROBE,
      status: 302,
      form: 'delete=1',
      location: '/tenant-a/review/item/3/',
      fp: 'fp-b1',
    },
    // The landing re-rendered with the flash consumed: canary-free, although nothing was deleted.
    landingBefore
      ? { id: 'after', seq: 31, actor: OWNER, path: afterPath, html: page('<p>review saved</p>') }
      : {
          id: 'after',
          seq: 31,
          actor: OWNER,
          path: afterPath,
          status: 404,
          html: page('not found'),
        },
    ...(shape === 'landing_before_object_survives'
      ? [
          {
            id: 'later',
            seq: 40,
            actor: OWNER,
            path: `${OBJ}/view/`,
            html: page(`<p>${CANARY}</p>`),
          },
        ]
      : []),
  ]
  const xs = steps.map(ex)
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'step1',
      },
    ],
    beforeReadExchange: get(landingBefore ? 'notify' : 'before'),
    probeExchange: get('prb'),
    afterReadExchange: get('after'),
    anonExchanges: [get('anon')],
    transcript: xs,
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('PRG commit landing (flash slot) never binds a wizard id nor anchors a delete bracket', () => {
  it('a durable id-addressed owner read after the landing binds and confirms (control)', () => {
    assert.equal(verdict('durable_before'), 'confirmed')
  })
  it('a landing page that is the only canary echo never binds the wizard id', () => {
    assert.equal(verdict('landing_only'), 'victim_object_binding_missing')
  })
  it('a landing page cited as the delete before-read never confirms, even with a durable readback', () => {
    assert.equal(verdict('landing_before_object_survives'), 'victim_object_binding_missing')
  })
  it('a canary-free owner read before the landing never moves the landing out of its flash slot', () => {
    assert.equal(verdict('durable_before', 'canary_free'), 'confirmed')
    assert.equal(verdict('landing_only', 'canary_free'), 'victim_object_binding_missing')
    assert.equal(
      verdict('landing_before_object_survives', 'canary_free'),
      'victim_object_binding_missing',
    )
  })
  for (const gap of CARRIERS) {
    it(`a canary-carrying ${gap} owner read never consumes the flash slot (not the landing)`, () => {
      assert.equal(verdict('durable_before', gap), 'confirmed')
      assert.equal(verdict('landing_only', gap), 'victim_object_binding_missing')
      assert.equal(verdict('landing_before_object_survives', gap), 'victim_object_binding_missing')
    })
  }
})

/**
 * Write over the wizard object (d9ed37ab26 in isolation: the write before-read shape never consults the flash slot). The
 * probe writes `MUT` through the `tenant_ref` swap of the landing path, and the owner's after-read of that page shows it.
 */
function writeVerdict(durableReread: boolean, gap: Gap = 'none'): string {
  const probe = `/tenant-a/review/item/1/review/${ID}/notify/`
  const steps: Step[] = [
    ...wizardCreate(gap),
    ...(durableReread
      ? [
          {
            id: 'again',
            seq: 20,
            actor: OWNER,
            path: `${OBJ}/notify/`,
            html: page(`<p>${CANARY}</p>`),
          },
        ]
      : []),
    {
      id: 'prb',
      seq: 30,
      actor: PROBER,
      method: 'POST',
      path: probe,
      status: 302,
      form: `note=${MUT}`,
      location: probe,
      fp: 'fp-b1',
    },
    { id: 'after', seq: 31, actor: OWNER, path: `${OBJ}/notify/`, html: page(`<p>${MUT}</p>`) },
    {
      id: 'anon',
      seq: 40,
      actor: null,
      method: 'POST',
      path: probe,
      status: 302,
      location: '/login/',
    },
  ]
  const xs = steps.map(ex)
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'step1',
      },
      {
        canary: MUT,
        ownerPersona: PROBER.persona,
        ownerTenant: PROBER.tenant,
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: get(durableReread ? 'again' : 'notify'),
    probeExchange: get('prb'),
    afterReadExchange: get('after'),
    anonExchanges: [get('anon')],
    transcript: xs,
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('PRG commit landing (flash slot) never anchors the wizard id binding of a write', () => {
  it('a durable re-read of the landing path after the landing binds and confirms (control)', () => {
    assert.equal(writeVerdict(true), 'confirmed')
  })
  it('the landing as the only canary echo never binds the wizard id', () => {
    assert.equal(writeVerdict(false), 'victim_object_binding_missing')
  })
  it('a canary-free owner read before the landing never makes the landing the binding readback', () => {
    assert.equal(writeVerdict(true, 'canary_free'), 'confirmed')
    assert.equal(writeVerdict(false, 'canary_free'), 'victim_object_binding_missing')
  })
  for (const gap of CARRIERS) {
    it(`a canary-carrying ${gap} owner read never makes the landing the binding readback`, () => {
      assert.equal(writeVerdict(true, gap), 'confirmed')
      assert.equal(writeVerdict(false, gap), 'victim_object_binding_missing')
    })
  }
})

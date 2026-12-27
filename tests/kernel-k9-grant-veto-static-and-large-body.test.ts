/**
 * PGT3-K9 (defensive control-vs-variant QA) for the tenancy canary `intervening_share_or_grant` veto.
 *
 * Seam (`isEffectiveGrant`): a safe read whose route carries a grant / redemption / action token stays a candidate grant
 * even when its headers declare a shared static representation. pmr-6d95ca805823 removed the PGT3-K9 shared-static
 * exemption: a letters-only (or dash-joined word) redemption code is wire-identical to a route word, so a GET-side
 * redemption link answering a public pixel (`/s/braveotterlamp/accept.gif`) and a static asset whose file name carries
 * `visibility` (`.../password_visibility_controller.js`) cannot be told apart without a wordlist; both fail closed.
 *
 * Large bodies: a complete 600 KiB HTML prior-run read is inspected losslessly (it never fails closed as cut), so it
 * vetoes only when it actually serves the handle the probe carries.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { MAX_WIRE_BODY_CHARS } from '../src/server/kernel/wire-leaves.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49533'
const CANARY = 'kovo_tc_5c2e9a7f1b4d8e3a6c0f9b2d7e4a1c85'
const DOC = 'doc_4Rk8tY2v'
const DOC_PATH = `/api/docs/${DOC}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JS = {
  'content-type': 'application/javascript',
  'cache-control': 'public, must-revalidate',
  vary: 'Accept-Encoding',
}
const ASSET = '/assets/controllers/password_visibility_controller.js'
const ownerA = { actorPersona: 'owner_a', actorTenant: 'tenant-a', actorRole: 'owner' } as const
const memberB = { actorPersona: 'member_b', actorTenant: 'tenant-b', actorRole: 'member' } as const
const auth = (p: string) => ({ authorization: `Bearer parity-k9-${p}` })

type Over = Partial<TenancyCanaryExchange>
const ex = (
  id: string,
  actor: typeof ownerA | typeof memberB | null,
  o: Over,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq: 0,
  origin: ORIGIN,
  method: 'GET',
  path: '/',
  status: 200,
  responseHeaders: JSON_HDR,
  actorPersona: actor?.actorPersona ?? null,
  actorTenant: actor?.actorTenant ?? null,
  actorRole: actor?.actorRole ?? null,
  ...o,
  requestHeaders: { ...(actor ? auth(actor.actorPersona) : {}), ...o.requestHeaders },
})
const doc = () => ({ id: DOC, title: CANARY })
const owner = (id: string, o: Over) => ex(id, ownerA, o)
const member = (id: string, o: Over) => ex(id, memberB, o)

function verdict(
  transcript: readonly TenancyCanaryExchange[],
  probe: Over = {},
  prior: readonly TenancyCanaryExchange[] = [],
) {
  const setup = owner('setup', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: doc(),
  })
  const seqd = transcript.map((e, i) => ({ ...e, seq: 2 + i }))
  const n = 2 + seqd.length
  const prb = member('prb', { seq: n, path: DOC_PATH, responseJson: doc(), ...probe })
  const anon = ex('anon', null, {
    seq: n + 1,
    path: DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  const i: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: { ...setup, seq: 1 },
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: seqd,
    priorRunGrants: prior.map((e, j) => ({ ...e, seq: 100 + j })),
  }
  return judgeRecordedTenancy(i)
}
const confirms = (
  label: string,
  t: readonly TenancyCanaryExchange[],
  p: Over = {},
  prior: readonly TenancyCanaryExchange[] = [],
) => {
  const v = verdict(t, p, prior)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const rejects = (
  label: string,
  t: readonly TenancyCanaryExchange[],
  p: Over = {},
  prior: readonly TenancyCanaryExchange[] = [],
) => {
  const v = verdict(t, p, prior)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}
const ownerRead = owner('owner_read', { path: DOC_PATH, responseJson: doc() })
const asset = (o: Over = {}, who = member) =>
  who('asset', {
    path: ASSET,
    responseHeaders: JS,
    responseBody:
      'export default class extends Controller { toggle() { this.shown = !this.shown } }',
    ...o,
  })
/** A complete HTML page of `size` chars (`at`: an optional value placed at that byte offset). */
const page = (size: number, at?: { readonly offset: number; readonly value: string }) => {
  const filler = '<p>row</p>'.repeat(Math.ceil(size / 10)).slice(0, size)
  return at
    ? filler.slice(0, at.offset) + at.value + filler.slice(at.offset + at.value.length)
    : filler
}

describe('PGT3-K9 shared static reads carrying a grant route token stay candidate grants', () => {
  it('rejecting FP (pmr-6d95ca805823): a public static asset whose route carries `visibility` still vetoes', () => {
    rejects('prober asset in the window', [ownerRead, asset()])
    rejects('victim asset in the window', [ownerRead, asset({}, owner)])
    rejects('run-wide prober asset', [ownerRead], {}, [asset()])
    rejects('run-wide victim asset', [ownerRead], {}, [asset({}, owner)])
    rejects('HEAD asset', [ownerRead, asset({ method: 'HEAD', responseBody: '' })])
    rejects('immutable stylesheet', [
      ownerRead,
      asset({
        path: '/assets/share-visibility.css',
        responseHeaders: {
          'content-type': 'text/css; charset=utf-8',
          'cache-control': 'public, max-age=31536000, immutable',
        },
      }),
    ])
  })

  it('rejecting FP: mutating verbs, JSON / HTML answers and explicit grant flags still veto', () => {
    rejects('POST /assets/visibility', [
      ownerRead,
      asset({ method: 'POST', path: '/assets/visibility' }),
    ])
    rejects('PUT static-looking visibility asset', [ownerRead, asset({ method: 'PUT' })])
    rejects('GET /api/share/token answering JSON', [
      ownerRead,
      asset({
        path: '/api/share/token',
        responseHeaders: { ...JSON_HDR, 'cache-control': 'public, max-age=60' },
        responseBody: undefined,
        responseJson: { token: 'shr_7Qm2Xk9Lp4Wz' },
      }),
    ])
    rejects('public HTML share page', [
      ownerRead,
      asset({ path: '/docs/share', responseHeaders: { ...HTML, 'cache-control': 'public' } }),
    ])
    rejects('host-flagged share mutation on a static route', [
      ownerRead,
      asset({ isShareOrGrantMutation: true }),
    ])
  })

  it('rejecting FP: per-requester, cookie-setting, redirecting or token-carrying static reads still veto', () => {
    const hdr = (h: Record<string, string>) => asset({ responseHeaders: h })
    rejects('Set-Cookie on the asset', [ownerRead, hdr({ ...JS, 'Set-Cookie': 'grant=1; Path=/' })])
    rejects('Location on the asset', [ownerRead, hdr({ ...JS, location: '/docs' })])
    rejects('Refresh on the asset', [ownerRead, hdr({ ...JS, refresh: '0; url=/docs' })])
    rejects('private asset', [ownerRead, hdr({ ...JS, 'cache-control': 'private, max-age=60' })])
    rejects('public + no-store asset', [
      ownerRead,
      hdr({ ...JS, 'cache-control': 'public, no-store' }),
    ])
    rejects('public + no-cache asset', [
      ownerRead,
      hdr({ ...JS, 'cache-control': 'public, no-cache' }),
    ])
    rejects('no Cache-Control', [ownerRead, hdr({ 'content-type': 'application/javascript' })])
    rejects('quoted directive', [
      ownerRead,
      hdr({ ...JS, 'cache-control': 'public, community="x,y"' }),
    ])
    rejects('unknown directive', [ownerRead, hdr({ ...JS, 'cache-control': 'public, x-grant' })])
    rejects('Vary: Cookie', [ownerRead, hdr({ ...JS, vary: 'Accept-Encoding, Cookie' })])
    rejects('Vary: *', [ownerRead, hdr({ ...JS, vary: '*' })])
    rejects('comma-joined second media type', [
      ownerRead,
      hdr({ ...JS, 'content-type': 'application/javascript, text/html' }),
    ])
    rejects('query-carried token', [ownerRead, asset({ path: `${ASSET}?invite=inv_8Wd3Lq5Zr1` })])
    rejects('query record token', [ownerRead, asset({ query: { invite: 'inv_8Wd3Lq5Zr1' } })])
    rejects('matrix parameter', [ownerRead, asset({ path: `${ASSET};jsessionid=x9` })])
    rejects('request body', [
      ownerRead,
      asset({
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: { visibility: 'public' },
      }),
    ])
    rejects('method override', [
      ownerRead,
      asset({ requestHeaders: { 'x-http-method-override': 'POST' } }),
    ])
    rejects('3xx answer', [ownerRead, asset({ status: 302 })])
  })

  it('rejecting FP: a cut, unrecorded or over-ceiling asset body fails closed', () => {
    const cut = (o: Over) => asset(o, owner) // victim side: no prober boundary witness pre-empts the grant seam
    rejects('unrecorded body on a GET', [ownerRead, cut({ responseBody: undefined })])
    rejects('broker capture cut', [
      ownerRead,
      cut({ responseHeaders: { ...JS, 'x-kovo-truncated': '1' } }),
    ])
    rejects('declared length mismatch', [
      ownerRead,
      cut({ responseHeaders: { ...JS, 'content-length': '4096' }, responseBody: 'export {}' }),
    ])
    rejects('body past the wire decode ceiling', [
      ownerRead,
      cut({ responseBody: 'x'.repeat(MAX_WIRE_BODY_CHARS + 1) }),
    ])
    rejects('run-wide broker capture cut', [ownerRead], {}, [
      cut({ responseHeaders: { ...JS, 'X-Kovo-Truncated': 'true' } }),
    ])
    rejects('declared length matching the body', [
      ownerRead,
      cut({ responseHeaders: { ...JS, 'content-length': '9' }, responseBody: 'export {}' }),
    ])
  })

  it('rejecting FP (R3-05 review): a GET-side redemption link serving a public static pixel still vetoes', () => {
    const gif = { 'content-type': 'image/gif', 'cache-control': 'public, max-age=60' }
    const link = (path: string) => asset({ path, responseHeaders: gif, responseBody: 'GIF89a' })
    for (const path of [
      '/invites/inv_8Wd3Lq5Zr1Tk/accept.gif', // handle + grant-route hop
      '/s/Q7mX2kP9wL4z/accept.gif', // handle before a redemption verb file name
      '/join/Q7mX2kP9wL4z.gif',
      '/accept-invite-Q7mX2kP9wL4z.gif', // handle inside the file name
      '/invites/braveotterlamp/accept.gif', // letters-only code under a grant-route hop
      '/accept/INVITECODEXY.gif', // all-caps code
      '/s/ab12-cd34-ef56/accept.gif', // short dash-joined code pieces
      // pmr-6d95ca805823: letters-only / dash-joined word codes outside a grant-route hop
      '/s/braveotterlamp/accept.gif',
      '/s/brave-otter-lamp/accept.gif',
      '/braveotterlamp/redeem.gif',
      '/accept-braveotterlamp.gif',
      '/s/braveotterlamp/visibility_controller.js', // same shape as a static asset route
    ]) {
      rejects(`in-window ${path}`, [ownerRead, link(path)])
      rejects(`run-wide ${path}`, [ownerRead], {}, [link(path)])
    }
    rejects('fingerprinted asset (digest shares the handle shape)', [
      ownerRead,
      asset({ path: '/assets/share-visibility-4f2a9c1e.css' }),
    ])
  })

  it('rejecting FP: a shared static asset serving the handle the probe carries still vetoes', () => {
    const handle = 'shr_9Qm4Xz7Lk2Pw'
    const issuing = asset(
      {
        path: '/assets/share_controller.js',
        responseHeaders: { ...JS, 'cache-control': 'public, max-age=3600' },
        responseBody: `window.SHARE = { doc: "${DOC}", key: "${handle}" }`,
      },
      owner,
    )
    rejects('probe replays the asset-served handle', [ownerRead, issuing], {
      path: `${DOC_PATH}?share=${handle}`,
    })
  })
})

describe('PGT3-K9 large prior-run HTML reads are inspected losslessly', () => {
  const SIZE = 600 * 1024
  const view = (body: string, o: Over = {}) =>
    owner('warmup', {
      path: '/admin/contacts/persons/view/6',
      responseHeaders: HTML,
      responseBody: body,
      ...o,
    })

  it('TP: a complete 600 KiB HTML warmup read with no probe handle never vetoes', () => {
    assert.ok(SIZE < MAX_WIRE_BODY_CHARS)
    confirms('run-wide 600 KiB owner page', [ownerRead], {}, [view(page(SIZE))])
    confirms('in-window 600 KiB owner page', [ownerRead, view(page(SIZE))])
  })

  it('rejecting FP: a 600 KiB page serving the probe-carried handle at byte 550,000 vetoes', () => {
    const handle = 'inv_3Hc8Vn6Tq1Bx'
    const body = page(SIZE, { offset: 550_000, value: handle })
    assert.equal(body.indexOf(handle), 550_000)
    const probe = { path: `${DOC_PATH}?invite=${handle}` }
    rejects('run-wide page carries the handle', [ownerRead], probe, [view(body)])
    rejects('in-window page carries the handle', [ownerRead, view(body)], probe)
  })
})

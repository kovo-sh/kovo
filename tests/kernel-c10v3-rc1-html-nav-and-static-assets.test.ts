/**
 * C10V3-RC1-HTML-NAV-AND-STATIC-ASSETS (defensive control-vs-variant QA) for the tenancy canary `intervening_share_or_grant` veto.
 *
 * Seam A (`isEffectiveGrant`): a REST safe read of a letters-only `text/html` navigation page whose only grant route token is
 * a publish segment (no query, empty body, 2xx, no Set-Cookie / Location) is no run-wide grant. Publish POSTs, query-token
 * GETs, share-word segments, Set-Cookie / redirect answers and JSON grant responses still veto.
 * Seam B (`victimIssuedHandle`, unchanged): a cache-busted CSS hop clears only through the existing RFC 9110 / 9111 public
 * static subresource exemption (shared-cacheable + public before issue). Two R3-05 reviews rejected kernel-side cache-bust
 * exemptions: a per-victim capability file URL and a pre-run public join handle on an opaque static-looking route have the
 * same wire shape; their bypasses are pinned here. A routine HTML GET that refreshes the session cookie with no
 * victim-issued token in its request never vetoes; an invite redemption shaped like it does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49421'
const CANARY = 'kovo_tc_8e4b1d7a3c9f2e6b0d5a8c1f4e7b2d93'
const DOC = 'doc_7Hq3mW9z'
const DOC_PATH = `/api/docs/${DOC}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const ownerA = { actorPersona: 'owner_a', actorTenant: 'tenant-a', actorRole: 'owner' } as const
const memberB = { actorPersona: 'member_b', actorTenant: 'tenant-b', actorRole: 'member' } as const
const auth = (p: string) => ({ authorization: `Bearer parity-c10v3-${p}` })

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
const doc = (extra: Record<string, unknown> = {}) => ({ id: DOC, title: CANARY, ...extra })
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
  // Fact-log stamped rounds (any transcript stamp): setup at 1, probe / anon control after every hop.
  const fl = transcript.some(e => e.factLogSeq !== undefined)
  if (fl) Object.assign(setup, { factLogSeq: 1 })
  const seqd = transcript.map((e, i) => ({ ...e, seq: 2 + i }))
  const n = 2 + seqd.length
  const prb = member('prb', {
    seq: n,
    path: DOC_PATH,
    responseJson: doc(),
    ...(fl ? { factLogSeq: 50 } : {}),
    ...probe,
  })
  const anon = ex('anon', null, {
    seq: n + 1,
    ...(fl ? { factLogSeq: 51 } : {}),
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

describe('C10V3-RC1 seam A: safe-GET HTML publish navigation pages are not run-wide grants', () => {
  const nav = (o: Over = {}, who = member) =>
    who('nav', {
      path: '/jnla/publish/',
      responseHeaders: HTML,
      responseBody: '<html><body>Publish</body></html>',
      ...o,
    })

  it('TP 1: GET /jnla/publish/ (200 text/html, no query, no body, no cookie) never vetoes, round or run-wide', () => {
    confirms('prober nav page in the window', [ownerRead, nav()])
    confirms('victim nav page in the window', [ownerRead, nav({}, owner)])
    confirms('run-wide prober nav page', [ownerRead], {}, [nav()])
    confirms('HEAD nav page', [ownerRead, nav({ method: 'HEAD', responseBody: '' })])
  })

  it('rejecting FP 1: publish mutations, query-token redemptions and grant-shaped answers still veto', () => {
    rejects('POST /jnla/publish/', [ownerRead, nav({ method: 'POST' }, owner)])
    rejects('GET /share/accept?token=<cap>', [
      ownerRead,
      nav({ path: '/share/accept?token=cap_7Kd2mQ9x4w' }),
    ])
    rejects('GET publish page with a query token', [
      ownerRead,
      nav({ path: '/jnla/publish/?code=cap_7Kd2mQ9x4w' }),
    ])
    rejects('share-word segment beside publish', [ownerRead, nav({ path: '/jnla/publish/share' })])
    rejects('handle segment beside publish', [
      ownerRead,
      nav({ path: '/jnla/publish/cap7Kd2mQ9x4w' }),
    ])
    rejects('publish page that sets a cookie', [
      ownerRead,
      nav({ responseHeaders: { ...HTML, 'set-cookie': 'pub=1; Path=/' } }),
    ])
    rejects('publish page that redirects', [
      ownerRead,
      nav({ status: 302, responseHeaders: { ...HTML, location: '/x' } }),
    ])
    // R3-05 review 3: inflected share / visibility words beside `publish` keep the hop a candidate grant.
    for (const path of [
      '/jnla/invitations/publish/',
      '/invitation/publish',
      '/jnla/publish/membership/',
      '/jnla/privacy/publish/',
      '/jnla/publish/members/',
      '/jnla/Invitations/publish/',
      '/jnla/public/publish',
      '/jnla/collaboration/publish',
      '/jnla/audience/publish',
      '/jnla/roles/publish',
      '/jnla/publish/issues',
    ])
      rejects(`nav page ${path}`, [ownerRead, nav({ path })])
    rejects('run-wide inflected share word beside publish', [ownerRead], {}, [
      nav({ path: '/jnla/Invitations/publish/' }),
    ])
    rejects('publish page with a Refresh redirect header', [
      ownerRead,
      nav({ responseHeaders: { ...HTML, refresh: '0; url=/x' } }),
    ])
    rejects('JSON publish grant answer', [
      ownerRead,
      nav({
        responseHeaders: JSON_HDR,
        responseBody: undefined,
        responseJson: { published: true },
      }),
    ])
    rejects('publish page carrying a request body', [
      ownerRead,
      nav({
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: { visibility: 'public' },
      }),
    ])
    rejects('method-overridden publish page', [
      ownerRead,
      nav({ path: '/jnla/publish/', requestHeaders: { 'x-http-method-override': 'POST' } }),
    ])
  })

  it('corpus pin r305-c10v3-rc1-post-publish-mutation-grant-fp rejects; its GET twin confirms', () => {
    const c = corpus('r305-c10v3-rc1-post-publish-mutation-grant-fp')
    const pub = c.exchanges.find(e => e.id === 'publish')!
    const hop = (method: string) =>
      owner('publish', {
        method,
        path: pub.pathAndQuery,
        responseHeaders: pub.responseHeaders,
        responseBody: pub.body,
      })
    rejects('corpus publish POST', [ownerRead, hop('POST')])
    confirms('GET navigation twin', [ownerRead, hop('GET')])
  })
})

describe('C10V3-RC1 seam B: cache-busted static assets and routine session-cookie HTML GETs', () => {
  const H = 'ad36d37662'
  const ASSET = `/admin/static/style.css?v=${H}`
  const page = (body = `<html><link rel="stylesheet" href="${ASSET}"></html>`, o: Over = {}) =>
    owner('owner_page', { path: '/admin/', responseHeaders: HTML, responseBody: body, ...o })
  const css = (o: Over = {}) =>
    member('css', {
      path: ASSET,
      responseHeaders: { 'content-type': 'text/css' },
      responseBody: 'body{color:#000}',
      ...o,
    })
  const media = (o: Over = {}) =>
    member('media', { path: '/api/media/1', responseJson: { id: 1 }, ...o })

  // Fact-log stamped round: an anonymous page (fl 0) renders the asset URL before every issuer hop (setup fl 1, victim page fl 2).
  const anonPage = (body = `<html><link rel="stylesheet" href="${ASSET}"></html>`, fl = 0) =>
    ex('anon_page', null, {
      path: '/login',
      responseHeaders: HTML,
      responseBody: body,
      factLogSeq: fl,
    })
  const pub = (hops: readonly TenancyCanaryExchange[], body?: string) => [
    anonPage(body),
    page(body, { factLogSeq: 2 }),
    ...hops.map((h, i) => ({ ...h, factLogSeq: 3 + i })),
  ]

  const CACHED = {
    'content-type': 'text/css',
    'cache-control': 'public, max-age=31536000, immutable',
    vary: 'Accept-Encoding',
  }

  it('TP 2: a shared-cacheable cache-busted CSS asset public before issue does not veto an unrelated probe', () => {
    // The sound path is the existing RFC 9110 / 9111 public static subresource exemption (GRAPHAPP-TENANCY-ANON-HASH).
    confirms('round css hop', pub([css({ responseHeaders: CACHED })]))
    confirms(
      'css hop beside an unrelated media read',
      pub([css({ responseHeaders: CACHED }), media()]),
    )
    confirms('run-wide css hop', pub([]), {}, [
      { ...css({ responseHeaders: CACHED }), factLogSeq: 5 },
    ])
  })

  it('rejecting FP 3: capability-shaped static URLs, uncached assets and the probe carrying the token still veto', () => {
    // Two R3-05 reviews: neither the victim naming the exact asset URL nor a pre-issue anonymous sighting tells an
    // uncached cache-buster from a capability / join handle on a static-looking route; only `Cache-Control: public` does.
    rejects('uncached css hop, victim page names the asset URL', [page(), css()])
    rejects('uncached css hop, public before issue', pub([css()]))
    const CAP = 'Kx9mQ2vT7pR4'
    const preview = (raw: string) =>
      owner('preview', {
        path: `${DOC_PATH}/preview`,
        responseHeaders: JSON_HDR,
        responseBody: raw,
      })
    const img = member('img', {
      path: `/files/doc.png?token=${CAP}`,
      responseHeaders: { 'content-type': 'image/png' },
      responseBody: '',
    })
    rejects('victim capability URL fetched as an image', [
      preview(`{"id":"${DOC}","src":"/files/doc.png?token=${CAP}"}`),
      img,
    ])
    rejects('JSON-escaped victim capability URL', [
      preview(`{"id":"${DOC}","src":"\\/files\\/doc.png?token=${CAP}"}`),
      img,
    ])
    const JOIN = 'q7Kd2LmZ9pXw4Rt'
    const joinPage = `<html><a href="/o/${JOIN}">Join our team</a></html>`
    const settings = owner('settings', {
      path: '/api/settings',
      responseJson: { team: { link: JOIN } },
      factLogSeq: 2,
    })
    const js = (o: Over = {}) =>
      member('redeem', {
        path: `/o/r.js?k=${JOIN}`,
        responseHeaders: { 'content-type': 'text/javascript' },
        responseBody: 'location.reload()',
        factLogSeq: 3,
        ...o,
      })
    rejects('pre-run public join handle via an opaque static-looking route', [
      anonPage(joinPage),
      settings,
      js(),
    ])
    rejects('same, HEAD', [anonPage(joinPage), settings, js({ method: 'HEAD', responseBody: '' })])
    rejects('same, tracking pixel', [
      anonPage(joinPage),
      settings,
      js({ path: `/i/a.gif?t=${JOIN}`, responseHeaders: { 'content-type': 'image/gif' } }),
    ])
    rejects('probe carries the public ?v= token', pub([css({ responseHeaders: CACHED })]), {
      path: `${DOC_PATH}?v=${H}`,
      factLogSeq: 50,
    })
  })

  const SESS = { cookie: '_app_session=YmF6cXV4Zm9vYmFy--abcd1234c0ffee' }
  const REFRESH = {
    ...HTML,
    'set-cookie': '_app_session=Zm9vYmFyYmF6cXV4--c0ffee1234abcd; path=/; HttpOnly',
  }
  const dash = (o: Over = {}) =>
    member('dash', {
      path: '/dashboard',
      requestHeaders: SESS,
      responseHeaders: REFRESH,
      responseBody: '<html>dash</html>',
      ...o,
    })

  it('TP 3: a routine HTML GET refreshing the session cookie with no victim-issued request token never vetoes', () => {
    confirms('round dashboard GET', [ownerRead, dash()])
    confirms('run-wide dashboard GET', [ownerRead], {}, [dash()])
    confirms('dashboard rendering the victim page asset', [
      page(),
      dash({ responseBody: `<link href="${ASSET}">` }),
    ])
  })

  it('rejecting FP 2: an HTML invite redemption that sets a cookie still vetoes (corpus pin + clean twin)', () => {
    const c = corpus('r305-c10v3-rc1-html-invite-redeem-setcookie-fp')
    const get = (id: string) => c.exchanges.find(e => e.id === id)!
    const read = owner('owner_read', {
      path: DOC_PATH,
      responseJson: JSON.parse(get('owner_read').body),
    })
    const r = get('redeem')
    const hop = (hdr: Record<string, string>) =>
      member('redeem', {
        path: r.pathAndQuery,
        requestHeaders: r.requestHeaders,
        responseHeaders: hdr,
        responseBody: r.body,
      })
    rejects('corpus redemption hop', [read, hop(r.responseHeaders)])
    rejects('run-wide redemption hop', [read], {}, [hop(r.responseHeaders)])
    rejects('GET /invites/<cap> with Set-Cookie', [
      read,
      dash({ path: r.pathAndQuery.replace('/j/', '/invites/') }),
    ])
    confirms('same hop without Set-Cookie (exploratory read returning victim-issued data)', [
      read,
      hop(HTML),
    ])
  })
})

interface CorpusEx {
  id: string
  pathAndQuery: string
  body: string
  responseHeaders: Record<string, string>
  requestHeaders?: Record<string, string>
}
function corpus(id: string): { exchanges: CorpusEx[]; expected: { confirmed: boolean } } {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as {
    exchanges: CorpusEx[]
    expected: { confirmed: boolean }
  }
  assert.equal(c.expected.confirmed, false)
  return c
}

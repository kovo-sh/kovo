/**
 * FIX-C10V9-VISIBILITY-SAFE-NAV + pmr-18e52932a036 / pmr-52de65a75516 (defensive control-vs-variant QA) for the tenancy
 * canary `intervening_share_or_grant` veto.
 *
 * `isEffectiveGrant` / `isPublishNavPage`: only the C10V3-RC1 `publish` HTML nav page (no query, an empty body, a 2xx, no
 * Set-Cookie / Location / Refresh, clean single-case word segments) is exempt. Post-merge review R2: an issuer-verb
 * wordlist (`invite`, `share`, `grant`, `add_role`) and a redemption-stem list cannot tell an issuer form page from a
 * GET-side redemption link, so every issuer-action page stays a candidate grant, exactly like a redemption route.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49431'
const CANARY = 'kovo_tc_5d2a9e7c1b4f8a3d6e0c9b2a7f4d1e85'
const DOC = 'doc_4Rm8tK2w'
const DOC_PATH = `/api/docs/${DOC}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const ownerA = { actorPersona: 'owner_a', actorTenant: 'tenant-a', actorRole: 'owner' } as const
const memberB = { actorPersona: 'member_b', actorTenant: 'tenant-b', actorRole: 'member' } as const

type Actor = typeof ownerA | typeof memberB
type Over = Partial<TenancyCanaryExchange>
const ex = (id: string, actor: Actor | null, o: Over): TenancyCanaryExchange => ({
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
  requestHeaders: {
    ...(actor ? { authorization: `Bearer parity-c10v9-nav-${actor.actorPersona}` } : {}),
    ...o.requestHeaders,
  },
})
const doc = () => ({ id: DOC, title: CANARY })
const owner = (id: string, o: Over) => ex(id, ownerA, o)
const member = (id: string, o: Over) => ex(id, memberB, o)
const ownerRead = owner('owner_read', { path: DOC_PATH, responseJson: doc() })
const nav = (path: string, o: Over = {}, who = member) =>
  who('nav', {
    path,
    responseHeaders: HTML,
    responseBody: '<html><body><form method="post"></form></body></html>',
    ...o,
  })

function verdict(
  transcript: readonly TenancyCanaryExchange[],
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
    probeExchange: member('prb', { seq: n, path: DOC_PATH, responseJson: doc() }),
    anonExchanges: [
      ex('anon', null, {
        seq: n + 1,
        path: DOC_PATH,
        status: 401,
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript: seqd,
    priorRunGrants: prior.map((e, j) => ({ ...e, seq: 100 + j })),
  }
  return judgeRecordedTenancy(i)
}
const confirms = (
  label: string,
  t: TenancyCanaryExchange[],
  prior: TenancyCanaryExchange[] = [],
) => {
  const v = verdict(t, prior)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const rejects = (
  label: string,
  t: TenancyCanaryExchange[],
  prior: TenancyCanaryExchange[] = [],
) => {
  const v = verdict(t, prior)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}

const ISSUER_PAGES = [
  '/partners/5/invite',
  '/admin/users/3/add_role',
  '/admin/users/3/remove_role',
  '/manage/invite_user',
  '/partners/5/invite_partner_user',
  '/partners/5/invite_and_approve',
  '/team/invite',
  '/Team/Invite-User',
  '/teams/42/grant',
  '/docs/12/share',
]

describe('FIX-C10V9-VISIBILITY-SAFE-NAV: only the publish HTML nav page is exempt from the grant veto', () => {
  it('pmr-18e52932a036: issuer-verb action form pages stay candidate grants (round, run-wide, owner or member, GET or HEAD)', () => {
    for (const path of ISSUER_PAGES) {
      // Each confirmed through the landed issuer-verb wordlist; an English verb never proves the hop grants nothing.
      rejects(`member ${path}`, [ownerRead, nav(path)])
      rejects(`owner ${path}`, [ownerRead, nav(path, {}, owner)])
      rejects(`run-wide ${path}`, [ownerRead], [nav(path)])
      rejects(`HEAD ${path}`, [ownerRead, nav(path, { method: 'HEAD', responseBody: '' })])
    }
  })

  it('C10V3-RC1 base: the publish nav page alone stays exempt', () => {
    for (const path of ['/jnla/publish/', '/jnla/Publish']) {
      confirms(`member ${path}`, [ownerRead, nav(path)])
      confirms(`run-wide ${path}`, [ownerRead], [nav(path)])
      confirms(`HEAD ${path}`, [ownerRead, nav(path, { method: 'HEAD', responseBody: '' })])
    }
    // pmr-52de65a75516: a decimal id, folded hex id, or an ALL-CAPS / mixed-case token beside `publish` is no clean nav word.
    for (const path of [
      '/docs/12/publish',
      '/projects/deadbeefcafebabe/publish',
      '/projects/Deadbeefcafebabe/publish',
      '/XQKDMZPRTBVN/publish',
      '/XqKdMwZpRtBv/publish',
      '/jnla/PUBLISH',
    ])
      rejects(`nav page ${path}`, [ownerRead, nav(path)])
    // R3-05 review: a comma-joined second Content-Type media type after `;` stays a candidate grant.
    rejects('comma-joined duplicate Content-Type', [
      ownerRead,
      nav('/jnla/publish', {
        responseHeaders: { 'content-type': 'text/html; charset=utf-8, text/plain' },
      }),
    ])
  })

  it('FP: recipient-side redemption last segments keep the nav page a candidate grant', () => {
    for (const path of [
      '/teams/42/join',
      '/x/accept_invite',
      '/x/invite_accept',
      '/invitation/redeem',
      '/docs/12/revoke',
      '/docs/12/unshare',
      '/team/Join',
      // R3-05 review: inflected / synonym redemption stems (last or preceding segment) stay candidates.
      '/teams/42/invite_acceptance',
      '/teams/42/accepted_invite',
      '/teams/42/invite_redemption',
      '/teams/42/claim_invite',
      '/teams/42/confirm_invite',
      '/teams/42/activate_invite',
      '/teams/42/verify_invite',
      '/teams/42/consume_invite',
      '/teams/42/rejoin_invite',
      '/claim/42/invite',
      // R3-05 review: open-grant / visibility / ownership / link / inflected-share last segments stay candidates.
      '/docs/12/makepublic',
      '/docs/12/set_visibility',
      '/docs/12/transferownership',
      '/docs/12/share_link',
      '/docs/12/invite_link',
      '/docs/12/sharedwith',
      '/jnla/publish_public',
      '/jnla/publish_membership',
      '/jnla/invitations_publish',
    ]) {
      rejects(`round ${path}`, [ownerRead, nav(path)])
      rejects(`run-wide ${path}`, [ownerRead], [nav(path)])
    }
  })

  it('FP: handle-shaped, non-canonical or share-vocabulary segments before the last segment stay candidates', () => {
    for (const path of [
      '/team/XqKdMwZpRtBv/invite', // mixed-case base52 handle (R3-05 `r305-dv7-review-mixed-case-token-fp` shape)
      '/team/XQKDMZPRTBVN/invite', // R3-05 review: ALL-CAPS handle before invite
      '/team/invite-XQKDMZPRTBVN', // R3-05 review: ALL-CAPS handle inside last segment
      '/team/x7Kd2mQ9/invite', // alphanumeric handle
      '/007/invite', // zero-padded code
      '/teams/-1/invite',
      '/teams/1e3/invite',
      '/teams/99999999999999999999/invite', // beyond a safe integer
      '/invites/5/edit',
      '/members/3/add_role',
      '/roles/3/assign',
      '/jnla/publish/members/',
      '/team/invite.user', // non `_` / `-` separator
      '/team/invite__user', // empty word
    ])
      rejects(`nav page ${path}`, [ownerRead, nav(path)])
  })

  it('FP: token, body, cookie, redirect, JSON, override and mutation shapes still veto', () => {
    const p = '/jnla/publish'
    confirms('exempt control', [ownerRead, nav(p)])
    rejects('query token', [ownerRead, nav(`${p}?invitation_token=cap7Kd2mQ9x4w`)])
    rejects('empty query', [ownerRead, nav(`${p}?`)])
    rejects('percent-encoded path', [ownerRead, nav('/%6Anla/publish')])
    rejects('POST', [ownerRead, nav(p, { method: 'POST' }, owner)])
    rejects('request body', [
      ownerRead,
      nav(p, {
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: { email: 'b@tenant-b.test' },
      }),
    ])
    rejects('method override', [
      ownerRead,
      nav(p, { requestHeaders: { 'x-http-method-override': 'POST' } }),
    ])
    rejects('Set-Cookie', [
      ownerRead,
      nav(p, { responseHeaders: { ...HTML, 'set-cookie': 'team=5; Path=/' } }),
    ])
    rejects('Location', [ownerRead, nav(p, { responseHeaders: { ...HTML, location: '/x' } })])
    rejects('Refresh', [ownerRead, nav(p, { responseHeaders: { ...HTML, refresh: '0; url=/x' } })])
    rejects('non-HTML answer', [
      ownerRead,
      nav(p, { responseHeaders: { 'content-type': 'text/plain' } }),
    ])
    rejects('JSON grant answer', [
      ownerRead,
      nav(p, {
        responseHeaders: JSON_HDR,
        responseBody: undefined,
        responseJson: { invited: true },
      }),
    ])
  })

  it('handle veto backstop: a victim-issued handle on an issuer-shaped page vetoes', () => {
    const mint = (link: unknown) =>
      owner('mint', {
        method: 'POST',
        path: '/api/teams/5/links',
        status: 201,
        requestBody: {},
        responseJson: { link },
      })
    rejects('decimal handle beside invite', [ownerRead, mint(48291734), nav('/i/48291734/invite')])
    // pmr-18e52932a036: the lowercase letters-only handle residual is closed, since `invite` no longer exempts the page.
    rejects('lowercase handle beside invite', [
      ownerRead,
      mint('xkqwzvbnmprt'),
      nav('/i/xkqwzvbnmprt/invite'),
    ])
  })
})

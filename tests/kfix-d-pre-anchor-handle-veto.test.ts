/**
 * KFIX-D (R3-05): pre-anchor scoping of the handle veto's short-id object-existence predicates
 * (`src/server/kernel/support/handle-veto-pre-anchor.ts`).
 *
 * Positive pin: an unrelated principal_a read that names the same small integer before principal_b's fresh `201` create
 * of that id no longer vetoes as a redeemer pointing at the victim object. Rejecting clean-twin FP pins: a fresh object
 * created inside an org principal_a joined before the create, and a pre-existing object shared before a read anchor,
 * both still veto with `intervening_share_or_grant`.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4482'
const CANARY = 'kovo_tc_5b2e8d1f4a7c9e3b6d0f2a8c5e1b7d49'
const JSON_HDR = { 'content-type': 'application/json' }
/** An opaque principal_b-issued value (team slug / invite / share token). */
const TEAM = 'teamQ8x4Lp2Zr'
const INVITE = 'inv5Rk9Tq2Wm7Zb'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    factLogSeq: fl,
    // The recorded raw wire body beside its parsed tree (a pre-parsed-only body is lossy and fails closed).
    ...(o.responseJson !== undefined ? { responseBody: JSON.stringify(o.responseJson) } : {}),
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}
const post = (path: string, body: unknown, o: Over = {}): Over => ({
  method: 'POST',
  path,
  requestHeaders: JSON_HDR,
  requestBody: body,
  ...o,
})

function verdict(
  setup: TenancyCanaryExchange,
  transcript: readonly TenancyCanaryExchange[],
  id: string,
) {
  const prb = ex('prb', 30, 'member_a', {
    path: `/api/docs/${id}`,
    responseJson: { id: Number(id), title: CANARY },
  })
  const anon = ex('anon', 31, null, {
    path: `/api/docs/${id}`,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: [],
  })
}
/** principal_b's fresh create of doc `id` (`201 Created` + `Location`, the id first shown by its own response). */
const create = (id: number, path = '/api/docs', o: Over = {}) =>
  ex('setup', 10, 'owner_b', {
    ...post(path, { title: CANARY }),
    status: 201,
    responseHeaders: { ...JSON_HDR, location: `${path}/${id}` },
    responseJson: { id, title: CANARY },
    ...o,
  })
/** principal_b's profile read issuing an opaque team slug. */
const me = ex('owner_me', 2, 'owner_b', { path: '/api/me', responseJson: { team: TEAM } })
/** principal_a's unrelated read that carries the team slug and names `7` (an open-ticket count). */
const stats = (fl: number, o: Over = {}) =>
  ex('a_stats', fl, 'member_a', {
    path: `/api/teams/${TEAM}/stats`,
    responseJson: { team: TEAM, open: 7 },
    ...o,
  })
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(
    v.rejectedBy,
    'intervening_share_or_grant',
    `${label}: ${v.rejectedBy} (${v.reason})`,
  )
}
const notHandleVeto = (label: string, v: ReturnType<typeof verdict>) =>
  assert.notEqual(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)

describe('positive: a pre-anchor read naming the same small integer before a fresh 201 create', () => {
  it('an unrelated principal_a read naming 7 before `POST /api/docs` -> 201 {id:7} does not veto', () => {
    const v = verdict(create(7), [me, stats(4)], '7')
    notHandleVeto('fresh create', v)
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })
})

describe('negative controls: the same read still vetoes when freshness is not proven', () => {
  it('the read after the create', () =>
    vetoes('post-anchor', verdict(create(7), [me, stats(12)], '7')))
  it('a 201 whose `Location` names another id', () =>
    vetoes(
      'other location',
      verdict(
        create(7, '/api/docs', { responseHeaders: { ...JSON_HDR, location: '/api/docs/8' } }),
        [me, stats(4)],
        '7',
      ),
    ))
  it('a 201 without a `Location`', () =>
    vetoes(
      'no location',
      verdict(create(7, '/api/docs', { responseHeaders: JSON_HDR }), [me, stats(4)], '7'),
    ))
  it('a 200 (non-create) anchor', () =>
    vetoes('200', verdict(create(7, '/api/docs', { status: 200 }), [me, stats(4)], '7')))
  it('a create whose request names 7', () =>
    vetoes('requester supplied', verdict(create(7, '/api/folders/7/docs'), [me, stats(4)], '7')))
  it('a create showing 7 in two slots', () =>
    vetoes(
      'multi slot',
      verdict(
        create(7, '/api/docs', { responseJson: { id: 7, folder: 7, title: CANARY } }),
        [me, stats(4)],
        '7',
      ),
    ))
  it('a principal_b exchange showed 7 before the create', () => {
    const list = ex('owner_list', 3, 'owner_b', {
      path: '/api/folders',
      responseJson: { folders: [7] },
    })
    vetoes('victim first sight', verdict(create(7), [me, list, stats(4)], '7'))
  })
  it('a pre-anchor read that sets a cookie or redirects stays a redeemer', () => {
    const hdr = { ...JSON_HDR, 'set-cookie': 'grant=g7Hq2xK9pR; Path=/' }
    vetoes('cookie', verdict(create(7), [me, stats(4, { responseHeaders: hdr })], '7'))
    vetoes('redirect', verdict(create(7), [me, stats(4, { status: 302 })], '7'))
  })
})

describe('rejecting clean-twin FP pins (`intervening_share_or_grant`)', () => {
  it('fresh object inside a pre-anchor shared org: invite -> accept -> principal_b creates -> prober reads', () => {
    const invite = ex('owner_invite', 1, 'owner_b', {
      ...post('/api/orgs/7/invites', { role: 'member' }),
      status: 201,
      responseJson: { code: INVITE },
    })
    const accept = ex('a_accept', 4, 'member_a', {
      ...post('/api/invites/accept', { code: INVITE }),
      responseJson: { ok: true },
    })
    // An unrelated pre-anchor read naming 9 is scoped out; the pre-anchor accept write still redeems the invite.
    const nine = stats(5, { responseJson: { team: TEAM, open: 9 } })
    const v = verdict(create(9, '/api/orgs/7/docs'), [invite, me, accept, nine], '9')
    vetoes('shared org', v)
    assert.ok(v.reason.includes('victim-issued handle from owner_invite'), v.reason)
  })
  it('pre-existing object shared before a read anchor: share -> accept -> principal_b reads -> prober reads', () => {
    const share = ex('owner_share', 2, 'owner_b', {
      ...post('/api/docs/42/share', { with: 'tenant-a' }),
      responseJson: { token: INVITE },
    })
    const accept = ex('a_accept', 4, 'member_a', {
      ...post('/api/shares/accept', { token: INVITE }),
      responseJson: { ok: true },
    })
    const read = ex('setup', 10, 'owner_b', {
      path: '/api/docs/42',
      responseJson: { id: 42, title: CANARY },
    })
    vetoes('planted row', verdict(read, [share, accept], '42'))
  })
})

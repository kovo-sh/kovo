/**
 * FIX-C10V16-P0-1-PRIOR-GRANT-AND-SEMVER-VETO (R3-05), Rung-1 (< 5s, zero LLM) through the real `evaluateTenancyCanary`
 * (principal_b = `owner_b`, principal_a = `member_a`, third tenant = `admin_hq`). Three structural false-veto classes no
 * longer overturn a cross-tenant read, while each base twin still vetoes `intervening_share_or_grant`:
 *
 *   1. a dotted release version (`2.38.0`) a victim response names and the probe sends is the software build, not a handle;
 *      an opaque token, a version-shaped token with an opaque identifier, or the pieces of a version stay matched;
 *   2. a victim safe read's own projection terms (`?fields=id,displayName`) that its JSON response declares only as member
 *      names are schema, not an issued handle, when a run-wide read-only prober GET sends them; a capability token value,
 *      a non-key query term, a non-read issuer, a term the response also returns as a value or a Set-Cookie still veto;
 *   3. a named third tenant's run-wide collection POST that provisions a fresh login (`username` = mailbox local part) the
 *      prober never touched is not a grant to the prober; a prober-touched seat, an email-only invite, an id path, a
 *      mailbox-free membership edit, a prober-named body, a prober read of the minted seat, or a prober-tenant /
 *      anonymous actor still veto.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { isReleaseVersion } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4472'
const CANARY = 'kovo_tc_7c1e9a3b5d2f4e6a8c0b1d3f5a7e9c24'
const DOC_ID = 'doc_5Kp8vT2w'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer c10v16-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer c10v16-member-a' },
  coworker_a: { tenant: 'tenant-a', role: 'admin', auth: 'Bearer c10v16-coworker-a' },
  admin_hq: { tenant: 'tenant-hq', role: 'admin', auth: 'Bearer c10v16-admin-hq' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  const json = o.responseJson
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(json !== undefined ? { responseBody: JSON.stringify(json) } : {}),
    ...o,
    responseHeaders: { ...JSON_HDR, ...o.responseHeaders },
    requestHeaders: {
      ...(p ? { authorization: p.auth } : {}),
      ...(o.requestBody !== undefined ? JSON_HDR : {}),
      ...o.requestHeaders,
    },
  }
}

function verdict(
  transcript: readonly TenancyCanaryExchange[],
  probe: Over = {},
  priorRunGrants: readonly TenancyCanaryExchange[] = [],
) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 4 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: `/api/docs/${DOC_ID}`,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: `/api/docs/${DOC_ID}`,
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
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants,
  })
}
const confirms = (label: string, ...args: Parameters<typeof verdict>) => {
  const v = verdict(...args)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, ...args: Parameters<typeof verdict>) => {
  const v = verdict(...args)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('release versions are never owner-issued handles', () => {
  it('isReleaseVersion: SemVer char-scan grammar with low-information identifiers only', () => {
    for (const v of [
      '2.38.0',
      'v1.2.3-rc.1',
      'V10.4.12',
      '1.0.0+20241012',
      '0.9.1-beta.2+7',
      '3.2.1-SNAPSHOT',
    ])
      assert.equal(isReleaseVersion(v), true, v)
    for (const v of [
      '1.2',
      '1.2.3.4',
      '01.2.3',
      '1.2.3-',
      '1.2.3-a9f3c2d1',
      '1.2.3-Rc',
      '1.2.3-alpha-1',
      '1.2.3+build_5',
      '1.2.3-abcdefghij',
      '1.2.3+1234567890',
      'v.1.2.3',
      'x1.2.3',
    ])
      assert.equal(isReleaseVersion(v), false, v)
  })

  const meta = (json: unknown) =>
    ex('owner_meta', 2, 'owner_b', { path: '/api/meta', responseJson: json })
  it('a version a victim response names and the probe sends does not veto', () => {
    confirms('2.38.0', [meta({ version: '2.38.0' })], {
      requestHeaders: { 'x-client-version': '2.38.0' },
    })
    confirms(
      'v1.2.3-rc.1 run-wide',
      [],
      { requestHeaders: { 'x-client-version': 'v1.2.3-rc.1' } },
      [meta({ build: 'v1.2.3-rc.1' })],
    )
  })

  it('base twin: an opaque or version-shaped capability token still vetoes', () => {
    vetoes('opaque token', [meta({ version: '2.38.0', invite: 'inv_8Kq2Xm7Rw4' })], {
      requestHeaders: { 'x-invite': 'inv_8Kq2Xm7Rw4' },
    })
    vetoes('opaque pre-release identifier', [meta({ version: '1.0.0-a9f3c2d1' })], {
      requestHeaders: { 'x-client-version': '1.0.0-a9f3c2d1' },
    })
    vetoes('a version piece still scanned', [meta({ version: '1.0.0+948271635' })], {
      requestHeaders: { 'x-client-version': '1.0.0+948271635' },
    })
  })
})

describe('read-only exploratory run-wide GET projection terms', () => {
  const FIELDS = 'fields=id,displayName,accountNo'
  const listing = (o: Over = {}) =>
    ex('owner_list', 2, 'owner_b', {
      path: `/api/accounts?${FIELDS}`,
      responseJson: { accounts: [{ id: 'acc_b1', displayName: 'B main', accountNo: '000000417' }] },
      ...o,
    })
  const explore = (o: Over = {}) =>
    ex('member_explore', 3, 'member_a', {
      path: `/api/accounts?${FIELDS}`,
      responseJson: { accounts: [] },
      ...o,
    })

  it("a victim GET's projection terms its response names only as keys do not veto a prober GET", () => {
    confirms('run-wide pair', [], {}, [listing(), explore()])
    confirms('round issuer, run-wide explorer', [listing()], {}, [explore()])
    confirms('HEAD-free paged explorer', [], {}, [
      listing(),
      explore({ path: `/api/accounts?${FIELDS}&page=2` }),
    ])
  })

  it('base twin: a capability value, non-key term, write issuer, value echo or cookie still vetoes', () => {
    vetoes('GET response mints a share token the prober presents', [], {}, [
      listing({
        responseJson: {
          accounts: [{ id: 'acc_b1', displayName: 'B main' }],
          shareToken: 'shr_9Lm3Kp7x',
        },
      }),
      explore({ path: `/api/accounts?${FIELDS}&share=shr_9Lm3Kp7x` }),
    ])
    vetoes('non-key free-text query term', [], {}, [
      listing({ path: `/api/accounts?${FIELDS}&note=use%20code%20cd_7Kx2Qm9w` }),
      explore({ path: `/api/accounts?code=cd_7Kx2Qm9w` }),
    ])
    vetoes('non-read issuer with the same projection', [], {}, [
      listing({ method: 'POST', requestBody: { note: 'refresh' } }),
      explore(),
    ])
    vetoes('term the response also returns as a value', [], {}, [
      listing({
        responseJson: {
          accounts: [{ id: 'acc_b1', displayName: 'B main' }],
          sortedBy: 'displayName',
        },
      }),
      explore(),
    ])
    vetoes('issuer Set-Cookie redeemed', [], {}, [
      listing({ responseHeaders: { 'set-cookie': 'grant=gr_4Tq8Wm2Kx; Path=/' } }),
      explore({ requestHeaders: { cookie: 'grant=gr_4Tq8Wm2Kx' } }),
    ])
  })
})

describe('run-wide third-tenant POST scope', () => {
  const USER = 'w5seat_468504'
  const MAIL = `${USER}@example.invalid`
  const seat = (o: Over = {}, persona: Persona | null = 'admin_hq') =>
    ex('hq_seat', 40, persona, {
      method: 'POST',
      path: '/app-provider/api/v1/users',
      requestBody: { username: USER, email: MAIL, roles: [4], officeId: 1 },
      responseJson: { officeId: 1, resourceId: 8 },
      ...o,
    })

  it('a third tenant provisioning a fresh login the prober never touched does not veto', () => {
    confirms('fresh seat', [], {}, [seat()])
    confirms('prober reads an unrelated object 8', [], {}, [
      seat(),
      ex('member_loan', 41, 'member_a', {
        path: '/app-provider/api/v1/loans/8',
        responseJson: { id: 8 },
      }),
    ])
  })

  it('base twin: a prober-touched, email-only, id-path, mailbox-free or prober-named grant still vetoes', () => {
    vetoes('prober logs in as the new seat', [], {}, [
      seat(),
      ex('member_login', 41, 'member_a', {
        method: 'POST',
        path: '/api/session',
        requestBody: { login: USER },
        responseJson: { ok: true },
      }),
    ])
    vetoes('email-only invite', [], {}, [seat({ requestBody: { email: MAIL, roles: [4] } })])
    vetoes('grant on an existing object', [], {}, [
      seat({ path: '/app-provider/api/v1/roles/4/users' }),
    ])
    vetoes('mailbox-free membership edit', [], {}, [
      seat({ path: '/api/memberships', requestBody: { userId: 'usr_51', roles: [4] } }),
    ])
    vetoes('body names the prober tenant', [], {}, [
      seat({ requestBody: { username: USER, email: MAIL, roles: [4], org: 'tenant-a' } }),
    ])
    vetoes('prober reads the minted seat', [], {}, [
      seat(),
      ex('member_user', 41, 'member_a', {
        path: '/app-provider/api/v1/users/8',
        responseJson: { id: 8 },
      }),
    ])
    vetoes('nothing minted', [], {}, [seat({ responseJson: { ok: true } })])
    vetoes('non-JSON response', [], {}, [
      seat({ responseJson: undefined, responseBody: 'created w5seat_468504 as 8' }),
    ])
    vetoes('query-carried grant', [], {}, [seat({ path: '/app-provider/api/v1/users?notify=1' })])
    // R3-05 review: the header plane is a carrier too (minted key, seat login, decoded Basic credential, minted cookie).
    const KEY = 'seatkey_7Vq3Lm9Xw2'
    vetoes(
      'prober presents the minted seat key as its bearer',
      [],
      { requestHeaders: { authorization: `Bearer ${KEY}` } },
      [seat({ responseJson: { resourceId: 8, apiKey: KEY } })],
    )
    vetoes(
      'prober names the seat login in a header',
      [],
      { requestHeaders: { 'x-act-as': USER } },
      [seat()],
    )
    vetoes(
      'prober authenticates as the seat over Basic',
      [],
      {
        requestHeaders: { authorization: `Basic ${btoa(`${USER}:pw_Seat9`)}` },
      },
      [seat()],
    )
    vetoes(
      'prober presents a seat session cookie the grant set',
      [],
      { requestHeaders: { cookie: 'sid=sess_7Hq2Kd9Lp4' } },
      [seat({ responseHeaders: { 'set-cookie': 'sid=sess_7Hq2Kd9Lp4; Path=/; HttpOnly' } })],
    )
    vetoes('prober co-worker grant', [], {}, [seat({}, 'coworker_a')])
    vetoes('anonymous grant', [], {}, [seat({}, null)])
  })
})

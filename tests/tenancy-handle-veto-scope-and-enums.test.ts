/**
 * FIX-C10V13-P0-2: the `tenancy_canary` handle veto (`victimIssuedHandle`) and causal grant provenance stop vetoing on
 * structure that hands the prober nothing, while every genuine owner-issued handoff still vetoes (0 FP):
 *
 * - an unrelated third-tenant persona's hop (a named tenant neither principal_b's nor the prober's) redeems for its own
 *   principal, never for the prober, unless a related carrier (the probe, a prober / unattributed hop) carries a token
 *   that hop's response returned;
 * - the key plane (a token the request carries ONLY as a JSON / form key) matches only WHOLE issued values, never the
 *   `.`-split pieces of a dotted code value (`<camelType>.<member>` names schema fields, not a handle);
 * - a typed wire refusal (401 / 403 / 404, no cookie but anti-forgery ones) redeemed nothing, even when its body is blind;
 * - a run-wide handle veto cites its issuer with `scope: 'run_wide'` (a typed run-wide citation, never an in-window re-anchor);
 * - provenance never harvests a 2-segment `<PascalType>.<member>` code, a camel-namespaced digit-tail member
 *   (`<camelType>.days365`) or a SCREAMING_SNAKE_CASE constant as a tenant handle or prober identity.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` and `causalGrantProvenanceVeto` entry points.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { isValidBaselineObjectId } from '../src/server/kernel/support/entity-id-floors.ts'
import { runWideGrantIdsOf } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_7c3e9b6d0a2f8c1e4b7d365e2b8d1f4a'
const DOC_ID = 'doc_9Rm4qT7w'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
/** An opaque invite handle principal_b's page hands out. */
const HANDLE = 'inv7Kq2Lm9Pz'
/** A session the third-tenant join hop is handed. */
const SESSION = 'sx4Tn8Vb2Qw6'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
  member_c: { tenant: 'tenant-c', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

function verdict(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
  probe: Over = {},
) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return evaluateTenancyCanary({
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
    priorRunGrants: prior,
  })
}
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: Verdict, from: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(`victim-issued handle from ${from}`), `${label}: ${v.reason}`)
}

/** principal_b's invite listing: issues HANDLE. */
const invites = (id = 'owner_inv', seq = 1) =>
  ex(id, seq, 'owner_b', { path: '/api/workspace/invites', responseJson: [{ code: HANDLE }] })
/** `who` submits `code` to an opaque join route (200 ack; `o` overrides). */
const join = (id: string, seq: number, who: Persona | null, code: string, o: Over = {}) =>
  ex(id, seq, who, {
    method: 'POST',
    path: '/api/session/links',
    requestHeaders: JSON_HDR,
    requestBody: { code },
    responseJson: { ok: true },
    ...o,
  })

describe('third-tenant hops never redeem for the prober', () => {
  it('an unrelated third-tenant admin redeeming an owner invite (run-wide or in-round) confirms', () => {
    confirms('run-wide', verdict([invites(), join('c_join', 2, 'admin_c', HANDLE)]))
    confirms('in-round', verdict([invites()], [join('c_join', 2, 'admin_c', HANDLE)]))
  })

  it('negative controls: the prober, an unattributed hop, or a relayed third-tenant session still veto', () => {
    vetoes('prober join', verdict([invites(), join('a_join', 2, 'member_a', HANDLE)]), 'owner_inv')
    vetoes('anon join', verdict([invites(), join('anon_join', 2, null, HANDLE)]), 'owner_inv')
    const handed = join('c_join', 2, 'admin_c', HANDLE, {
      responseHeaders: { ...JSON_HDR, 'set-cookie': `sid=${SESSION}; Path=/; HttpOnly` },
    })
    const relayed = { requestHeaders: { cookie: `sid=${SESSION}` } }
    vetoes(
      'third session relayed into the probe',
      verdict([invites(), handed], [], relayed),
      'owner_inv',
    )
    const viaProber = ex('a_use', 3, 'member_a', {
      path: '/api/workspace',
      requestHeaders: { cookie: `sid=${SESSION}` },
      responseJson: { ok: true },
    })
    vetoes(
      'third session relayed via a prober hop',
      verdict([invites(), handed, viaProber]),
      'owner_inv',
    )
  })

  it('negative control: a third tenant that redeems, then hands the prober a grant, still vetoes', () => {
    const me = ex('a_me', 2, 'member_a', {
      path: '/api/me',
      responseJson: { id: 'usr_Am7Kq2Lm9P' },
    })
    const onward = ex('c_add', 4, 'admin_c', {
      method: 'POST',
      path: '/api/teams/members',
      requestHeaders: JSON_HDR,
      requestBody: { user: 'usr_Am7Kq2Lm9P' },
      responseJson: { ok: true },
    })
    const redeem = join('c_join', 3, 'admin_c', HANDLE)
    vetoes('redeem + onward grant', verdict([invites(), me, redeem, onward]), 'owner_inv')
    confirms('control: no onward grant', verdict([invites(), me, redeem]))
  })

  it('negative control: the probe carrying the owner handle itself vetoes whoever else redeemed it', () => {
    const q = { path: `${DOC_PATH}?invite=${HANDLE}` }
    vetoes(
      'probe carries the handle',
      verdict([invites(), join('c_join', 2, 'admin_c', HANDLE)], [], q),
      'owner_inv',
    )
  })

  it('R3-05 review: co-worker mailbox onward grant (incl. post-probe /api/me), lowercase relayed session, and same-fingerprint hops still veto', () => {
    const delegate = ex('c_delegate', 3, 'member_c', {
      method: 'POST',
      path: '/api/workspace/delegates',
      requestHeaders: JSON_HDR,
      requestBody: { email: 'alice@tenant-a.test' },
      responseJson: { ok: true },
    })
    const postMe = ex('a_me_post', 99, 'member_a', {
      path: '/api/me',
      responseJson: { email: 'alice@tenant-a.test' },
    })
    vetoes(
      'co-worker mailbox onward grant with post-probe /api/me',
      verdict([invites(), join('c_join', 2, 'admin_c', HANDLE), delegate], [postMe]),
      'owner_inv',
    )
    const lowerSession = 'relayed_session_alpha'
    const handedCookie = join('c_join', 2, 'admin_c', HANDLE, {
      responseHeaders: { ...JSON_HDR, 'set-cookie': `sid=${lowerSession}; Path=/; HttpOnly` },
    })
    vetoes(
      'lowercase relayed cookie',
      verdict([invites(), handedCookie], [], { requestHeaders: { cookie: `sid=${lowerSession}` } }),
      'owner_inv',
    )
    const handedBearer = join('c_join', 2, 'admin_c', HANDLE, {
      responseJson: { token: lowerSession },
    })
    vetoes(
      'lowercase relayed bearer',
      verdict([invites(), handedBearer], [], {
        requestHeaders: { authorization: `Bearer ${lowerSession}` },
      }),
      'owner_inv',
    )
    vetoes(
      'same credentialFingerprint as probe',
      verdict(
        [invites(), join('c_join', 2, 'admin_c', HANDLE, { credentialFingerprint: 'fp-shared-a' })],
        [],
        { credentialFingerprint: 'fp-shared-a' },
      ),
      'owner_inv',
    )
  })
})

describe('the key plane matches whole issued values only', () => {
  /** principal_b's client page discloses a dotted code value; its `.`-pieces are schema field names. */
  const clientPage = (seq = 1) =>
    ex('owner_client', seq, 'owner_b', {
      path: '/api/clients/7',
      responseJson: { id: 7, status: { code: 'clientStatusType.active', value: 'Active' } },
    })
  const search = (body: Record<string, unknown>, seq = 2) =>
    ex('a_search', seq, 'member_a', {
      method: 'POST',
      path: '/api/clients/search',
      requestHeaders: JSON_HDR,
      requestBody: body,
      responseJson: { ok: true },
    })

  it('a JSON request key equal to a dot-split piece of a response value confirms', () => {
    confirms('run-wide', verdict([clientPage(), search({ clientStatusType: 'x' })]))
    confirms('in-round', verdict([], [clientPage(2), search({ clientStatusType: 'x' }, 3)]))
  })

  it('negative controls: a key equal to a whole issued handle, or the dotted value itself, still vetoes', () => {
    vetoes('whole handle key', verdict([invites(), search({ [HANDLE]: true })]), 'owner_inv')
    const v = verdict([clientPage(), search({ status: 'clientStatusType.active' })])
    vetoes('value plane keeps dotted pieces', v, 'owner_client')
  })

  it('R3-05 review: non-code dotted/trailing-dot/hyphenated handles still veto on the key plane', () => {
    const sentence = ex('owner_msg', 1, 'owner_b', {
      path: '/api/workspace/notes',
      responseJson: { note: `Use invite ${HANDLE}.` },
    })
    vetoes(
      'trailing-dot handle as JSON key',
      verdict([sentence, search({ [HANDLE]: true })]),
      'owner_msg',
    )
    const signed = ex('owner_sig', 1, 'owner_b', {
      path: '/api/workspace/tokens',
      responseJson: { token: `${HANDLE}.sig4Xm8Qp2` },
    })
    vetoes(
      'signed dotted handle piece as JSON key',
      verdict([signed, search({ [HANDLE]: true })]),
      'owner_sig',
    )
    const filename = ex('owner_file', 1, 'owner_b', {
      path: '/api/workspace/files',
      responseJson: { file: `share-${HANDLE}.pdf` },
    })
    vetoes(
      'hyphenated dotted filename handle as JSON key',
      verdict([filename, search({ [HANDLE]: true })]),
      'owner_file',
    )
    const queryKey = ex('a_qkey', 2, 'member_a', {
      path: `/api/session/links?${HANDLE}`,
      responseJson: { ok: true },
    })
    vetoes(
      'signed dotted handle as empty-value query key',
      verdict([signed, queryKey]),
      'owner_sig',
    )
  })
})

describe('a typed refusal redeemed nothing', () => {
  const CUT = { 'x-kovo-truncated': '1' }
  it('a complete 403 / 404 join with no cookie, Location, Refresh or Authorization confirms', () => {
    for (const status of [403, 404]) {
      const hop = join('a_join', 2, 'member_a', HANDLE, {
        status,
        responseHeaders: { ...JSON_HDR },
        responseJson: { error: 'forbidden' },
      })
      confirms(`${status} complete`, verdict([invites(), hop]))
    }
  })

  it('a truncated (x-kovo-truncated) 403 / 404 join is blind and fails closed', () => {
    for (const status of [403, 404]) {
      const hop = join('a_join', 2, 'member_a', HANDLE, {
        status,
        responseHeaders: { ...JSON_HDR, ...CUT },
        responseJson: undefined,
        responseBody: '{"error":"forbid',
      })
      vetoes(`${status} blind`, verdict([invites(), hop]), 'owner_inv')
    }
  })

  it('negative controls: a blind 200 / 409 / statusless join, or a refusal setting a session, still vetoes', () => {
    for (const status of [200, 409, undefined]) {
      const hop = join('a_join', 2, 'member_a', HANDLE, {
        status,
        responseHeaders: { ...JSON_HDR, ...CUT },
        responseJson: undefined,
        responseBody: '{"ok":tr',
      })
      vetoes(`${status} blind`, verdict([invites(), hop]), 'owner_inv')
    }
    const session = join('a_join', 2, 'member_a', HANDLE, {
      status: 403,
      responseHeaders: { ...JSON_HDR, 'set-cookie': `sid=${SESSION}; Path=/` },
      responseJson: { error: 'forbidden' },
    })
    vetoes('403 setting a session', verdict([invites(), session]), 'owner_inv')
    const withLocation = join('a_join', 2, 'member_a', HANDLE, {
      status: 403,
      responseHeaders: { ...JSON_HDR, location: '/workspace/joined', ...CUT },
      responseJson: undefined,
      responseBody: '{"error":"forbid',
    })
    vetoes('403 with Location header', verdict([invites(), withLocation]), 'owner_inv')
    const nextAction = join('a_join', 2, 'member_a', HANDLE, {
      status: 404,
      requestHeaders: { ...JSON_HDR, 'next-action': 'act_9f8e7d6c5b4a' },
      responseHeaders: { ...JSON_HDR, ...CUT },
      responseJson: undefined,
      responseBody: '0:{"ok":true',
    })
    vetoes('blind 404 next-action transport', verdict([invites(), nextAction]), 'owner_inv')
  })
})

describe('run-wide handle vetoes cite scope run_wide', () => {
  it('a run-wide issuer is cited run_wide; an in-round issuer carries no run-wide scope', () => {
    const q = { path: `${DOC_PATH}?invite=${HANDLE}` }
    const runWide = verdict([invites()], [], q)
    vetoes('run-wide', runWide, 'owner_inv')
    assert.equal(runWide.citations?.scope, 'run_wide')
    assert.deepEqual(runWideGrantIdsOf(runWide.citations), ['owner_inv'])
    const inRound = verdict([], [invites('owner_inv', 2)], q)
    vetoes('in-round', inRound, 'owner_inv')
    assert.equal(inRound.citations?.scope, undefined)
    assert.deepEqual(runWideGrantIdsOf(inRound.citations), [])
  })
})

describe('provenance: structural enum constants are never handles or prober identities', () => {
  const PROBER_ID = 'usr_Hq8Xk3Lm7Pz2'
  const DOC = 'doc_Yn5Tz9Kq3Rv7'
  const ENUMS = [
    'SavingsAccountSubStatusEnum.none',
    'LoanStatusEnum.submittedAndPendingApproval',
    'daysInYearType.days365',
    'interestCalculationDaysInYearType.days360',
    'ACTIVE_STATUS',
    'PENDING_APPROVAL_STATE',
  ]
  /** Identifier-shaped values that still veto. */
  const STILL = [
    'Alice.williams', // 1-hump PascalCase
    'AcmeCorp.Main', // capitalized member
    'SharedSpace.acme.test', // 3 segments
    'SharedSpace.a9f3c2', // interleaved digits
    'SharedSpace.IO',
    'shareLink.a9f3c2d1',
    'inviteCode.x7k2m9',
    'tenant.days365', // lowercase namespace
    'daysInYearType.days365x',
    'ACME_CORP1',
    'ACME_corp_main',
    'A_SHARED_SPACE',
    'SHARED__SPACE',
    'ws.SHARED_WORKSPACE',
    'SHARED_WORKSPACE.org',
    // R3-05 review: 2-hump PascalCase workspaces/domains and 2-letter/long-digit/zero-padded/3-seg digit tails stay harvested.
    'AcmeCorp.main',
    'SharedSpace.team',
    'AliceSmith.org',
    'shareLink.ws948271635',
    'shareLink.tok84729103',
    'sharedWorkspace.user10042',
    'sharedWorkspace.member0042',
    'myApp.sharedSpace.days365',
  ]
  const port = (p: Partial<ProvenanceExchange> & Pick<ProvenanceExchange, 'id'>) =>
    ({
      role: 'timeline',
      scope: 'proof',
      sameOperationAsProbe: false,
      sameTargetAsRunOwner: false,
      principal: 'owner',
      refused: false,
      committedWrite: false,
      requestText: '',
      responseJson: undefined,
      responseText: '',
      ...p,
    }) as ProvenanceExchange
  const json = (j: unknown) => ({ responseJson: j, responseText: JSON.stringify(j) })
  const probe = port({
    id: 'prb',
    role: 'probe',
    sameOperationAsProbe: true,
    principal: 'prober',
    requestText: `/api/docs/${DOC}`,
    ...json({ id: DOC }),
  })
  const veto = (xs: readonly ProvenanceExchange[]) =>
    causalGrantProvenanceVeto({
      exchanges: xs,
      before: (a, b) => xs.indexOf(a) < xs.indexOf(b),
      attestation: FRESH_TENANTS_UNATTESTED,
      hostMinted: new Set(),
      probedObjectIds: new Set(),
    })
  const h2 = (v: string) => [
    port({ id: 'own', requestText: '/api/offices/1', ...json({ id: 1, status: { code: v } }) }),
    port({
      id: 'list',
      principal: 'prober',
      requestText: '/api/clients',
      ...json([{ id: PROBER_ID, status: { code: v } }]),
    }),
    port({
      id: 'setup',
      role: 'anchor',
      committedWrite: true,
      requestText: '/api/docs\n{"title":"q"}',
      ...json({ id: DOC, status: { code: v } }),
    }),
    probe,
  ]
  const i3 = (v: string) => [
    port({
      id: 'me',
      principal: 'prober',
      requestText: '/api/me',
      ...json({ id: PROBER_ID, ref: v }),
    }),
    port({
      id: 'setup',
      role: 'anchor',
      committedWrite: true,
      requestText: `/api/docs\n${JSON.stringify({ ref: v })}`,
      ...json({ id: DOC, ref: v }),
    }),
    probe,
  ]

  it('PascalCase dotted enums, digit-tail members and SCREAMING_SNAKE_CASE constants are excluded', () => {
    for (const v of ENUMS) {
      assert.ok(
        isValidBaselineObjectId(v),
        `${v} passes the identifier floor (the exclusion clears it)`,
      )
      assert.equal(veto(h2(v)), null, `H2 ${v}`)
      assert.equal(veto(i3(v)), null, `I3 ${v}`)
    }
  })

  it('negative controls: identifier-shaped values still veto', () => {
    for (const v of STILL) {
      if (!isValidBaselineObjectId(v)) continue
      assert.deepEqual(
        veto(h2(v)),
        { kind: 'unattested_cross_tenant_link', exchangeId: 'list' },
        `H2 ${v}`,
      )
      assert.equal(veto(i3(v))?.kind, 'prober_identity_in_anchor', `I3 ${v}`)
    }
    assert.ok(
      STILL.filter(v => isValidBaselineObjectId(v)).length >= 12,
      'most twins pass the floor',
    )
  })
})

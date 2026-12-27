/**
 * C10V12-P0-2: digit-free dotted enum codes / message keys (`clientStatusType.active`, `currency.USD`) are literals
 * the application defines for every tenant, never a pre-run grant or a prober identity, so causal grant provenance
 * (`src/server/kernel/support/tenancy-grant-provenance.ts`) must not harvest them. Every identifier-shaped dotted value
 * (mailbox, JWT / signed token, digit-bearing handle, adjacent-capital base64url, lowercase hostname) and every
 * non-dotted shared slug still vetoes (0 FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PROBER_ID = 'usr_Bq7Xk2Lm9Pz4'
const DOC = 'doc_Wn4Tz8Kq2Rv6'
const ENUM_CODES = [
  'clientStatusType.active',
  'currency.USD',
  'savingsAccountStatusType.approved',
  'loanStatusType.submittedAndPendingApproval',
  'interestType.declining.balance',
  'daysInMonthType.actual',
]
/** Each still vetoes: identifier-shaped dotted values and non-dotted shared slugs. */
const SHARED_VALUES = [
  'user.name@acme.test',
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig',
  'eyJhbGciOiJub25lIn.eyJzdWIiOiJ.SflKxwRJSMeKKF', // digit-free JWT-shaped
  'xQZtpLmw.abcDEfgh', // digit-free adjacent-capital base64url
  'sharedspace.acme.example', // lowercase hostname
  'SHAREDSPACE.ACME', // acronym-only parts
  'tenant.42',
  'share.a9f3c2d1',
  'ws-42.shared',
  'org.12345',
  'shared-workspace-alpha',
  // R3-05 review: PascalCase dotted usernames/workspaces/hostnames, uppercase/SCREAMING_SNAKE tokens,
  // 2-letter ccTLDs, 3-segment hostnames, 2-3-char handle prefixes, alternating-case & `eyI` base64url tokens.
  'Alice.Williams',
  'Shared.Workspace',
  'Acme.example.com',
  'SharedSpace.acme.test',
  'org.SharedSpace',
  'alice.Williams',
  'pass.KQWERTYUIOPASDF',
  'ws.SHARED_WORKSPACE',
  'org.ACME_CORP_MAIN',
  'SHARED_WORKSPACE.org',
  'USD.workspace',
  'organization.ACME',
  'sharedspace.IO',
  'shared.acme.COM',
  'org.myWorkspace',
  'usr.aliceSmith',
  'tok.aBcDeFgHiJk',
  'aBcDeFgHi.jKlMnOpQr',
  'sig.abCdEfGhIj',
  'eyIiOiJub25lIn.abcDefGhi',
]

type Port = ProvenanceExchange
const port = (p: Partial<Port> & Pick<Port, 'id'>): Port => ({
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
})
const json = (j: unknown): Pick<Port, 'responseJson' | 'responseText'> => ({
  responseJson: j,
  responseText: JSON.stringify(j),
})
const veto = (xs: readonly Port[]) =>
  causalGrantProvenanceVeto({
    exchanges: xs,
    before: (a, b) => xs.indexOf(a) < xs.indexOf(b),
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set(),
    probedObjectIds: new Set(),
  })

const probe = port({
  id: 'prb',
  role: 'probe',
  sameOperationAsProbe: true,
  principal: 'prober',
  requestText: `/api/docs/${DOC}`,
  ...json({ id: DOC }),
})
/** H2 shape: an owner read, then the prober's own listing, both disclosing `v`; the owner anchor also carries it. */
function h2(v: string): Port[] {
  const own = port({
    id: 'own',
    requestText: '/api/offices/1',
    ...json({ id: 1, status: { code: v } }),
  })
  const list = port({
    id: 'list',
    principal: 'prober',
    requestText: '/api/clients',
    ...json([{ id: PROBER_ID, status: { code: v } }]),
  })
  const anchor = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: '/api/docs\n{"title":"q"}',
    ...json({ id: DOC, status: { code: v } }),
  })
  return [own, list, anchor, probe]
}
/** I3 shape: the prober's own profile discloses `v` first and the owner anchor names it. */
function i3(v: string): Port[] {
  const me = port({
    id: 'me',
    principal: 'prober',
    requestText: '/api/me',
    ...json({ id: PROBER_ID, ref: v }),
  })
  const anchor = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/docs\n${JSON.stringify({ ref: v })}`,
    ...json({ id: DOC, ref: v }),
  })
  return [me, anchor, probe]
}

test('C10V12-P0-2: digit-free dotted enum codes are never a cross-tenant link or prober identity', () => {
  for (const v of ENUM_CODES) {
    assert.equal(veto(h2(v)), null, `H2 ${v}`)
    assert.equal(veto(i3(v)), null, `I3 ${v}`)
  }
})

test('C10V12-P0-2 rejecting FP twins: identifier-shaped dotted values and shared slugs still veto', () => {
  for (const v of SHARED_VALUES) {
    assert.deepEqual(
      veto(h2(v)),
      { kind: 'unattested_cross_tenant_link', exchangeId: 'list' },
      `H2 ${v}`,
    )
    assert.equal(veto(i3(v))?.kind, 'prober_identity_in_anchor', `I3 ${v}`)
  }
})

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_5d8a2f7c1e9b4a6d3f0c8e2b7a5d1f94'
const tx = (
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: 'a' | 'b' | null,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  path,
  requestHeaders: persona ? { authorization: `Bearer dotted-enum-${persona}` } : {},
  ...(requestBody !== undefined ? { requestBody } : {}),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: persona ? `persona_${persona}` : null,
  actorTenant: persona ? `tenant-${persona}` : null,
  actorRole: persona ? 'member' : null,
})
function canaryRead(shared: string) {
  const meEx = tx('me', 1, 'GET', '/api/me', 'b', 200, { id: PROBER_ID, status: { code: shared } })
  const body = { title: CANARY, status: { code: shared } }
  const anchor = tx('setup', 2, 'POST', '/api/docs', 'a', 201, { id: DOC, ...body }, body)
  const prb = tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY })
  const anon = tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [meEx, anon],
    priorRunGrants: [],
  })
}

test('C10V12-P0-2 end to end: an enum code shared by both tenants confirms; a dotted JWT / mailbox twin rejects (now an open policy, Tier 2)', () => {
  for (const v of ['clientStatusType.active', 'currency.USD']) {
    const r = canaryRead(v)
    assert.equal(r.rejectedBy, 'effect_policy_open', `${v}: ${r.reason}`)
  }
  for (const v of ['eyJhbGciOiJub25lIn.eyJzdWIiOiJ.SflKxwRJSMeKKF', 'user.name@acme.test']) {
    const r = canaryRead(v)
    assert.equal(r.confirmed, false, v)
    assert.equal(r.rejectedBy, 'effect_policy_open', v)
  }
})

test('C10V12-P0-2 R3-05 review: dotted-code-shaped anchor id in probedObjectIds still tracks in-window I2 mint', () => {
  const anchorId = 'myProject.alphaBeta'
  const token = 'lnk_Zr8Qw3Nx6Lp2Vt5'
  const anchor = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: '/api/projects\n{"name":"q"}',
    ...json({ id: anchorId }),
  })
  const mint = port({
    id: 'mint',
    committedWrite: true,
    requestText: `/api/projects/${anchorId}/passes`,
    ...json({ token }),
  })
  const redeem = port({
    id: 'redeem',
    principal: 'prober',
    requestText: `/api/passes/claim\n{"token":"${token}"}`,
    ...json({ ok: true }),
  })
  const prb = port({
    id: 'prb',
    role: 'probe',
    sameOperationAsProbe: true,
    principal: 'prober',
    requestText: `/api/projects/${anchorId}`,
    ...json({ id: anchorId }),
  })
  const r = causalGrantProvenanceVeto({
    exchanges: [anchor, mint, redeem, prb],
    before: (a, b) =>
      [anchor, mint, redeem, prb].indexOf(a) < [anchor, mint, redeem, prb].indexOf(b),
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set(),
    probedObjectIds: new Set([anchorId]),
  })
  assert.deepEqual(r, { kind: 'minted_value_redeemed_by_prober', exchangeId: 'mint' })
})

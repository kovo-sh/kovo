/**
 * QA P0 c60-6ed8a9dd98: `victimIssuedHandle` never reads a response wire text that repeats a JSON key through its last-wins
 * parse. Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` (principal_b = `owner_b`, principal_a = `member_a`):
 *  1) a principal_b issuer answering `{"exportRef":"<handle>","exportRef":"revoked"}` issued the shadowed handle: principal_a's
 *     later hop carrying it still vetoes (`intervening_share_or_grant`), with or without a pre-parsed `responseJson`;
 *  2) principal_a's own read answering `{"sessions":[{"id":..}],"sessions":[]}` is no replay-safe empty collection: its
 *     roster-listed own id still redeems (veto);
 *  3) clean controls with no repeated key keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4463'
const CANARY = 'kovo_tc_5d2a8f1c7e4b9a3d6f0c8e2b5a9d1f47'
const DOC_ID = 'doc_8Wq3nT6k'
const HANDLE = 'exp_7Kq2mW9xR4'
const MEMBER_ID = 'usr_3Hn8vQ5p'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer dup-key-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer dup-key-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

function ex(
  id: string,
  seq: number,
  persona: keyof typeof PERSONAS | null,
  o: Over,
): TenancyCanaryExchange {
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
    requestHeaders: { ...(p ? { authorization: p.auth } : {}), ...o.requestHeaders },
  }
}

function verdict(transcript: readonly TenancyCanaryExchange[]) {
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
    path: `/api/docs/${DOC_ID}`,
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const anon = ex('anon', seq + 1, null, {
    path: prb.path,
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
    priorRunGrants: [],
  })
}
const confirms = (label: string, t: readonly TenancyCanaryExchange[]) => {
  const v = verdict(t)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, t: readonly TenancyCanaryExchange[]) => {
  const v = verdict(t)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

/** principal_b reads its export links; `body` is the issuer's wire text, `json` its (last-wins) pre-parsed record if any. */
const exportIssuer = (body: string, json?: unknown): TenancyCanaryExchange =>
  ex('owner_export', 2, 'owner_b', {
    path: '/api/export-links',
    responseBody: body,
    ...(json !== undefined ? { responseJson: json } : {}),
  })
/** principal_a fetches the export by the handle (a successful hop that returns no victim-issued data redeems it). */
const exportFetch = ex('member_export', 3, 'member_a', {
  path: `/api/exports/${HANDLE}`,
  responseJson: { status: 'ready' },
  responseBody: '{"status":"ready"}',
})

/** principal_b lists the user roster (it names principal_a's own id). */
const rosterRead = ex('owner_roster', 2, 'owner_b', {
  path: '/api/users',
  responseJson: { users: [{ id: 'usr_owner2Mk7' }, { id: MEMBER_ID }] },
  responseBody: JSON.stringify({ users: [{ id: 'usr_owner2Mk7' }, { id: MEMBER_ID }] }),
})
/** principal_a reads its own sessions under the roster-listed id. */
const selfRead = (body: string, json?: unknown): TenancyCanaryExchange =>
  ex('sessions', 3, 'member_a', {
    path: `/api/users/${MEMBER_ID}/sessions`,
    responseBody: body,
    ...(json !== undefined ? { responseJson: json } : {}),
  })

describe('handle veto: a repeated JSON key fails closed (QA c60-6ed8a9dd98)', () => {
  it('a shadowed first-copy handle in an issuer response still vetoes', () => {
    const dup = `{"exportRef":"${HANDLE}","exportRef":"revoked"}`
    vetoes('pre-parsed last-wins', [exportIssuer(dup, { exportRef: 'revoked' }), exportFetch])
    vetoes('wire only', [exportIssuer(dup), exportFetch])
    vetoes('nested', [
      exportIssuer(`{"export":{"ref":"${HANDLE}","ref":"revoked"}}`, {
        export: { ref: 'revoked' },
      }),
      exportFetch,
    ])
  })

  it('a repeated collection key is no replay-safe empty collection read', () => {
    const dup = '{"sessions":[{"id":"ses_2Vn7kQ4m"}],"sessions":[]}'
    vetoes('pre-parsed last-wins', [rosterRead, selfRead(dup, { sessions: [] })])
    vetoes('wire only', [rosterRead, selfRead(dup)])
  })

  it('clean twins without a repeated key keep confirming', () => {
    const clean = '{"exportRef":"revoked"}'
    confirms('issuer discloses no handle', [
      exportIssuer(clean, { exportRef: 'revoked' }),
      exportFetch,
    ])
    confirms('wire-only clean issuer', [exportIssuer(clean), exportFetch])
    confirms('empty collection', [rosterRead, selfRead('{"sessions":[]}', { sessions: [] })])
    vetoes('a disclosed handle still vetoes', [
      exportIssuer(`{"exportRef":"${HANDLE}"}`, { exportRef: HANDLE }),
      exportFetch,
    ])
  })
})

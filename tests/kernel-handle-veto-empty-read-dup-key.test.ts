/**
 * C60 pin (c39a82bc8 proof 4): `isEmptyCollectionRead` once decoded the hop wire text with a last-wins `JSON.parse`, so
 * `{"sessions":[{..}],"sessions":[]}` read as an empty collection and exempted a roster-listed handle. A repeated key now fails
 * closed (no `empty` replay-safety; the redeemer plane is blind too).
 * Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` entry point; the clean twin must keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4462'
const CANARY = 'kovo_tc_7c1e4a9b2d5f8e3a6c0b2d9f4a1e7c51'
const DOC_ID = 'doc_5Rt8mW2q'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const MEMBER_ID = 'usr_4Kp9mQ2w'
const ROSTER = { users: [{ id: 'usr_owner7Rb2' }, { id: MEMBER_ID }] }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer handle-empty-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer handle-empty-member-a' },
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
/** principal_b lists the user roster with a plain GET (it names principal_a's own id). */
const rosterRead = ex('owner_roster', 2, 'owner_b', { path: '/api/users', responseJson: ROSTER })
/** principal_b creates a user with a POST whose response returns principal_a's id (a write issuer). */
const rosterWrite = ex('owner_roster', 2, 'owner_b', {
  method: 'POST',
  path: '/api/users',
  status: 201,
  requestHeaders: JSON_HDR,
  requestBody: { username: 'member' },
  responseJson: { user: { id: MEMBER_ID } },
})
/** principal_a reads its own listening sessions under the id the roster listed. */
/** Its wire body is the JSON text of `responseJson` unless the override sets `responseBody` (even to `undefined`). */
const selfRead = (o: Over = {}): TenancyCanaryExchange => {
  const json = 'responseJson' in o ? o.responseJson : { sessions: [] }
  return ex('sessions', 3, 'member_a', {
    path: `/api/users/${MEMBER_ID}/listening-sessions`,
    responseJson: json,
    responseBody: JSON.stringify(json),
    ...o,
    responseHeaders: { ...JSON_HDR, ...o.responseHeaders },
  })
}

function verdict(transcript: readonly TenancyCanaryExchange[]) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: DOC_PATH,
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
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, t: readonly TenancyCanaryExchange[]) => {
  const v = verdict(t)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes('victim-issued handle'), `${label}: ${v.reason}`)
}

describe('handle veto: empty-collection read with a repeated JSON key', () => {
  it('clean twin: a scalar-free empty collection under a roster-listed own id is no redemption @kernel', () => {
    confirms('{"sessions":[]}', [rosterRead, selfRead()])
  })

  it('a repeated member key whose earlier copy carries data is not an empty collection @kernel', () => {
    // Wire text repeats `sessions`: the first copy acknowledges a joined session, the last is empty. A last-wins decode folds it
    // to `{"sessions":[]}`, but the server did hand the hop data, so the read stays a redemption of the roster-listed id.
    vetoes('dup key, data first', [
      rosterRead,
      selfRead({
        responseJson: { sessions: [] },
        responseBody: '{"sessions":[{"id":"ses_9Qw2","joined":true}],"sessions":[]}',
      }),
    ])
  })
})

/**
 * C60 pin (c39a82bc8 proof 3): `respToks` (tenancy-handle-veto) once read a victim issuer hop's last-wins `responseJson` fold. A
 * response whose wire JSON repeats a key carries a share token in the shadowed first copy; principal_a later sends that token. A
 * repeated key makes the issuer plane blind, so the victim-issued-handle veto fires for both the pre-parsed and the wire-only
 * (builder `parseJsonSafe`) recording. Clean twins: a single-key issuer response vetoes; one that never carried the token confirms.
 * Rung-1 (<5s, zero LLM) via the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4462'
const CANARY = 'kovo_tc_6f3b0d8c2e4a9f5b7d1c3e0a8b2f4d69'
const DOC_ID = 'doc_8Jp4rR9x'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const SHARE = 'sh_secret_246813'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer dupkey-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer dupkey-member-a' },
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
/** principal_b answers an opaque export call: complete wire text `text`, optionally also recorded pre-parsed (last-wins). */
const issuer = (text: string, preParsed: boolean): TenancyCanaryExchange =>
  ex('owner_share', 2, 'owner_b', {
    method: 'POST',
    path: `/api/exports`,
    responseBody: text,
    ...(preParsed ? { responseJson: JSON.parse(text) as unknown } : {}),
  })

/** principal_a's probe presents the issued handle as a query value. */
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
    path: `${DOC_PATH}?ref=${SHARE}`,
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
const vetoes = (label: string, t: readonly TenancyCanaryExchange[]) => {
  const v = verdict(t)
  assert.equal(v.confirmed, false, `${label}: confirmed (${v.rejectedBy ?? 'none'})`)
  assert.match(v.reason, /victim-issued handle/, `${label}: ${v.rejectedBy} (${v.reason})`)
}

const DUP = `{"exportRef":"${SHARE}","exportRef":"revoked"}`

describe('handle veto: a repeated response JSON key shadowing an issued handle', () => {
  it('clean twin: a single-key issuer response carrying the handle vetoes @kernel', () => {
    vetoes('pre-parsed single key', [issuer(`{"exportRef":"${SHARE}"}`, true)])
  })

  it('clean twin: an issuer response that never carried the handle confirms @kernel', () => {
    const v = verdict([issuer('{"exportRef":"revoked"}', true)])
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })

  it('complete wire text with a shadowed first copy still counts as issued @kernel', () => {
    assert.equal((JSON.parse(DUP) as { exportRef: string }).exportRef, 'revoked')
    vetoes('pre-parsed dup-key issuer', [issuer(DUP, true)])
  })

  it('wire-only record: the builder re-derives the same last-wins tree from the complete wire text @kernel', () => {
    vetoes('wire-only dup-key issuer', [issuer(DUP, false)])
  })
})

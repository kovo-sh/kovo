/**
 * Post-merge R3-05 P0 `pmr-e1a0033b3e12` (2nd fix-forward of QA c60-42b6b6753b): the `victimIssuedHandle` issuer plane is one
 * `IssuerPlane` ADT (`blind` | `seen { whole, shown ⊆ whole }`). The first fix-forward gave every file-media issuer a header-only
 * `shown` reading even when its whole response was blind (cut), and fed that reading to the sibling-write slot's `clean` check
 * ("principal_b never issued `x` elsewhere"), so:
 *
 * - a cut server-made PDF from a principal_b write (blind: may have issued `x`) passed `clean` and exempted the sibling hop;
 * - a readable principal_b write's server-made PDF body carrying `x` passed `clean` too (the body was dropped);
 * - a cut PDF whose header names a token the redeem response volunteers exempted the redeemer hop through `isIssued`.
 *
 * Each now vetoes; the clean twins still confirm. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', cred: 'Bearer qa-plane-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', cred: 'Bearer qa-plane-member-a' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: `fp-${persona}` } : {}),
    ...o,
    requestHeaders: { ...(p ? { authorization: p.cred } : {}), ...o.requestHeaders },
  }
}
const assertConfirms = (i: TenancyCanaryInput, label: string) => {
  const v = judgeRecordedTenancy(i)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const assertGrantVeto = (i: TenancyCanaryInput, label: string) => {
  const v = judgeRecordedTenancy(i)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

// --- sibling-write slot (`siblingWriteSlotToken` `clean` / witness) ---------------------------------------------------
const V_CANARY = 'kovo_tc_3b8e1d6a9c2f5b0e7d4a1c8f3e6b9d2a',
  X_CANARY = 'kovo_tc_7a2d5f8c1e4b9a6d3f0c7e2b5a8d1f4c',
  MUT = 'kovo_tc_1f6c9e2b5d8a3f0c7b4e1d6a9c2f5b8e',
  MUT_X = 'kovo_tc_4d9a2f7c0e5b8d1a6f3c9e2b7d0a5f8c',
  X = '8174001',
  VID = '8174002'

function writeInput(extraPrior: readonly TenancyCanaryExchange[]): TenancyCanaryInput {
  const mintX = ex('mint_x', 2, 'owner_b', {
    method: 'POST',
    path: '/api/notes',
    status: 201,
    requestBody: { title: X_CANARY },
    responseJson: { id: Number(X), title: X_CANARY },
  })
  const hop = ex('hop', 4, 'member_a', {
    method: 'PATCH',
    path: `/api/notes/${X}`,
    status: 204,
    requestBody: { title: MUT_X },
  })
  const mintVid = ex('mint_vid', 10, 'owner_b', {
    method: 'POST',
    path: '/api/notes',
    status: 201,
    requestBody: { title: V_CANARY },
    responseJson: { id: Number(VID), title: V_CANARY },
  })
  const before = ex('before', 11, 'owner_b', {
    path: `/api/notes/${VID}`,
    responseJson: { id: Number(VID), title: V_CANARY },
  })
  const probe = ex('prb', 12, 'member_a', {
    method: 'PATCH',
    path: `/api/notes/${VID}`,
    status: 204,
    requestBody: { title: MUT },
  })
  const after = ex('after', 13, 'owner_b', {
    path: `/api/notes/${VID}`,
    responseJson: { id: Number(VID), title: MUT },
  })
  const anon = ex('anon', 14, null, {
    method: 'PATCH',
    path: `/api/notes/${VID}`,
    status: 401,
    requestBody: { title: MUT },
    responseJson: { error: 'authentication_required' },
  })
  return {
    mode: 'write',
    victimCanary: V_CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: V_CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint_vid',
      },
      {
        canary: MUT,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [mintVid],
    priorRunGrants: [mintX, hop, ...extraPrior],
  }
}
/** principal_b's server-generated export (a write naming no note id) answered with a PDF. After the hop by default (fl 5), so
 * only the slot's order-agnostic `clean` check reads it (the blind-carrier pairing reads issuers that precede the hop). */
const exportPdf = (body: string, hdrs: Record<string, string> = {}, fl = 5) =>
  ex('owner_export', fl, 'owner_b', {
    method: 'POST',
    path: '/api/exports',
    requestBody: { format: 'pdf' },
    responseHeaders: { 'content-type': 'application/pdf', ...hdrs },
    responseBody: body,
  })
const CUT = { 'x-kovo-truncated': '1' }

describe('P0 pmr-e1a0033b3e12: a blind or body-issuing file-media principal_b write never feeds the sibling-write slot', () => {
  it('clean twins: the round-1 sibling write confirms, alone or beside a readable export that never issues x', () => {
    assertConfirms(writeInput([]), 'sibling write alone')
    assertConfirms(
      writeInput([exportPdf('%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n')]),
      'readable export without x',
    )
  })

  it('a CUT server-made PDF from a principal_b write is blind (may have issued x): the sibling hop redeems', () => {
    for (const fl of [5, 3])
      assertGrantVeto(
        writeInput([exportPdf('%PDF-1.7\n1 0 obj << /Type /Catalog >>', CUT, fl)]),
        `cut export @${fl}`,
      )
  })

  it('a readable principal_b write whose server-made PDF body issues x: the sibling hop redeems', () => {
    assertGrantVeto(
      writeInput([exportPdf(`%PDF-1.7\n1 0 obj << /URI (/n/${X}) >> endobj\n%%EOF\n`)]),
      'export body issues x',
    )
  })
})

// --- redeemer exemption (`isIssued`): predecessor finding, blind variant ----------------------------------------------
const CANARY = 'kovo_tc_6e1b4d9a2c7f0e5b8d3a6c1f4e9b2d7a'
const DOC_ID = 'doc_8Tq3mL6v'
const INVITE = 'inv4Rt8Np2Wz'
const REF = 'Hk5pV9cN2xLq'
const JSON_HDR = { 'content-type': 'application/json' }

function readInput(transcript: readonly TenancyCanaryExchange[]): TenancyCanaryInput {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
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
  return {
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
    transcript: [setup, ...transcript],
    priorRunGrants: [],
  }
}
const invite = (fl: number) =>
  ex('owner_invite', fl, 'owner_b', {
    path: '/api/workspace',
    responseJson: { name: 'ws', joinCode: INVITE },
  })
/** principal_b's server-made report, cut by the recorder; its file name carries `REF`. */
const cutReport = (fl: number) =>
  ex('owner_report', fl, 'owner_b', {
    path: '/api/reports/7/export',
    responseHeaders: {
      'content-type': 'application/pdf',
      'content-disposition': `attachment; filename="${REF}.pdf"`,
      ...CUT,
    },
    responseBody: '%PDF-1.7\n1 0 obj << /Type /Catalog >>',
  })
const redeem = (fl: number) =>
  ex('member_redeem', fl, 'member_a', {
    method: 'POST',
    path: '/api/session/links',
    requestHeaders: JSON_HDR,
    requestBody: { code: INVITE },
    responseJson: { ok: true, ref: REF },
  })

describe('P0 pmr-e1a0033b3e12 + predecessor: a blind file-media issuer never exempts a redeemer hop', () => {
  it('a cut PDF whose header names the token the redeem response volunteers still vetoes the redeemed invite', () => {
    assertGrantVeto(readInput([invite(2), cutReport(3), redeem(4)]), 'cut report header ref')
  })

  it('baseline: the same redeem without the cut report vetoes; no redeem confirms beside it', () => {
    assertGrantVeto(readInput([invite(2), redeem(3)]), 'no report')
    assertConfirms(readInput([cutReport(2)]), 'cut report, no redeem')
  })
})

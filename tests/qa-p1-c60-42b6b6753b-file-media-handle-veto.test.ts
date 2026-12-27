/**
 * QA c60-42b6b6753b (P1): the `victimIssuedHandle` issuer plane skipped every `application/pdf` / image / audio / video / font
 * response body, cut or not, as if each were a re-download of an upload. A server-generated document (an invoice PDF whose link
 * annotation carries a freshly minted share capability) then never issued that capability, and principal_a redeeming it
 * confirmed. Now only a byte-exact echo of bytes a victim-side hop host-provably sent earlier is skipped; every other file body is
 * scanned and a cut one is blind. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point
 * (principal_b = `owner_b`, principal_a = `member_a`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const CANARY = 'kovo_tc_6b1d4f8a2c9e3b7d5a0f1c8e4b2d6a93'
const DOC_ID = 'doc_8Hq3vN6t'
const JSON_HDR = { 'content-type': 'application/json' }
const MP_HDR = { 'content-type': 'multipart/form-data; boundary=fm0' }
const CAP = 'shr4Zk9wP2mT'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer qa-fm-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer qa-fm-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

/** An ASCII PDF whose link annotation points at a share URL carrying `cap` (or a plain report without one). */
const pdf = (cap?: string): string =>
  '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
  (cap
    ? `4 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI (${ORIGIN}/s/${cap}) >> >> endobj\n`
    : '') +
  'trailer << /Size 5 >>\n'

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
/** principal_b downloads `/api/invoices/9/pdf` served as `ct`. */
const download = (seq: number, body: string, ct = 'application/pdf', o: Over = {}) =>
  ex('owner_pdf', seq, 'owner_b', {
    path: '/api/invoices/9/pdf',
    responseHeaders: { 'content-type': ct },
    responseBody: body,
    ...o,
  })
/** principal_b uploads `body` as a multipart file part (201 JSON metadata). */
const upload = (seq: number, body: string) =>
  ex('owner_upload', seq, 'owner_b', {
    method: 'POST',
    path: '/api/files',
    status: 201,
    requestHeaders: MP_HDR,
    requestBody:
      '--fm0\r\nContent-Disposition: form-data; name="file"; filename="invoice.pdf"\r\n' +
      `Content-Type: application/pdf\r\n\r\n${body}\r\n--fm0--\r\n`,
    responseJson: { id: 'att_3' },
  })
/** principal_a submits `code` to an opaque join route (200): a redeemer hop. */
const join = (seq: number, code: string) =>
  ex('join', seq, 'member_a', {
    method: 'POST',
    path: '/api/session/links',
    requestHeaders: JSON_HDR,
    requestBody: { code },
    responseJson: { ok: true },
  })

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
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, t: readonly TenancyCanaryExchange[]) => {
  const v = verdict(t)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.match(v.reason, /victim-issued handle/, label)
}

describe('QA c60-42b6b6753b: file-media issuer bodies are scanned, cut ones are blind', () => {
  it('(a) a server-generated PDF minting a capability the peer redeems vetoes, under every binary file media type', () => {
    for (const ct of ['application/pdf', 'image/png', 'font/woff2', 'video/mp4'])
      vetoes(`server-made ${ct}`, [download(2, pdf(CAP), ct), join(3, CAP)])
  })

  it('(b) a cut file-media issuer response is blind and fails closed', () => {
    const cut = download(2, pdf().slice(0, 40), 'application/pdf', {
      responseHeaders: { 'content-type': 'application/pdf', 'content-length': '4096' },
    })
    vetoes('cut pdf', [cut, join(3, CAP)])
  })

  it('(b) a re-download skip needs the byte-exact upload to host-precede it', () => {
    vetoes('upload after the download', [download(2, pdf(CAP)), upload(3, pdf(CAP)), join(4, CAP)])
    vetoes('upload of different bytes', [upload(2, pdf()), download(3, pdf(CAP)), join(4, CAP)])
  })

  it('(c) a genuine unissued cross-tenant read still confirms', () => {
    confirms('server-made pdf, unrelated code', [download(2, pdf(CAP)), join(3, 'jn7Rb3cY8wQe')])
    confirms('no file at all', [join(2, CAP)])
    // Clean-upload re-download: principal_b fetches back the exact bytes it uploaded; the bytes were client-known, not issued.
    confirms('byte-exact re-download', [upload(2, pdf(CAP)), download(3, pdf(CAP)), join(4, CAP)])
  })
})

/**
 * COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA: the `victimIssuedHandle` issuer plane drops RFC 7578 file-part bytes (a shared
 * fixture upload) and byte-exact file-media re-downloads of bytes principal_b sent earlier (QA c60-42b6b6753b), and the key
 * plane drops body keys principal_b itself sent in a write (an export column header is schema). Every real share token — a
 * JSON-issued value, a non-file multipart text part, a token redeemed inside an uploaded file, and a key principal_b never
 * sent — still vetoes `intervening_share_or_grant`. Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` entry point (principal_b = `owner_b`, principal_a = `member_a`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4453'
const CANARY = 'kovo_tc_3c8e1a7b5d9f2e4a6c0b8d1f3a5e7c92'
const DOC_ID = 'doc_4Rm8pK2v'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const MP_HDR = { 'content-type': 'multipart/form-data; boundary=kb0' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer handle-mp-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer handle-mp-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

/** Minimal PDF object + xref text: the xref offsets (`0000000063`) pass the handle-token floor. (`%` header / EOF comment lines
 * are omitted: a bare `%` reads as a malformed percent run in the separate `canary_provenance_tainted` reflection stage.) */
const PDF =
  '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\nxref\n0 3\n' +
  '0000000000 65535 f \n0000000009 00000 n \n0000000063 00000 n \ntrailer << /Size 3 >>\nstartxref 112'
const multipart = (parts: readonly { name: string; file?: string; body: string }[]): string =>
  parts
    .map(
      p =>
        `--kb0\r\nContent-Disposition: form-data; name="${p.name}"` +
        (p.file ? `; filename="${p.file}"\r\nContent-Type: application/pdf` : '') +
        `\r\n\r\n${p.body}\r\n`,
    )
    .join('') + '--kb0--\r\n'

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
/** principal_b uploads a multipart body (201 JSON metadata). */
const ownerUpload = (seq: number, body: string): TenancyCanaryExchange =>
  ex('owner_upload', seq, 'owner_b', {
    method: 'POST',
    path: '/api/files',
    status: 201,
    requestHeaders: MP_HDR,
    requestBody: body,
    responseJson: { id: 'att_1', name: 'report.pdf' },
  })
/** principal_a sends a request to an opaque route (200 `{ok:true}`): a redeemer hop. */
const hop = (seq: number, o: Over): TenancyCanaryExchange =>
  ex('hop', seq, 'member_a', {
    method: 'POST',
    path: '/api/uploads',
    responseJson: { ok: true },
    ...o,
  })
const mpHop = (seq: number, body: string) => hop(seq, { requestHeaders: MP_HDR, requestBody: body })
const jsonHop = (seq: number, body: unknown) =>
  hop(seq, { requestHeaders: JSON_HDR, requestBody: body as Record<string, unknown> })
/** principal_b reads a sibling CSV export whose header row names its own schema fields. */
const ownerCsv = (seq: number, csv: string): TenancyCanaryExchange =>
  ex('owner_csv', seq, 'owner_b', {
    path: '/api/invoices/export.csv',
    responseHeaders: { 'content-type': 'text/csv; charset=utf-8' },
    responseBody: csv,
  })
/** principal_b creates an invoice with a JSON body: its keys are the operation schema. */
const ownerWrite = (seq: number, body: Record<string, unknown>): TenancyCanaryExchange =>
  ex('owner_write', seq, 'owner_b', {
    method: 'POST',
    path: '/api/invoices',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: body,
    responseJson: { id: 'inv_1' },
  })

function verdict(transcript: readonly TenancyCanaryExchange[], probe: Over = {}) {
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
    ...probe,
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
const confirms = (label: string, t: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(t, probe)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, t: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(t, probe)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  // The handle veto itself, not the separate share / grant fact check.
  assert.match(v.reason, /victim-issued handle/, label)
}

describe('handle veto: shared file bytes and principal_b schema keys are not issued handles', () => {
  it('a shared multipart PDF upload (file part) is client bytes, not a principal_b-issued handle', () => {
    const up = multipart([
      { name: 'title', body: 'Quarterly report' },
      { name: 'file', file: 'report.pdf', body: PDF },
    ])
    confirms('principal_a uploads the same file', [ownerUpload(2, up), mpHop(3, up)])
    const two = multipart([
      { name: 'a', file: 'a.pdf', body: PDF },
      { name: 'b', file: 'b.bin', body: 'stream 7f3a9c1e2b4d end' },
    ])
    confirms('two file parts', [ownerUpload(2, two), mpHop(3, two)])
  })

  it('a principal_b re-download of file bytes it uploaded earlier is stored file bytes', () => {
    // QA c60-42b6b6753b: only a byte-exact echo of earlier principal_b-sent bytes is skipped (a server-made file is scanned).
    for (const ct of ['application/pdf', 'image/png']) {
      const dl = ex('owner_dl', 3, 'owner_b', {
        path: `${DOC_PATH}/attachments/att_1`,
        responseHeaders: { 'content-type': ct },
        responseBody: PDF,
      })
      confirms(`download as ${ct}`, [
        ownerUpload(2, multipart([{ name: 'file', file: 'report.pdf', body: PDF }])),
        dl,
        mpHop(4, multipart([{ name: 'f', file: 'a.pdf', body: PDF }])),
      ])
    }
  })

  it('a JSON key principal_b sent in its own write is schema, even when an export header echoes it', () => {
    const csv = 'invoiceNo,amountCents\nINV-1,1200\n'
    confirms('JSON key', [
      ownerWrite(2, { invoiceNo: 'INV-1', amountCents: 1200 }),
      ownerCsv(3, csv),
      jsonHop(4, { amountCents: 500 }),
    ])
    confirms('probe query key', [ownerWrite(2, { amountCents: 1200 }), ownerCsv(3, csv)], {
      path: `${DOC_PATH}?amountCents=1`,
    })
  })
})

describe('handle veto: real principal_b-issued handles in any carrier still veto', () => {
  it('a JSON-issued share token redeemed as a value, a multipart text part or inside an uploaded file vetoes', () => {
    const share = ex('owner_ws', 2, 'owner_b', {
      path: '/api/workspace/summary',
      responseJson: { workspace: { code: 'shr9Kq2xT7mW' } },
    })
    vetoes('JSON value', [share, jsonHop(3, { token: 'shr9Kq2xT7mW' })])
    vetoes('multipart text part', [
      share,
      mpHop(3, multipart([{ name: 'token', body: 'shr9Kq2xT7mW' }])),
    ])
    vetoes('inside an uploaded file part', [
      share,
      mpHop(3, multipart([{ name: 'f', file: 'a.txt', body: `link shr9Kq2xT7mW` }])),
    ])
  })

  it('principal_b free text in a non-file multipart part stays issued beside a file part', () => {
    const up = multipart([
      { name: 'note', body: 'join code inv7Kq2mX9pW' },
      { name: 'file', file: 'report.pdf', body: PDF },
    ])
    vetoes('text part beside a file', [ownerUpload(2, up), jsonHop(3, { code: 'inv7Kq2mX9pW' })])
    // A text part whose value equals a file part body is stripped once per FILE part only.
    const twin = multipart([
      { name: 'note', body: 'inv7Kq2mX9pW' },
      { name: 'file', file: 'c.txt', body: 'inv7Kq2mX9pW' },
    ])
    vetoes('text part equal to a file body', [
      ownerUpload(2, twin),
      jsonHop(3, { code: 'inv7Kq2mX9pW' }),
    ])
  })

  it('a binary-typed response header value, an SVG body and a JSON body under a binary label stay issued', () => {
    const dl = ex('owner_dl', 2, 'owner_b', {
      path: `${DOC_PATH}/attachments/att_1`,
      responseHeaders: {
        'content-type': 'application/pdf',
        'content-disposition': 'attachment; filename="dl7Kq2mX9pW.pdf"',
      },
      responseBody: PDF,
    })
    vetoes('Content-Disposition filename', [dl], { path: `${DOC_PATH}?f=dl7Kq2mX9pW` })
    const svg = ex('owner_svg', 2, 'owner_b', {
      path: '/qr.svg',
      responseHeaders: { 'content-type': 'image/svg+xml' },
      responseBody: '<svg><text>shr9Kq2xT7mW</text></svg>',
    })
    vetoes('SVG text', [svg, jsonHop(3, { token: 'shr9Kq2xT7mW' })])
    const mislabeled = ex('owner_bin', 2, 'owner_b', {
      path: '/api/workspace/summary',
      responseHeaders: { 'content-type': 'application/octet-stream' },
      responseJson: { workspace: { code: 'shr9Kq2xT7mW' } },
    })
    vetoes('JSON body under a binary label', [mislabeled, jsonHop(3, { token: 'shr9Kq2xT7mW' })])
    // R3-05 review: the untyped `application/octet-stream` fallback declares no file format; a plain-text body under it stays issued.
    const untyped = ex('owner_txt', 2, 'owner_b', {
      path: '/api/files/att_7/content',
      responseHeaders: { 'content-type': 'application/octet-stream' },
      responseBody: 'workspace code: shr9Kq2xT7mW\n',
    })
    vetoes('text body under application/octet-stream', [
      untyped,
      jsonHop(3, { token: 'shr9Kq2xT7mW' }),
    ])
  })

  it('a key principal_b never sent (an issued handle redeemed as a JSON key) still vetoes beside schema keys', () => {
    const share = ex('owner_ws', 3, 'owner_b', {
      path: '/api/workspace/summary',
      responseJson: { workspace: { code: 'shr9Kq2xT7mW' }, columns: ['amountCents'] },
    })
    vetoes('unsent JSON key', [
      ownerWrite(2, { amountCents: 1200 }),
      share,
      jsonHop(4, { amountCents: 1, shr9Kq2xT7mW: true }),
    ])
    confirms('control: the schema key alone', [
      ownerWrite(2, { amountCents: 1200 }),
      share,
      jsonHop(4, { amountCents: 1 }),
    ])
    // A key principal_b named only in a READ query is no write-declared schema: the key plane still redeems it.
    const csv = ownerCsv(3, 'amountCents,inv7Kq2mX9pW\n1,2\n')
    vetoes('key principal_b sent only as a read', [
      ex('owner_read', 2, 'owner_b', { path: '/api/invoices?inv7Kq2mX9pW=1' }),
      csv,
      jsonHop(4, { inv7Kq2mX9pW: 1 }),
    ])
  })
})

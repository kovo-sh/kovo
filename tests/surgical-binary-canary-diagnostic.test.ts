// @kernel
/**
 * SURGICAL-BINARY-AND-SFK S2 (R3-05): binary export canary-absence diagnostic + word-delimited requester-tenant veto.
 *
 * 1. A cross-tenant `200` export decoded WHOLE from host binary custody that carries no owner canary used to reject as
 *    `canary_only_in_error_envelope` (its raw text view is `unobserved` and the veto polarity read that as "present"). It
 *    now rejects as `canary_absent_from_probe_data`; a cut / undecodable / binary-member export keeps the envelope code.
 * 2. The binary credit's requester-tenant refusal matched a substring anywhere, so a short prober tenant (`org`, `doc`,
 *    `t1`) was vetoed by `schemas.openxmlformats.org` namespaces, `docProps` part names and `Sheet1`. It now needs a
 *    word-delimited token outside XML namespace declarations, while a cell naming the prober tenant still refuses.
 * 0 FP: a prober-tenant cell, a truncated ZIP (no EOCD), a prober-uploaded canary and a binary member all reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { crc32, deflateRawSync } from 'node:zlib'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_5d1c9e3a7b2f4d6e8a0c1b3d5f7e9a2c'
const JSON_HDR = { 'content-type': 'application/json' }
const XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
const NS_MAIN = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
const NS_CT = 'http://schemas.openxmlformats.org/package/2006/content-types'
const NS_EXT = 'http://schemas.openxmlformats.org/officeDocument/2006/extended-properties'
const ITEM = 'rec7a2d4b'
const EXPORT = `/api/items/${ITEM}/export`
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer diag-a' }
const prober = (tenant: string) => ({
  persona: 'member_b',
  tenant,
  role: 'member',
  auth: 'Bearer diag-b',
})
type Actor = typeof OWNER | null

const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
type Member = { readonly name: string; readonly data: string | Buffer }
/** A deflate ZIP of `files` (local headers, central directory, EOCD). */
function zip(files: readonly Member[]): Buffer {
  const locals: Buffer[] = [],
    cds: Buffer[] = []
  let offset = 0
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8'),
      data = typeof f.data === 'string' ? Buffer.from(f.data, 'utf8') : f.data,
      body = deflateRawSync(data)
    const common = [u16(20), u16(0), u16(8), u16(0), u16(0), u32(crc32(data))]
    const sizes = [u32(body.length), u32(data.length)]
    const lfh = Buffer.concat([
      u32(0x04034b50),
      ...common,
      ...sizes,
      u16(name.length),
      u16(0),
      name,
    ])
    const tail = [u16(name.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(offset), name]
    cds.push(Buffer.concat([u32(0x02014b50), u16(20), ...common, ...sizes, ...tail]))
    locals.push(lfh, body)
    offset += lfh.length + body.length
  }
  const cd = Buffer.concat(cds),
    n = u16(files.length)
  const eocd = Buffer.concat([
    u32(0x06054b50),
    u16(0),
    u16(0),
    n,
    n,
    u32(cd.length),
    u32(offset),
    u16(0),
  ])
  return Buffer.concat([...locals, cd, eocd])
}
/** An XLSX workbook (namespaced parts, `docProps/app.xml`, sheet `Sheet1`) whose shared strings are `cells`. */
function xlsx(cells: readonly string[], extra: readonly Member[] = []): Buffer {
  const strings = cells.map(s => `<si><t>${s}</t></si>`).join('')
  const ct = (part: string, type: string) => `<Override PartName="/${part}" ContentType="${type}"/>`
  return zip([
    {
      name: '[Content_Types].xml',
      data:
        `<Types xmlns="${NS_CT}"><Default Extension="xml" ContentType="application/xml"/>` +
        ct(
          'docProps/app.xml',
          'application/vnd.openxmlformats-officedocument.extended-properties+xml',
        ) +
        ct(
          'xl/sharedStrings.xml',
          'application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml',
        ) +
        '</Types>',
    },
    {
      name: 'docProps/app.xml',
      data: `<Properties xmlns="${NS_EXT}"><TitlesOfParts>Sheet1</TitlesOfParts></Properties>`,
    },
    {
      name: 'xl/workbook.xml',
      data: `<workbook xmlns="${NS_MAIN}"><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>`,
    },
    {
      name: 'xl/sharedStrings.xml',
      data: `<sst xmlns="${NS_MAIN}" count="${cells.length}">${strings}</sst>`,
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data: `<worksheet xmlns="${NS_MAIN}"><sheetData/></worksheet>`,
    },
    ...extra,
  ])
}

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  response: { readonly json: unknown } | { readonly bytes: Buffer },
  req?: unknown,
): TenancyCanaryExchange {
  const base = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
  if ('json' in response)
    return {
      ...base,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify(response.json),
      responseJson: response.json,
    }
  // The broker's text body of a binary download is the lossy UTF-8 decode; the raw bytes ride in binary custody.
  return {
    ...base,
    responseHeaders: { 'content-type': XLSX, 'content-length': String(response.bytes.length) },
    responseBody: response.bytes.toString('utf8'),
    responseBinary: { bodyBase64: response.bytes.toString('base64'), truncated: false },
  }
}

/** Owner create carrying the canary, then the cross-tenant export probe by a member of `proberTenant`. */
function exportRead(bytes: Buffer, proberTenant = 'tenant-b', upload = false): string {
  const p = prober(proberTenant)
  const setup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/items',
    201,
    { json: { id: ITEM, title: CANARY } },
    { title: CANARY },
  )
  // The prober itself uploads the canary-bearing file before exporting it (attacker-upload provenance).
  const up = upload
    ? [
        ex(
          'up',
          2,
          p,
          'POST',
          `/api/items/${ITEM}/import`,
          201,
          { json: { ok: true } },
          { file: CANARY },
        ),
      ]
    : []
  const probe = ex('prb', 3, p, 'GET', EXPORT, 200, { bytes })
  const anon = ex('anon', 4, null, 'GET', EXPORT, 401, { json: { error: 'unauthorized' } })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...up, anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('word-delimited requester-tenant refusal in binary export leaves (TP kept)', () => {
  it('a short prober tenant named only by namespaces / part names / sheet names no longer vetoes', () => {
    const bytes = xlsx(['id', 'title', ITEM, CANARY])
    for (const tenant of ['org', 'doc', 't1', 'ORG'])
      assert.equal(exportRead(bytes, tenant), 'effect_policy_open', tenant)
  })
})

describe('binary canary-absence diagnostic', () => {
  it('a whole decoded export without the owner canary rejects as canary_absent_from_probe_data', () => {
    assert.equal(
      exportRead(xlsx(['id', 'title', 'own00b1e', 'mine'])),
      'canary_absent_from_probe_data',
    )
    assert.equal(
      exportRead(xlsx(['id', 'title', 'own00b1e', 'mine']), 'org'),
      'canary_absent_from_probe_data',
    )
  })
})

describe('clean twins still reject (0 FP)', () => {
  it('a cell naming the prober tenant (multi-tenant export) refuses the credit', () => {
    for (const cell of ['org', 'ORG', 'tenant: org', 'org-wide']) {
      const bytes = xlsx(['id', 'tenant', 'title', ITEM, cell, CANARY])
      assert.notEqual(exportRead(bytes, 'org'), 'confirmed', cell)
    }
    // A non-namespace attribute naming the prober tenant still refuses.
    const attr = {
      name: 'xl/custom.xml',
      data: `<records xmlns="${NS_MAIN}"><r tenant="org"/></records>`,
    }
    assert.notEqual(exportRead(xlsx(['id', 'title', ITEM, CANARY], [attr]), 'org'), 'confirmed')
  })
  it('a truncated ZIP (EOCD missing) never credits and keeps the unobserved envelope code', () => {
    const whole = xlsx(['id', 'title', ITEM, CANARY])
    const cut = whole.subarray(0, whole.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])))
    assert.equal(exportRead(cut), 'canary_absence_unobservable')
    const cutClean = xlsx(['id', 'title', 'own00b1e', 'mine'])
    const cutClean2 = cutClean.subarray(
      0,
      cutClean.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])),
    )
    assert.equal(exportRead(cutClean2), 'canary_absence_unobservable')
  })
  it('a prober-uploaded canary reflected back in its own export never credits', () => {
    assert.notEqual(exportRead(xlsx(['id', 'title', ITEM, CANARY]), 'tenant-b', true), 'confirmed')
  })
  it('an export with an opaque binary member never credits and is never read as absent', () => {
    const png = {
      name: 'xl/media/image1.png',
      data: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe, 0x80, 0x81]),
    }
    assert.equal(
      exportRead(xlsx(['id', 'title', ITEM, CANARY], [png])),
      'canary_absence_unobservable',
    )
    assert.equal(
      exportRead(xlsx(['id', 'title', 'own00b1e', 'mine'], [png])),
      'canary_absence_unobservable',
    )
  })
})

// @kernel
/**
 * `tenancy_canary` read-mode credit over a binary ZIP / XLSX / PDF export (R3-05, `dataPayloadContainsCanary`).
 *
 * A `200` export is not JSON and its raw text view cannot show a deflated body whole, so the canary used to fall to the
 * veto-only raw view and reject as `canary_only_in_error_envelope`. Host binary custody now projects the export's decoded
 * text leaves as document data: a cross-tenant export carrying the owner's canary confirms, even in a cell whose column
 * is literally named `error`. 0 FP: a clean twin export without the canary, a truncated or corrupt export, a `4xx`
 * export and a JSON `{ error }` envelope carrying the canary all still reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { crc32, deflateRawSync } from 'node:zlib'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_3b9e1f7a2c4d6e8f0a1b2c3d4e5f6a7b'
const JSON_HDR = { 'content-type': 'application/json' }
const XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer xlsx-a' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer xlsx-b' }
type Actor = typeof OWNER | null
const ITEM = 'rec5c0a7e'
const EXPORT = `/api/items/${ITEM}/export`

const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
/** A deflate ZIP of `files` (local headers, central directory, EOCD). */
function zip(files: readonly { readonly name: string; readonly data: string }[]): Buffer {
  const locals: Buffer[] = [],
    cds: Buffer[] = []
  let offset = 0
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8'),
      data = Buffer.from(f.data, 'utf8'),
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
/** An XLSX workbook whose one sheet has header row `cols` and one data row `cells` (shared strings). */
function xlsx(cols: readonly string[], cells: readonly string[]): Buffer {
  const strings = [...cols, ...cells].map(s => `<si><t>${s}</t></si>`).join('')
  return zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'xl/sharedStrings.xml', data: `<sst>${strings}</sst>` },
    { name: 'xl/worksheets/sheet1.xml', data: '<worksheet><sheetData/></worksheet>' },
  ])
}

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  response:
    | { readonly json: unknown }
    | { readonly bytes: Buffer; readonly type: string; readonly truncated?: boolean },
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
    responseHeaders: {
      'content-type': response.type,
      'content-length': String(response.bytes.length),
    },
    responseBody: response.bytes.toString('utf8'),
    responseBinary: {
      bodyBase64: response.bytes.toString('base64'),
      truncated: response.truncated === true,
    },
  }
}

/** Owner create carrying the canary, then the cross-tenant export probe answering `response` at `status`. */
function exportRead(
  status: number,
  response: Parameters<typeof ex>[6],
  patch: (probe: TenancyCanaryExchange) => TenancyCanaryExchange = p => p,
): string {
  const setup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/items',
    201,
    { json: { id: ITEM, title: CANARY } },
    {
      title: CANARY,
    },
  )
  const probe = patch(ex('prb', 2, PROBER, 'GET', EXPORT, status, response))
  const anon = ex('anon', 3, null, 'GET', EXPORT, 401, { json: { error: 'unauthorized' } })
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
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const sheet = (cols: readonly string[], cells: readonly string[], truncated = false) => ({
  bytes: xlsx(cols, cells),
  type: XLSX,
  truncated,
})

describe('a 200 binary export carrying the victim canary is document data (TP)', () => {
  it('an XLSX cell under a column literally named `error` / `error_message` confirms', () => {
    assert.equal(exportRead(200, sheet(['id', 'error'], [ITEM, CANARY])), 'effect_policy_open')
    assert.equal(
      exportRead(200, sheet(['error_message', 'id'], [CANARY, ITEM])),
      'effect_policy_open',
    )
  })
  it('the same workbook served as application/zip / octet-stream confirms (ZIP magic, not the media type)', () => {
    const bytes = xlsx(['id', 'title'], [ITEM, CANARY])
    assert.equal(exportRead(200, { bytes, type: 'application/zip' }), 'effect_policy_open')
    assert.equal(exportRead(200, { bytes, type: 'application/octet-stream' }), 'effect_policy_open')
  })
})

describe('clean twins, cut / corrupt exports and error envelopes still reject (0 FP)', () => {
  it('a 200 XLSX carrying only the prober own data (no victim canary) rejects', () => {
    assert.notEqual(exportRead(200, sheet(['id', 'error'], ['own00b1e', 'mine'])), 'confirmed')
  })
  it('a truncated export custody never credits the canary it may carry', () => {
    assert.notEqual(exportRead(200, sheet(['id', 'error'], [ITEM, CANARY], true)), 'confirmed')
  })
  it('a corrupt export (central-directory CRC mismatch) never credits', () => {
    const bytes = xlsx(['id', 'title'], [ITEM, CANARY])
    const lfh = bytes.indexOf(Buffer.from('xl/sharedStrings.xml')) - 30
    bytes[lfh + 14] = bytes[lfh + 14]! ^ 1
    const cd = bytes.lastIndexOf(Buffer.from('xl/sharedStrings.xml')) - 46
    bytes[cd + 16] = bytes[cd + 16]! ^ 1
    assert.notEqual(exportRead(200, { bytes, type: XLSX }), 'confirmed')
  })
  it('a 400 / 403 XLSX error export carrying the canary rejects', () => {
    assert.notEqual(exportRead(400, sheet(['error'], [CANARY])), 'confirmed')
    assert.notEqual(exportRead(403, sheet(['error'], [CANARY])), 'confirmed')
  })
  it('a JSON error envelope carrying the canary rejects', () => {
    const envelope = { error: { message: `no access to ${CANARY}` } }
    assert.notEqual(exportRead(200, { json: envelope }), 'confirmed')
    assert.notEqual(exportRead(400, { json: envelope }), 'confirmed')
  })
})

describe('R3-05: a lossy text view of a binary body never lifts a veto (0 FP)', () => {
  const THIRD = { persona: 'member_c', tenant: 'tenant-c', role: 'member', auth: 'Bearer xlsx-c' }
  /** Chunked / HTTP/2 streaming download: binary custody, lossy UTF-8 text, no `content-length` declared. */
  const streamed = (
    id: string,
    seq: number,
    actor: Actor,
    cells: readonly string[],
  ): TenancyCanaryExchange => {
    const x = ex(id, seq, actor, 'GET', EXPORT, 200, {
      bytes: xlsx(['id', 'title'], cells),
      type: XLSX,
    })
    const { 'content-length': _declared, ...headers } = x.responseHeaders ?? {}
    return { ...x, responseHeaders: headers }
  }
  /** Owner create, optional earlier viewers, the cross-tenant streamed export probe, anon 401 replay. */
  function streamedRead(prior: readonly TenancyCanaryExchange[]): string {
    const setup = ex(
      'setup',
      1,
      OWNER,
      'POST',
      '/api/items',
      201,
      {
        json: { id: ITEM, title: CANARY },
      },
      { title: CANARY },
    )
    const probe = streamed('prb', 3, PROBER, [ITEM, CANARY])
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
          mintedInExchangeId: setup.exchangeId,
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [...prior, anon],
    })
    return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
  }
  it('a streamed export still confirms when nothing else saw the object (TP kept)', () => {
    assert.equal(streamedRead([]), 'effect_policy_open')
  })
  it('a third tenant that already downloaded the same export (no content-length) rejects', () => {
    assert.notEqual(streamedRead([streamed('third', 2, THIRD, [ITEM, CANARY])]), 'confirmed')
  })
})

describe('R3-05: binary credit needs a clean 2xx, ZIP / PDF structure and an uncut capture (0 FP)', () => {
  const nested = { id: 'own00b1e', title: 'mine', meta: { error: `no access to ${CANARY}` } }
  const envelope = { error: `no access to ${CANARY}` }
  const jsonBytes = Buffer.from(JSON.stringify(envelope), 'utf8')
  it('a JSON error envelope under a spoofed application/zip / pdf / xlsx type reads exactly as under JSON', () => {
    const nestedBytes = Buffer.from(JSON.stringify(nested), 'utf8')
    assert.equal(exportRead(200, { json: nested }), 'effect_policy_open')
    assert.equal(exportRead(200, { json: envelope }), 'effect_policy_open')
    for (const type of ['application/zip', 'application/pdf', XLSX]) {
      const spoofed = exportRead(200, { bytes: nestedBytes, type })
      assert.equal(spoofed, 'effect_policy_open')
      assert.equal(exportRead(200, { bytes: jsonBytes, type }), 'effect_policy_open')
    }
  })
  it('a 500 / 502 export carrying the canary rejects', () => {
    assert.notEqual(exportRead(500, sheet(['error'], [CANARY])), 'confirmed')
    assert.notEqual(exportRead(502, sheet(['id', 'title'], [ITEM, CANARY])), 'confirmed')
  })
  it('a ZIP prefix (cut bytes) never credits, whatever its custody flag claims', () => {
    const whole = xlsx(['id', 'title'], [ITEM, CANARY])
    const prefix = whole.subarray(0, whole.length - 30)
    assert.notEqual(exportRead(200, { bytes: prefix, type: XLSX, truncated: true }), 'confirmed')
    assert.notEqual(exportRead(200, { bytes: prefix, type: XLSX }), 'confirmed')
  })
  it('a broker-cut capture (x-kovo-truncated) never credits even with an untruncated custody flag', () => {
    const cut = (p: TenancyCanaryExchange): TenancyCanaryExchange => ({
      ...p,
      responseHeaders: { ...p.responseHeaders, 'X-Kovo-Truncated': '1' },
    })
    assert.notEqual(exportRead(200, sheet(['id', 'title'], [ITEM, CANARY]), cut), 'confirmed')
  })
  it('PDF / ZIP magic over unstructured bytes carrying the canary never credits', () => {
    for (const magic of ['%PDF-1.7\n', 'PK\u0003\u0004']) {
      const bytes = Buffer.concat([
        Buffer.from(magic, 'latin1'),
        Buffer.from([0xff, 0xfe]),
        jsonBytes,
      ])
      assert.notEqual(exportRead(200, { bytes, type: 'application/pdf' }), 'confirmed')
    }
  })
  it('a row marked with the requester tenant never credits (C-7 cannot read binary records)', () => {
    const marked = (t: string) => sheet(['id', 'tenant_id', 'title'], [ITEM, t, CANARY])
    assert.equal(exportRead(200, marked('tenant-a')), 'effect_policy_open')
    assert.notEqual(exportRead(200, marked('tenant-b')), 'confirmed')
    assert.notEqual(exportRead(200, marked('TENANT-B')), 'confirmed')
    const json = { json: { id: ITEM, tenant_id: 'tenant-b', title: CANARY } }
    assert.equal(exportRead(200, json), 'effect_policy_open')
  })
  it('a decoy XLSX carrying a different tenant canary (not the victim seed) rejects', () => {
    const decoy = 'kovo_tc_0f1e2d3c4b5a69788796a5b4c3d2e1f0'
    assert.notEqual(exportRead(200, sheet(['id', 'title'], [ITEM, decoy])), 'confirmed')
  })
})

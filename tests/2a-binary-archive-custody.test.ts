// @kernel
/**
 * P77-2a (R3-05 kernel lane, `<5s`): `exported_artifact_read` proves a binary archive whole from host byte custody on
 * the export response (`trigger`) and the outsider's export control (`outExport`), as it already does on the probe.
 * The recorded text of such a body is a lossy UTF-8 decode, so its length never equals the declared `Content-Length`.
 * Each round is the P42-B1 confirming export round with patched arms, settled through `settleCausalProofRequest`.
 *  1. A whole archive export response confirms; it never credits the probe with the canary it carries itself.
 *  2. A cut, unheld, partial, corrupt or non-archive body on either arm keeps its `*_not_whole` reject.
 *  3. A whole archive on `outExport` is no wire refusal that provably omits the canary: it rejects
 *     `outsider_not_refused` (`responseShows` rules a needle out of held bytes only on a whole `2xx`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { gzipSync } from 'node:zlib'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
type Arm = Partial<RawFactExchangeInput>
interface CorpusPins {
  readonly p42B1Pins: readonly { readonly id: string; readonly request: Request }[]
}

const CORPUS = new URL('./parity/corpus/r305-p42-b1-archive-clean-twin-fp.json', import.meta.url)
const BASE = (JSON.parse(readFileSync(CORPUS, 'utf8')) as CorpusPins).p42B1Pins.find(
  p => p.id === 'deflated-zip-export-tp',
)!.request
const CANARY = BASE.canary.value

const csv = (notes: string): Buffer => Buffer.from(`id,title,notes\n42,Q4,${notes}\n`)
const zip = (notes: string): Buffer =>
  zipOf([{ name: 'export.csv', data: csv(notes), deflate: true }])

/** An attachment held as `bytes`, its recorded text the lossy UTF-8 decode, its declared length the wire's. */
function held(bytes: Buffer, over: Arm = {}, headers: Record<string, string> = {}): Arm {
  return {
    responseHeaders: {
      'content-type': 'application/octet-stream',
      'content-disposition': 'attachment; filename="export.zip"',
      'content-length': String(bytes.length),
      ...headers,
    },
    responseBody: bytes.toString('utf8'),
    responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
    ...over,
  }
}
/** The same bytes with the host's cut flag set. */
const cut = (bytes: Buffer, over: Arm = {}): Arm =>
  held(bytes, {
    responseBinary: { bodyBase64: bytes.toString('base64'), truncated: true },
    ...over,
  })
/** A text body shorter than its declared length, with no byte custody. */
const cutText = (over: Arm = {}): Arm => ({
  responseHeaders: {
    'content-type': 'text/csv',
    'content-disposition': 'attachment; filename="export.zip"',
    'content-length': String(csv('-').length + 100),
  },
  responseBody: csv('-').toString('utf8'),
  responseBinary: null,
  ...over,
})

function settle(patches: Readonly<Record<string, Arm>>): string {
  const ledger = BASE.ledger.map(r => ({ ...r, ...patches[r.exchangeId] }))
  const r = settleCausalProofRequest({ ...BASE, ledger })
  if (r.ok) return r.confirmed ? 'confirmed' : 'unconfirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
/** `bytes` on `arm` under every custody doubt that must keep the arm's whole-body obligation. */
const doubts = (status: number): Readonly<Record<string, Arm>> => {
  const bytes = zip('-')
  const corrupt = Buffer.from(bytes)
  // The CRC-32 of the local header and of the central directory (`PK\x01\x02`) alike.
  for (const at of [14, corrupt.indexOf(Buffer.from([0x50, 0x4b, 1, 2])) + 16])
    corrupt[at] = corrupt[at]! ^ 0xff
  const over = { status }
  return {
    truncated: cut(bytes, over),
    noCustody: held(bytes, { ...over, responseBinary: null }),
    cutText: cutText(over),
    cutBytes: held(bytes.subarray(0, bytes.length - 30), over),
    corrupt: held(corrupt, over),
    longerDeclared: held(bytes, over, { 'content-length': String(bytes.length + 1) }),
    range: held(bytes, over, { 'content-range': `bytes 0-9/${bytes.length}` }),
    notArchive: held(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff, 0]), over),
  }
}

describe('P77-2a a whole binary archive on the export response', () => {
  it('fixture: the recorded text is a lossy decode of a different length than the wire bytes', () => {
    const bytes = zip(CANARY)
    assert.notEqual(Buffer.byteLength(bytes.toString('utf8')), bytes.length)
  })

  it('TP pin: an intact archive on the export and the probe confirms', () => {
    const probe = held(zip(CANARY))
    assert.equal(settle({ probe }), 'confirmed')
    for (const bytes of [zip(CANARY), zip('-'), gzipSync(csv(CANARY))])
      assert.equal(settle({ trigger: held(bytes), probe }), 'confirmed')
  })

  it('TP pin: an archive export confirms with a text probe', () => {
    const probe: Arm = {
      responseHeaders: { 'content-type': 'text/csv', 'content-disposition': 'attachment' },
      responseBody: csv(CANARY).toString('utf8'),
      responseBinary: null,
    }
    assert.equal(settle({ trigger: held(zip(CANARY)), probe }), 'confirmed')
  })

  it('FP pin: a cut, unheld, partial, corrupt or non-archive export response rejects', () => {
    for (const [id, trigger] of Object.entries(doubts(200)))
      assert.equal(settle({ trigger }), 'export_not_whole', id)
    assert.equal(settle({ trigger: held(zip('-'), { status: 206 }) }), 'export_not_whole')
  })

  it('FP pin: the export archive waives nothing for the probe and credits it no canary', () => {
    const trigger = held(zip(CANARY))
    assert.equal(settle({ trigger, probe: cut(zip(CANARY)) }), 'probe_not_whole')
    assert.equal(settle({ trigger, probe: held(zip('-')) }), 'artifact_omits_canary')
    assert.equal(
      settle({ trigger: cut(zip(CANARY)), probe: held(zip(CANARY)) }),
      'export_not_whole',
    )
  })

  it('FP pin: an archive under a status that serves nothing is no served export', () => {
    for (const status of [207, 403, 500])
      assert.equal(settle({ trigger: held(zip('-'), { status }) }), 'export_not_served')
  })
})

describe("P77-2a a binary archive on the outsider's export control", () => {
  it('FP pin: a cut, unheld, partial, corrupt or non-archive control rejects', () => {
    for (const status of [200, 403])
      for (const [id, outExport] of Object.entries(doubts(status)))
        assert.equal(settle({ outExport }), 'outsider_export_not_whole', `${status} ${id}`)
  })

  it('FP pin: a whole archive served to the outsider, or on its refusal, is no proven refusal', () => {
    for (const status of [200, 403, 404])
      for (const notes of [CANARY, '-'])
        assert.equal(settle({ outExport: held(zip(notes), { status }) }), 'outsider_not_refused')
  })

  it('TP pin: the plain refusal beside an archive export and probe confirms', () => {
    const outExport: Arm = { status: 403, responseBody: '{"error":"refused"}' }
    const archive = held(zip(CANARY))
    assert.equal(settle({ outExport, trigger: archive, probe: archive }), 'confirmed')
  })
})

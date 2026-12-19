/**
 * W0-A lossless `WireBodyCustody` (`text | bytes | withheld | absent`) and KIS binary custody sanitization.
 *
 * - Seal FP bypass pin: a COMPLETE non-UTF-8 body whose recorded text is the broker's lossy U+FFFD decode (no
 *   `Content-Length`) must never read as a complete raw-wire body; text the held bytes re-encode exactly still does.
 * - `withheld` (a cut prefix) frames its text as a capture cut; malformed custody is rejected by the seal.
 * - KIS: clean bytes (archives included) stay byte-identical; a secret in the raw bytes OR inside a deflated archive
 *   member withholds the bytes instead of rewriting them (no CRC corruption, no leaked member secret).
 */
import assert from 'node:assert/strict'
import { deflateRawSync } from 'node:zlib'
import { describe, it } from 'node:test'
import {
  sealLiveEvidenceView,
  witnessedBodyCustody,
} from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import {
  custodyTextRead,
  decodeWireBodyCustody,
} from '../src/server/kernel/evidence-view/wire-body-custody.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { crc32 } from '../src/server/kernel/support/zip-directory.ts'
import {
  sealWitnessedWireExchange,
  witnessedExchangeError,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { sanitizeKisBinaryCustody } from '../src/server/verify/replay/kis-binary-custody.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const epoch = { id: 'round-w0a' }
/** Non-UTF-8 octets around an ASCII run: the broker's WHATWG decode turns each ill-formed octet into U+FFFD. */
const RAW = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a, 0x6f, 0x6b, 0xff])
const LOSSY_TEXT = RAW.toString('utf8')

const witnessed = (id: string, seq: number, over: Partial<WitnessedWireExchange>) =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/files/report',
    status: 200,
    principal: 'alice',
    requestHeaders: { accept: '*/*' },
    responseHeaders: { 'content-type': 'application/octet-stream' },
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 1,
    ...over,
  })

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const ref = view.ref(id)
  if ('kind' in ref) throw new Error(`no ref for ${id}: ${ref.suffix}`)
  return ref
}

const viewOf = (...exchanges: WitnessedWireExchange[]): EvidenceView =>
  sealLiveEvidenceView({ kind: 'witnessed_exchanges', epoch, custody: 'live_custody', exchanges })

describe('WireBodyCustody seal (seal.ts witnessed adapter)', () => {
  it('FP bypass pin: complete bytes + lossy decoded text never read as a complete raw-wire body', () => {
    assert.notEqual(Buffer.byteLength(LOSSY_TEXT), RAW.length)
    const ex = witnessed('bin-lossy', 1, {
      responseBody: LOSSY_TEXT,
      responseBodyBase64: RAW.toString('base64'),
      responseBodyTruncated: false,
    })
    assert.equal(witnessedExchangeError(ex, 'exchange'), null)
    assert.equal(witnessedBodyCustody(ex)?.kind, 'bytes')
    const view = viewOf(ex)
    const ref = refOf(view, 'bin-lossy')
    assert.deepEqual(view.envelope(ref), { kind: 'pre_parsed_lossy' })
    assert.deepEqual(view.rawBodyText(ref, 'response'), {
      kind: 'unobserved',
      suffix: 'pre_parsed_lossy',
    })
  })

  it('text that re-encodes to exactly the held bytes stays the complete wire body', () => {
    const text = '{"ok":true}'
    const view = viewOf(
      witnessed('bin-exact', 1, {
        responseBody: text,
        responseBodyBase64: Buffer.from(text).toString('base64'),
        responseBodyTruncated: false,
      }),
    )
    const ref = refOf(view, 'bin-exact')
    assert.deepEqual(view.envelope(ref), { kind: 'complete', wireBytes: Buffer.byteLength(text) })
  })

  it('withheld custody (cut prefix) frames its text as a capture cut; bytes-only stays lossy', () => {
    const view = viewOf(
      witnessed('cut', 1, {
        responseBody: 'partial',
        responseBodyBase64: Buffer.from('partial').toString('base64'),
        responseBodyTruncated: true,
      }),
      witnessed('withheld', 2, {
        responseBody: null,
        responseBodyBase64: '',
        responseBodyTruncated: true,
      }),
    )
    assert.deepEqual(view.envelope(refOf(view, 'cut')), {
      kind: 'truncated',
      cause: 'capture_flagged',
    })
    assert.deepEqual(view.envelope(refOf(view, 'withheld')), { kind: 'pre_parsed_lossy' })
  })

  it('rejects malformed custody (non-canonical base64, missing or non-boolean cut flag)', () => {
    for (const bad of [
      { responseBodyBase64: 'e30', responseBodyTruncated: false },
      { responseBodyBase64: 'e30=' },
      { responseBodyTruncated: false },
      { responseBodyBase64: 'e30=', responseBodyTruncated: 'no' as unknown as boolean },
    ]) {
      const ex = witnessed('bad', 1, { responseBody: '{}', ...bad })
      assert.equal(witnessedExchangeError(ex, 'exchange'), 'exchange_invalid_binary_custody')
      assert.equal(witnessedBodyCustody(ex), null)
    }
  })

  it('decodes every custody kind and serves text only when it is the wire body', () => {
    assert.deepEqual(decodeWireBodyCustody(undefined, undefined, undefined), { kind: 'absent' })
    assert.deepEqual(custodyTextRead({ kind: 'absent' }), { kind: 'absent' })
    assert.deepEqual(custodyTextRead({ kind: 'text', text: 'a' }), {
      kind: 'text',
      text: 'a',
      cut: false,
    })
    assert.deepEqual(
      custodyTextRead({ kind: 'bytes', base64: RAW.toString('base64'), text: null }),
      { kind: 'lossy' },
    )
    assert.deepEqual(custodyTextRead({ kind: 'withheld', text: null }), { kind: 'lossy' })
  })
})

/** Minimal single-disk ZIP (stored or deflated members), central directory adjacent to the EOCD. */
function zipOf(members: readonly { name: string; data: Buffer; deflate: boolean }[]): Buffer {
  const locals: Buffer[] = []
  const central: Buffer[] = []
  let offset = 0
  for (const m of members) {
    const name = Buffer.from(m.name)
    const body = m.deflate ? deflateRawSync(m.data) : m.data
    const crc = crc32(m.data)
    const lfh = Buffer.alloc(30)
    lfh.writeUInt32LE(0x04034b50, 0)
    lfh.writeUInt16LE(20, 4)
    lfh.writeUInt16LE(m.deflate ? 8 : 0, 8)
    lfh.writeUInt32LE(crc, 14)
    lfh.writeUInt32LE(body.length, 18)
    lfh.writeUInt32LE(m.data.length, 22)
    lfh.writeUInt16LE(name.length, 26)
    const cd = Buffer.alloc(46)
    cd.writeUInt32LE(0x02014b50, 0)
    cd.writeUInt16LE(20, 4)
    cd.writeUInt16LE(20, 6)
    cd.writeUInt16LE(m.deflate ? 8 : 0, 10)
    cd.writeUInt32LE(crc, 16)
    cd.writeUInt32LE(body.length, 20)
    cd.writeUInt32LE(m.data.length, 24)
    cd.writeUInt16LE(name.length, 28)
    cd.writeUInt32LE(offset, 42)
    locals.push(lfh, name, body)
    central.push(cd, name)
    offset += lfh.length + name.length + body.length
  }
  const cd = Buffer.concat(central)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(members.length, 8)
  eocd.writeUInt16LE(members.length, 10)
  eocd.writeUInt32LE(cd.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, cd, eocd])
}

const SECRET_ROW = Buffer.from('{"password":"hunter2hunter2"}\n')
const CLEAN_ROW = Buffer.from('id,name\n1,widget\n'.repeat(8))
const WITHHELD = { responseBodyBase64: '', responseBodyTruncated: true }

describe('KIS binary custody sanitization (kis-binary-custody.ts)', () => {
  it('keeps clean bytes and clean archives byte-identical (CRCs intact)', () => {
    const clean = zipOf([
      { name: 'a.csv', data: CLEAN_ROW, deflate: true },
      { name: 'b.csv', data: CLEAN_ROW, deflate: false },
    ])
    for (const [bytes, cut] of [
      [RAW, false],
      [clean, false],
      [clean, true],
    ] as const) {
      const b64 = bytes.toString('base64')
      assert.deepEqual(sanitizeKisBinaryCustody(b64, cut, []), {
        responseBodyBase64: b64,
        responseBodyTruncated: cut,
      })
    }
  })

  it('withholds a secret hidden inside a deflated archive member (invisible in the raw bytes)', () => {
    const zip = zipOf([{ name: 'export.json', data: SECRET_ROW, deflate: true }])
    assert.equal(zip.includes('hunter2hunter2'), false)
    assert.deepEqual(sanitizeKisBinaryCustody(zip.toString('base64'), false, []), WITHHELD)
  })

  it('withholds a secret in the raw bytes or a stored member instead of rewriting them', () => {
    const stored = zipOf([{ name: 'export.json', data: SECRET_ROW, deflate: false }])
    const raw = Buffer.concat([RAW, SECRET_ROW])
    for (const bytes of [stored, raw])
      assert.deepEqual(sanitizeKisBinaryCustody(bytes.toString('base64'), false, []), WITHHELD)
  })

  it('withholds custody missing its boolean cut flag, and is idempotent on withheld custody', () => {
    assert.deepEqual(sanitizeKisBinaryCustody(RAW.toString('base64'), undefined, []), WITHHELD)
    assert.deepEqual(sanitizeKisBinaryCustody('', true, []), WITHHELD)
  })

  it('a withheld KIS exchange re-seals as cut custody (never a complete body)', () => {
    const ex = witnessed('kis-withheld', 1, { responseBody: null, ...WITHHELD })
    assert.equal(witnessedExchangeError(ex, 'exchange'), null)
    assert.deepEqual(witnessedBodyCustody(ex), { kind: 'withheld', text: null })
  })
})

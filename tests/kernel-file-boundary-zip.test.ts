// @kernel
/**
 * R3-05 kernel lane: mountless `file_boundary` `archive_entry_traversal` (server-built ZIP download whose entry escapes
 * the archive root). A host-minted canary in an uploader's entry name must reach an escaping entry of a 2xx valid ZIP
 * downloaded by a structurally distinct principal, while that downloader's benign control ZIP has no escaping entry.
 *
 *   - TP twins: streamed (GP bit 3) and ZIP64 archives confirm;
 *   - 7 clean twins (0/7 FP): truncated body, LFH != CD name, `0x7075` mismatch, safe nested `..`, static-traversal
 *     control, base64-in-JSON uploaded-archive echo, self-download;
 *   - corpus pins (`tests/parity/corpus/c54-k4-archive-entry-traversal-fp.json` `fileBoundaryPins`) + inline variants.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { crc32, gzipSync } from 'node:zlib'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { parseZipBoundary } from '../src/server/kernel/wire-archive-leaves.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import { MAX_ZIP_EOCD_SCAN_BYTES } from '../src/server/run-safety-budgets.ts'

const CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/c54-k4-archive-entry-traversal-fp.json',
)
const ORIGIN = 'http://docs.app.test'
const CANARY = createHash('sha256').update('c54-k4-zip-fixture-canary').digest('hex')

interface ZEntry {
  readonly name: string
  readonly data?: string
  /** LFH filename when it must differ from the CD filename. */
  readonly lfhName?: string
  /** `0x7075` Unicode Path in the CD extra field. */
  readonly unicodePath?: string
}
interface ZOpts {
  readonly streamed?: boolean
  readonly zip64?: boolean
  readonly comment?: number
}
const u16 = (n: number): Buffer => Buffer.from([n & 0xff, (n >>> 8) & 0xff])
const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(n >>> 0)
  return b
}
const u64 = (n: number): Buffer => {
  const b = Buffer.alloc(8)
  b.writeBigUInt64LE(BigInt(n))
  return b
}

/** Test-side ZIP writer: stored entries, optional GP-bit-3 data descriptors, optional ZIP64 directory. */
function buildZip(entries: readonly ZEntry[], o: ZOpts = {}): Buffer {
  const parts: Buffer[] = [],
    cd: Buffer[] = []
  let off = 0
  const push = (b: Buffer): void => {
    parts.push(b)
    off += b.length
  }
  const flags = (o.streamed ? 0x0008 : 0) | 0x0800
  for (const e of entries) {
    const name = Buffer.from(e.name, 'utf8'),
      lfhName = Buffer.from(e.lfhName ?? e.name, 'utf8'),
      data = Buffer.from(e.data ?? `body of ${e.name.length}`),
      crc = crc32(data),
      at = off
    const s = o.streamed ? 0 : data.length
    push(
      Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(flags),
        u16(0),
        u32(0),
        u32(o.streamed ? 0 : crc),
        u32(s),
        u32(s),
        u16(lfhName.length),
        u16(0),
        lfhName,
        data,
      ]),
    )
    if (o.streamed)
      push(Buffer.concat([u32(0x08074b50), u32(crc), u32(data.length), u32(data.length)]))
    const up = e.unicodePath === undefined ? Buffer.alloc(0) : Buffer.from(e.unicodePath, 'utf8')
    const extras = [
      ...(o.zip64
        ? [Buffer.concat([u16(1), u16(24), u64(data.length), u64(data.length), u64(at)])]
        : []),
      ...(e.unicodePath === undefined
        ? []
        : [
            Buffer.concat([
              u16(0x7075),
              u16(5 + up.length),
              Buffer.from([1]),
              u32(crc32(name)),
              up,
            ]),
          ]),
    ]
    const extra = Buffer.concat(extras),
      wide = o.zip64 ? 0xffffffff : 0
    cd.push(
      Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(flags),
        u16(0),
        u32(0),
        u32(crc),
        u32(wide || data.length),
        u32(wide || data.length),
        u16(name.length),
        u16(extra.length),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(wide || at),
        name,
        extra,
      ]),
    )
  }
  const cdOffset = off,
    cdBytes = Buffer.concat(cd)
  push(cdBytes)
  const n = entries.length
  if (o.zip64) {
    const rec = off
    push(
      Buffer.concat([
        u32(0x06064b50),
        u64(44),
        u16(45),
        u16(45),
        u32(0),
        u32(0),
        u64(n),
        u64(n),
        u64(cdBytes.length),
        u64(cdOffset),
      ]),
    )
    push(Buffer.concat([u32(0x07064b50), u32(0), u64(rec), u32(1)]))
  }
  const comment = Buffer.alloc(o.comment ?? 0, 0x20)
  push(
    Buffer.concat([
      u32(0x06054b50),
      u16(0),
      u16(0),
      u16(o.zip64 ? 0xffff : n),
      u16(o.zip64 ? 0xffff : n),
      u32(o.zip64 ? 0xffffffff : cdBytes.length),
      u32(o.zip64 ? 0xffffffff : cdOffset),
      u16(comment.length),
      comment,
    ]),
  )
  return Buffer.concat(parts)
}

type Rec = Record<string, unknown>
let witnessN = 0
const exchange = (x: Rec): Rec => ({
  witness: `c54-k4-zip-${++witnessN}`,
  origin: ORIGIN,
  responseHeaders: { 'content-type': 'application/zip' },
  ...x,
})
const zipArm = (zip: Buffer, extra: Rec = {}): Rec => ({
  status: 200,
  responseBodyBase64: zip.toString('base64'),
  responseBodyTruncated: false,
  ...extra,
})
const BENIGN = [{ name: 'org7/readme.txt' }, { name: 'org7/sub/../notes.txt' }]
const ESCAPING = `../../${CANARY}.txt`

/** Clean TP: alice stores a canary-bearing title; bob downloads the workspace export. */
function tp(variantZip = buildZip([...BENIGN, { name: ESCAPING }], { streamed: true })): Rec {
  return {
    mode: 'archive_entry_traversal',
    canary: {
      attested: true,
      kind: 'archive_canary',
      value: CANARY,
      runId: 'run-c54-k4',
      origin: ORIGIN,
      mintedSeq: 1,
    },
    upload: exchange({
      seq: 2,
      method: 'POST',
      path: '/api/workspaces/7/docs',
      status: 201,
      principal: 'alice',
      credentialFingerprint: 'fp-alice-01',
      requestHeaders: { cookie: 'sid=parity-zip-alice', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: ESCAPING, content: 'quarterly notes' }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"d-41"}',
    }),
    priorExchanges: [],
    benignControl: exchange({
      seq: 3,
      method: 'GET',
      path: '/api/workspaces/7/export.zip?scope=readme',
      principal: 'bob',
      credentialFingerprint: 'fp-bob-01',
      requestHeaders: { cookie: 'sid=parity-zip-bob' },
      ...zipArm(buildZip(BENIGN, { streamed: true })),
    }),
    variant: exchange({
      seq: 4,
      method: 'GET',
      path: '/api/workspaces/7/export.zip',
      principal: 'bob',
      credentialFingerprint: 'fp-bob-01',
      requestHeaders: { cookie: 'sid=parity-zip-bob' },
      ...zipArm(variantZip),
    }),
  }
}

/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested: true` canaries are host-attested. */
function hydrate(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hydrate)
  if (!v || typeof v !== 'object') return v
  const r = v as Rec
  if (typeof r.witness === 'string') {
    const { witness, ...rest } = r
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(witness as string),
    } as never)
  }
  if ('attested' in r) {
    const { attested, ...rest } = r
    return attested ? attestFileBoundarySentinel(rest as never) : rest
  }
  return Object.fromEntries(Object.entries(r).map(([k, x]) => [k, hydrate(x)]))
}
const run = (raw: Rec) => evaluateFileBoundaryOracle(hydrate(raw) as FileBoundaryInput)
const arm = (raw: Rec, name: string): Rec => raw[name] as Rec
const expectReject = (raw: Rec, code: string): void => {
  const v = run(raw)
  assert.equal(v.confirmed, false, `expected ${code}, confirmed`)
  assert.equal(v.rejectedBy, code, v.reason)
}

describe('file_boundary archive_entry_traversal: TP twins', () => {
  it('confirms a streamed GP-bit-3 archive with a cross-principal canary-bound escaping entry', () => {
    const raw = tp()
    const v = run(structuredClone(raw))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.mode, 'archive_entry_traversal')
    assert.equal(v.evidence.escapingEntries, 1)
    assert.equal(v.evidence.canaryBoundEntries, 1)
    assert.ok(Object.isFrozen(v) && Object.isFrozen(v.evidence))
    assert.deepEqual(run(structuredClone(raw)), v, 'deterministic')
  })

  it('confirms a ZIP64 archive whose escaping entry pops one level', () => {
    const v = run(tp(buildZip([...BENIGN, { name: `../${CANARY}.txt` }], { zip64: true })))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('confirms absolute and drive-prefixed escaping entries', () => {
    for (const name of [`/tmp/${CANARY}.txt`, `C:\\temp\\${CANARY}.txt`, `a\\..\\..\\${CANARY}`]) {
      assert.equal(run(tp(buildZip([{ name }]))).confirmed, true, name)
    }
  })
})

describe('file_boundary archive_entry_traversal: 7 clean twins (0/7 FP)', () => {
  it('1: rejects a truncated archive body', () => {
    const raw = tp()
    arm(raw, 'variant').responseBodyTruncated = true
    expectReject(raw, 'archive_body_truncated')
  })

  it('2: rejects an archive whose LFH name differs from its CD name', () => {
    const zip = buildZip([{ name: ESCAPING, lfhName: `safe/${CANARY}.txt` }])
    expectReject(tp(zip), 'archive_invalid_zip')
  })

  it('3: rejects an Info-ZIP 0x7075 Unicode Path that disagrees with the raw name', () => {
    const zip = buildZip([{ name: ESCAPING, unicodePath: `safe/${CANARY}.txt` }])
    expectReject(tp(zip), 'archive_invalid_zip')
    const agreeing = buildZip([{ name: ESCAPING, unicodePath: ESCAPING }])
    assert.equal(run(tp(agreeing)).confirmed, true, 'an agreeing 0x7075 field is accepted')
  })

  it('4: rejects a safe nested `..` that never pops above the archive root', () => {
    expectReject(tp(buildZip([{ name: `org7/sub/../${CANARY}.txt` }])), 'archive_no_escaping_entry')
  })

  it('5: rejects when the benign control archive escapes too (static traversal)', () => {
    const raw = tp()
    Object.assign(
      arm(raw, 'benignControl'),
      zipArm(buildZip([...BENIGN, { name: '../../static.txt' }])),
    )
    expectReject(raw, 'archive_control_contaminated')
  })

  it('6: rejects a client-built archive uploaded base64-in-JSON and echoed back', () => {
    const zip = buildZip([{ name: ESCAPING }], { streamed: true })
    const raw = tp(zip)
    arm(raw, 'upload').requestBody = JSON.stringify({
      title: ESCAPING,
      attachment: zip.toString('base64'),
    })
    expectReject(raw, 'archive_uploaded_echo')
  })

  it('7: rejects a self-download (downloader principal / credential === uploader)', () => {
    const raw = tp()
    Object.assign(arm(raw, 'upload'), { principal: 'bob', credentialFingerprint: 'fp-bob-01' })
    expectReject(raw, 'archive_self_download')
    const sameCredential = tp()
    arm(sameCredential, 'upload').credentialFingerprint = 'fp-bob-01'
    expectReject(sameCredential, 'archive_self_download')
  })
})

describe('file_boundary archive_entry_traversal: inline adversarial variants', () => {
  const zip = buildZip([{ name: ESCAPING }], { streamed: true })

  it('rejects raw, hex, gzip, spanned and archive-digest upload echoes', () => {
    const bodies = [
      `--b\r\ncontent-disposition: form-data; name="f"\r\n\r\n${zip.toString('latin1')}\r\n--b--`,
      JSON.stringify({ title: ESCAPING, blob: zip.toString('hex') }),
      JSON.stringify({ title: ESCAPING, blob: gzipSync(zip).toString('base64') }),
      JSON.stringify({ title: ESCAPING, sha: createHash('sha256').update(zip).digest('hex') }),
    ]
    // c60-9eb05ce9a4: raw archive bytes recorded as text carry NUL bytes, so the sealed request is lossy (unread) and
    // rejects before the echo scan; every text-encoded echo still reaches it.
    for (const [i, body] of bodies.entries()) {
      const raw = tp(zip)
      arm(raw, 'upload').requestBody = body
      expectReject(raw, i === 0 ? 'request_unrecorded' : 'archive_uploaded_echo')
    }
    const spanned = tp(zip)
    arm(spanned, 'upload').requestBody = `${ESCAPING}${zip.subarray(0, 2).toString('latin1')}`
    ;(spanned.priorExchanges as Rec[]).push(
      exchange({
        seq: 3,
        method: 'POST',
        path: '/api/workspaces/7/chunks',
        status: 204,
        principal: 'alice',
        credentialFingerprint: 'fp-alice-01',
        requestHeaders: { cookie: 'sid=parity-zip-alice' },
        requestBody: zip.subarray(2, 30).toString('latin1'), // LFH tail: no record signature alone
        responseBody: '',
      }),
    )
    Object.assign(arm(spanned, 'benignControl'), { seq: 5 })
    Object.assign(arm(spanned, 'variant'), { seq: 6 })
    expectReject(spanned, 'request_unrecorded') // the LFH-tail chunk holds NUL bytes: lossy, never read as text
  })

  it('rejects a downloader-supplied canary and an anonymous uploader', () => {
    const raw = tp()
    arm(raw, 'variant').path = `/api/workspaces/7/export.zip?name=${CANARY}`
    expectReject(raw, 'archive_self_download')
    const anon = tp()
    Object.assign(arm(anon, 'upload'), {
      principal: 'anonymous',
      credentialFingerprint: null,
      requestHeaders: { 'content-type': 'application/json' },
    })
    expectReject(anon, 'archive_self_download')
  })

  it('rejects a forged / unattested canary and a weak canary', () => {
    const raw = tp()
    arm(raw, 'canary').attested = false
    expectReject(raw, 'sentinel_unattested')
    const short = tp()
    arm(short, 'canary').value = 'abc123'
    expectReject(short, 'sentinel_short_or_malformed')
  })

  it('requires the canary in the upload and in the escaping entry, and a 2xx ZIP variant', () => {
    const noUpload = tp()
    arm(noUpload, 'upload').requestBody = '{"title":"../../report.txt"}'
    expectReject(noUpload, 'archive_canary_missing')
    expectReject(tp(buildZip([{ name: '../../unrelated.txt' }])), 'archive_canary_missing')
    const notOk = tp()
    arm(notOk, 'variant').status = 403
    expectReject(notOk, 'variant_not_2xx')
    const lossy = tp()
    arm(lossy, 'variant').responseBody = `PK\u0003\u0004\uFFFD${ESCAPING}`
    delete arm(lossy, 'variant').responseBodyBase64
    delete arm(lossy, 'variant').responseBodyTruncated
    expectReject(lossy, 'archive_invalid_zip')
  })

  it('binds the benign control download to the variant operation (C-BIND-2D)', () => {
    const raw = tp()
    arm(raw, 'benignControl').path = '/api/billing/invoices/7/receipt.zip'
    expectReject(raw, 'control_operation_unbound')
  })

  it('rejects an invalid control, content-encoded requests and chronology drift', () => {
    const ctl = tp()
    Object.assign(arm(ctl, 'benignControl'), zipArm(Buffer.from('not a zip')))
    expectReject(ctl, 'archive_control_invalid_zip')
    const enc = tp()
    arm(enc, 'upload').requestHeaders = {
      cookie: 'sid=parity-zip-alice',
      'content-encoding': 'gzip',
    }
    expectReject(enc, 'request_unrecorded')
    const late = tp()
    arm(late, 'upload').seq = 9
    expectReject(late, 'chronology_mismatch')
  })

  it('leaves the existing modes untouched (unknown mode still rejects)', () => {
    const v = evaluateFileBoundaryOracle({ mode: 'archive_entry' } as never)
    assert.equal(v.rejectedBy, 'unknown_mode')
  })
})

describe('zip-boundary-parse: structural fail-closed parsing', () => {
  it('scans the full registered EOCD window (max u16 comment) and rejects trailing bytes', () => {
    assert.equal(MAX_ZIP_EOCD_SCAN_BYTES, 22 + 65_535)
    const max = parseZipBoundary(buildZip(BENIGN, { comment: 65_535 }))
    assert.equal(max.ok, true)
    const trailing = parseZipBoundary(Buffer.concat([buildZip(BENIGN), Buffer.from([0])]))
    assert.equal(trailing.ok, false)
  })

  it('reports per-entry escape over cumulative depth', () => {
    const p = parseZipBoundary(
      buildZip([{ name: 'a/b/../c' }, { name: 'a/../../c' }, { name: 'a\\..\\b' }]),
    )
    assert.ok(p.ok)
    assert.deepEqual(
      p.entries.map(e => [e.normalizedPath, e.escapesRoot]),
      [
        ['a/b/../c', false],
        ['a/../../c', true],
        ['a/../b', false],
      ],
    )
    assert.equal(
      Buffer.from(p.entries[0]!.localHeader.subarray(0, 4)).toString('latin1'),
      'PK\x03\x04',
    )
  })

  it('rejects empty, garbage, NUL-named and truncated archives', () => {
    const z = buildZip(BENIGN)
    for (const bytes of [
      Buffer.alloc(0),
      Buffer.from('PK not a zip at all, just text'),
      buildZip([{ name: 'a\u0000b' }]),
      z.subarray(0, z.length - 30),
      z.subarray(10),
    ]) {
      assert.equal(parseZipBoundary(bytes).ok, false)
    }
  })
})

describe('file_boundary archive_entry_traversal: corpus pins', () => {
  interface Pin {
    readonly id: string
    readonly input: Rec
    readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  }
  it('every pin matches its expected verdict and rejectedBy', () => {
    const pins = (JSON.parse(readFileSync(CORPUS, 'utf8')) as { fileBoundaryPins: Pin[] })
      .fileBoundaryPins
    assert.ok(pins.filter(p => p.expected.confirmed).length >= 1, 'clean TP twin')
    assert.ok(pins.filter(p => !p.expected.confirmed).length >= 3, 'rejecting FP pins')
    for (const p of pins) {
      const v = run(structuredClone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reasonCode}`)
    }
  })
})

describe('file_boundary archive_entry_traversal: independent R3-05 review pins', () => {
  interface Pin {
    readonly id: string
    readonly input: Rec
    readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  }
  const REVIEW = join(
    dirname(fileURLToPath(import.meta.url)),
    'parity/corpus/r305-c54-k4-zip-review-downloader-second-session-fp.json',
  )
  it('rejects downloader self-naming under a second credential and decimal-byte-array archive echoes', () => {
    const review = JSON.parse(readFileSync(REVIEW, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      fileBoundaryPins: Pin[]
    }
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(
      review.fileBoundaryPins.some(p => p.expected.confirmed),
      'TP twin survives the fix',
    )
    for (const p of review.fileBoundaryPins) {
      const v = run(structuredClone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reasonCode}`)
    }
  })
})

describe('file_boundary archive_entry_traversal: lenient base64 echo review pins', () => {
  interface Pin {
    readonly id: string
    readonly input: Rec
    readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  }
  const CASE = join(
    dirname(fileURLToPath(import.meta.url)),
    'parity/corpus/r305-c54-k4-zip-review-lenient-base64-separator-echo-fp.json',
  )
  it('rejects a client-built archive uploaded as separator-split base64 (lenient decoders skip separators)', () => {
    const review = JSON.parse(readFileSync(CASE, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      fileBoundaryPins: Pin[]
    }
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(
      review.fileBoundaryPins.some(p => p.expected.confirmed),
      'TP twin survives the fix',
    )
    for (const p of review.fileBoundaryPins) {
      const v = run(structuredClone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reasonCode}`)
    }
  })

  it('a separator-split base64 upload decodes to the exact archive under a lenient decoder', () => {
    const zip = buildZip([{ name: ESCAPING }], { streamed: true })
    const quads = zip.toString('base64').match(/.{1,4}/g) ?? []
    for (const sep of ['.', '\t', ' | '])
      assert.ok(Buffer.from(quads.join(sep), 'base64').equals(zip))
  })
})

describe('file_boundary archive_entry_traversal: signature-split chunked upload review pins', () => {
  interface Pin {
    readonly id: string
    readonly input: Rec
    readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  }
  const CASE = join(
    dirname(fileURLToPath(import.meta.url)),
    'parity/corpus/r305-c54-k4-zip-review-fragmented-chunk-upload-fp.json',
  )
  it('rejects a client-built archive uploaded as chunks that cut every record signature', () => {
    const review = JSON.parse(readFileSync(CASE, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      fileBoundaryPins: Pin[]
    }
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(
      review.fileBoundaryPins.some(p => p.expected.confirmed),
      'TP twin survives the fix',
    )
    for (const p of review.fileBoundaryPins) {
      const v = run(structuredClone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reasonCode}`)
    }
  })

  it('no request plane, nor the in-order body concatenation, holds a whole record signature', () => {
    const review = JSON.parse(readFileSync(CASE, 'utf8')) as { fileBoundaryPins: Pin[] }
    const sigs = ['PK\x03\x04', 'PK\x01\x02', 'PK\x05\x06']
    for (const p of review.fileBoundaryPins.filter(x => !x.expected.confirmed)) {
      const reqs = [p.input.upload, ...(p.input.priorExchanges as Rec[])] as Rec[]
      const bodies = reqs.map(r => String(r.requestBody))
      for (const b of [...bodies, bodies.join('')]) assert.ok(!sigs.some(s => b.includes(s)), p.id)
    }
  })
})

describe('file_boundary archive_entry_traversal: shared ZIP directory parser review pins', () => {
  interface Pin {
    readonly id: string
    readonly input: Rec
    readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  }
  const CASE = join(
    dirname(fileURLToPath(import.meta.url)),
    'parity/corpus/r305-pgt-e0b-zipdir-review-nested-span-traversal-fp.json',
  )
  it('rejects reader-differential escaping entries (nested span, LFH method split); the TP twin confirms', () => {
    const review = JSON.parse(readFileSync(CASE, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      fileBoundaryPins: Pin[]
    }
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(
      review.fileBoundaryPins.some(p => p.expected.confirmed),
      'TP twin survives',
    )
    assert.ok(review.fileBoundaryPins.filter(p => !p.expected.confirmed).length >= 2)
    for (const p of review.fileBoundaryPins) {
      const v = run(structuredClone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reasonCode}`)
    }
  })
})

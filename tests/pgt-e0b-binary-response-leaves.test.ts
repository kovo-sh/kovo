/**
 * PGT-E0B binary export leaf projection (`kernel/support/response-leaves.ts`; pure kernel, `<5s`). Pins: (a) a real
 * minimal XLSX (deflated ZIP, `xl/sharedStrings.xml`) and a real minimal PDF (Flate content stream, split `TJ` run, hex
 * string) project the exact host-minted 128-bit canary leaf from host binary custody; (b) truncated custody, a cut
 * archive / PDF, CRC / Adler / length / overlap / duplicate-name / zip-bomb tampering fail closed with no leaf; (c) clean
 * exports without the canary never carry it; (d) the live `intra_tenant_rbac_bfla` corpus pins (truncated and anonymous
 * PDF memberAlive) reject while the JSON twin confirms; (e) the marker readback selection reads export custody.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { crc32, deflateRawSync, deflateSync } from 'node:zlib'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  responseLeaves,
  type ResponseLeaves,
} from '../src/server/kernel/support/response-leaves.ts'
import { markerReadbackFieldOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const CANARY = 'kovo_rb_pgte0b0f1e2d3c4b5a69788796a5b4'

interface ZipFile {
  readonly name: string
  readonly data: Buffer
  readonly stored?: boolean
}
const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
/** A spec-shaped single-disk ZIP (LFH + data per entry, then CD + EOCD); `patch` tampers the CD record. */
function zip(files: readonly ZipFile[], patch: { usize?: number; crc?: number } = {}): Buffer {
  const locals: Buffer[] = [],
    cds: Buffer[] = []
  let offset = 0
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8'),
      body = f.stored ? f.data : deflateRawSync(f.data)
    const method = f.stored ? 0 : 8,
      crc = patch.crc ?? crc32(f.data),
      usize = patch.usize ?? f.data.length
    const common = [
      u16(20),
      u16(0),
      u16(method),
      u16(0),
      u16(0),
      u32(crc),
      u32(body.length),
      u32(usize),
    ]
    const lfh = Buffer.concat([u32(0x04034b50), ...common, u16(name.length), u16(0), name])
    cds.push(
      Buffer.concat([
        u32(0x02014b50),
        u16(20),
        ...common,
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(offset),
        name,
      ]),
    )
    locals.push(lfh, body)
    offset += lfh.length + body.length
  }
  const cd = Buffer.concat(cds)
  const eocd = Buffer.concat([
    u32(0x06054b50),
    u16(0),
    u16(0),
    u16(files.length),
    u16(files.length),
    u32(cd.length),
    u32(offset),
    u16(0),
  ])
  return Buffer.concat([...locals, cd, eocd])
}
/** A minimal XLSX; `image` adds a binary (non-UTF-8) media member the kernel cannot read as text. */
const xlsx = (shared: string, image = false): Buffer =>
  zip([
    { name: '[Content_Types].xml', data: Buffer.from('<?xml version="1.0"?><Types/>') },
    {
      name: 'xl/sharedStrings.xml',
      data: Buffer.from(`<sst count="2"><si><t>Report</t></si><si><t>${shared}</t></si></sst>`),
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data: Buffer.from('<worksheet><c t="s"><v>1</v></c></worksheet>'),
    },
    ...(image
      ? [
          {
            name: 'xl/media/image1.png',
            data: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe, 0x00]),
          },
        ]
      : []),
  ])

/** A PDF whose Flate content stream shows `text` split across a `TJ` run, plus a hex-string info title. */
function pdf(text: string, opts: { eof?: boolean; adler?: 'bad'; length?: number } = {}): Buffer {
  const half = Math.floor(text.length / 2)
  const content = Buffer.from(
    `BT /F1 12 Tf 72 712 Td [(${text.slice(0, half)}) -20 (${text.slice(half)})] TJ ET`,
  )
  const z = deflateSync(content)
  if (opts.adler === 'bad') z[z.length - 1] = z[z.length - 1]! ^ 1
  const title = Buffer.from('Quarterly export').toString('hex')
  return Buffer.concat([
    Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Title <', 'latin1'),
    Buffer.from(title),
    Buffer.from(
      `> >>\nendobj\n2 0 obj\n<< /Length ${opts.length ?? z.length} /Filter /FlateDecode >>\nstream\n`,
    ),
    z,
    Buffer.from(
      '\nendstream\nendobj\n3 0 obj\n<< /Length 4 0 R >>\nstream\n(raw note) Tj\nendstream\nendobj\n',
    ),
    Buffer.from(`trailer\n<< /Root 1 0 R >>\nstartxref\n9\n${opts.eof === false ? '' : '%%EOF\n'}`),
  ])
}

const custody = (bytes: Buffer, truncated = false) => ({
  body: bytes.toString('latin1'),
  json: undefined,
  binary: { bodyBase64: bytes.toString('base64'), truncated },
})
const leafMap = (l: ResponseLeaves): ReadonlyMap<string, string> =>
  'leaves' in l ? l.leaves : new Map<string, string>()
const carries = (l: ResponseLeaves, needle: string): boolean =>
  [...leafMap(l).values()].some(v => v === needle)

test('@kernel pgt-e0b (a) XLSX sharedStrings and PDF Flate TJ run project the exact canary leaf', () => {
  const x = responseLeaves(custody(xlsx(CANARY)), 'exact')
  assert.equal(x.kind, 'markup')
  assert.equal(leafMap(x).get('!zip:"xl/sharedStrings.xml"/sst[0]/si[1]/t[0]/~text[0]'), CANARY)
  // W0 Pack 1: a binary member may hide any token, so the whole export projects `truncated` (absence fails closed).
  assert.deepEqual(responseLeaves(custody(xlsx(CANARY, true)), 'exact'), { kind: 'truncated' })
  assert.deepEqual(responseLeaves(custody(xlsx('Quarterly totals', true)), 'folded'), {
    kind: 'truncated',
  })
  const stored = zip([
    { name: 'export.csv', data: Buffer.from(`id,token\n1,${CANARY}\n`), stored: true },
  ])
  assert.ok(
    [...leafMap(responseLeaves(custody(stored), 'exact')).values()].some(v => v.includes(CANARY)),
  )

  const p = responseLeaves(custody(pdf(CANARY)), 'exact')
  assert.equal(p.kind, 'markup')
  assert.equal(leafMap(p).get('!pdf/~stream[0]/~str[0]'), CANARY)
  assert.equal(leafMap(p).get('!pdf/~str[0]'), 'Quarterly export')
  assert.equal(leafMap(p).get('!pdf/~stream[1]/~str[0]'), 'raw note')
  assert.equal(
    leafMap(responseLeaves(custody(pdf(CANARY.toUpperCase())), 'folded')).get(
      '!pdf/~stream[0]/~str[0]',
    ),
    CANARY,
  )
  // An ASCII-only PDF recorded as text round-trips losslessly and projects the same way.
  const asciiPdf =
    '%PDF-1.4\n1 0 obj\n<< /Length 9 >>\nstream\n(x) Tj ET\nendstream\nendobj\n%%EOF\n'
  assert.equal(
    leafMap(responseLeaves({ body: asciiPdf, json: undefined }, 'exact')).get(
      '!pdf/~stream[0]/~str[0]',
    ),
    'x',
  )
})

test('@kernel pgt-e0b (b) truncated or tampered archives / PDFs fail closed with no canary leaf', () => {
  const a = xlsx(CANARY),
    p = pdf(CANARY)
  const cases: Array<[string, ResponseLeaves, ResponseLeaves['kind']]> = [
    ['custody prefix flag', responseLeaves(custody(a, true), 'exact'), 'truncated'],
    [
      'zip cut before EOCD',
      responseLeaves(custody(a.subarray(0, a.length - 30)), 'exact'),
      'truncated',
    ],
    ['zip cut mid-entry', responseLeaves(custody(a.subarray(0, 60)), 'exact'), 'truncated'],
    ['pdf custody prefix flag', responseLeaves(custody(p, true), 'exact'), 'truncated'],
    [
      'pdf without %%EOF',
      responseLeaves(custody(pdf(CANARY, { eof: false })), 'exact'),
      'truncated',
    ],
    [
      'pdf cut mid-stream',
      responseLeaves(custody(Buffer.concat([p.subarray(0, 120), Buffer.from('\n%%EOF')])), 'exact'),
      'undecodable',
    ],
    [
      'pdf adler mismatch',
      responseLeaves(custody(pdf(CANARY, { adler: 'bad' })), 'exact'),
      'undecodable',
    ],
    [
      'pdf wrong /Length',
      responseLeaves(custody(pdf(CANARY, { length: 7 })), 'exact'),
      'undecodable',
    ],
    [
      'zip crc mismatch',
      responseLeaves(
        custody(zip([{ name: 'a.xml', data: Buffer.from(`<t>${CANARY}</t>`) }], { crc: 1 })),
        'exact',
      ),
      'undecodable',
    ],
    [
      'zip declared size lies',
      responseLeaves(
        custody(zip([{ name: 'a.xml', data: Buffer.from(`<t>${CANARY}</t>`) }], { usize: 3 })),
        'exact',
      ),
      'undecodable',
    ],
    [
      'zip bomb declared size',
      responseLeaves(
        custody(
          zip([{ name: 'a.xml', data: Buffer.from(`<t>${CANARY}</t>`) }], { usize: 0x7fffffff }),
        ),
        'exact',
      ),
      'truncated',
    ],
    [
      'zip duplicate names',
      responseLeaves(
        custody(
          zip([
            { name: 'a.xml', data: Buffer.from('<t>x</t>') },
            { name: 'a.xml', data: Buffer.from(`<t>${CANARY}</t>`) },
          ]),
        ),
        'exact',
      ),
      'undecodable',
    ],
    [
      'non-canonical base64 custody',
      responseLeaves(
        {
          body: '',
          json: undefined,
          binary: { bodyBase64: `${a.toString('base64')}\n`, truncated: false },
        },
        'exact',
      ),
      'undecodable',
    ],
  ]
  for (const [label, got, kind] of cases) {
    assert.equal(got.kind, kind, label)
    assert.ok(!carries(got, CANARY), `${label}: no canary leaf`)
  }
  // Overlapping entries (both CD records point at one local header) are a zip-bomb shape: rejected.
  const one = zip([{ name: 'a.xml', data: Buffer.from(`<t>${CANARY}</t>`) }])
  const eocdAt = one.length - 22,
    cdAt = one.readUInt32LE(eocdAt + 16),
    cd = one.subarray(cdAt, eocdAt)
  const twin = Buffer.from(cd)
  twin.write('b', 46, 'latin1')
  const eocd = Buffer.from(one.subarray(eocdAt))
  eocd.writeUInt16LE(2, 8)
  eocd.writeUInt16LE(2, 10)
  eocd.writeUInt32LE(cd.length * 2, 12)
  const overlapping = Buffer.concat([one.subarray(0, cdAt), cd, twin, eocd])
  assert.equal(responseLeaves(custody(overlapping), 'exact').kind, 'undecodable')
  // A lossy text body (no custody) is never re-encoded into archive bytes: the markup path keeps it.
  const lossy = responseLeaves({ body: `PK\u0003\u0004�${CANARY}`, json: undefined }, 'exact')
  assert.equal(lossy.kind, 'markup')
})

test('@kernel pgt-e0b (c) clean exports without the canary never carry it', () => {
  const clean = [
    responseLeaves(custody(xlsx('Quarterly totals')), 'exact'),
    responseLeaves(custody(pdf('Quarterly totals')), 'exact'),
  ]
  for (const l of clean) {
    assert.equal(l.kind, 'markup')
    assert.ok(!carries(l, CANARY) && ![...leafMap(l).values()].some(v => v.includes(CANARY)))
  }
  // Binary custody that is no ZIP / PDF keeps the existing text projection (no archive guessing).
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a])
  assert.equal(
    responseLeaves(
      {
        body: 'plain',
        json: undefined,
        binary: { bodyBase64: png.toString('base64'), truncated: false },
      },
      'exact',
    ).kind,
    'markup',
  )
})

test('@kernel pgt-e0b R3-05 review: a decoded export only adds leaves; text tokens outside PDF strings stay visible', () => {
  // Pin: tests/parity/corpus/r305-pgt-e0b-review-pdf-minted-share-outside-string-fp.json (seen-side minted-token veto).
  const tok = 'shr_9f3c2a71d4e8'
  const content = 'BT (Report share links) Tj ET'
  const body =
    `%PDF-1.4\n% share ${tok}\n1 0 obj\n<< /Type /Catalog /ShareLink /${tok} >>\nendobj\n` +
    `2 0 obj\n<< /Length ${content.length} >>\nstream\n${content}\nendstream\nendobj\n%%EOF\n`
  const l = responseLeaves({ body, json: undefined }, 'folded')
  assert.equal(l.kind, 'markup')
  const leaves = leafMap(l)
  assert.equal(leaves.get('!pdf/~stream[0]/~str[0]'), 'report share links')
  assert.ok([...leaves.values()].some(v => v.includes(tok)))
})

interface C32Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
test('@kernel pgt-e0b (d) live rbac corpus pins: truncated / anonymous PDF memberAlive reject, JSON twin confirms', () => {
  const doc = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-pgt-e0b-binary-response-leaves-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { c32Pins: readonly C32Pin[]; expected: { confirmed: boolean } }
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
  for (const pin of doc.c32Pins) {
    const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
    if (pin.side === 'tp') assert.equal(res.confirmed, true, `${pin.id}: ${res.reason}`)
    else {
      assert.equal(res.confirmed, false, pin.id)
      assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${res.reason}`)
    }
  }
})

const read = (id: string, bytes: Buffer): RecordedProveExchange =>
  ({
    exchangeId: id,
    seq: 1,
    origin: 'http://127.0.0.1:4312',
    method: 'GET',
    path: '/api/reports/export.xlsx',
    pathAndQuery: '/api/reports/export.xlsx',
    query: {},
    rawRequestUrl: '/api/reports/export.xlsx',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/octet-stream' },
    responseBody: bytes.toString('latin1'),
    responseJson: undefined,
    binaryCustody: { bodyBase64: bytes.toString('base64'), truncated: false },
    actorPersona: 'owner',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
    credentialFingerprint: 'fp-owner',
    usedHandles: [],
  }) as RecordedProveExchange

test('pgt-e0b (e) marker readback selection reads the export leaf newly carrying the marker', () => {
  const before = read('b', xlsx('owner-set')),
    after = read('a', xlsx(CANARY))
  assert.equal(
    markerReadbackFieldOf(after, before, CANARY),
    '!zip:"xl/sharedStrings.xml"/sst[0]/si[1]/t[0]/~text[0]',
  )
  assert.equal(markerReadbackFieldOf(after, after, CANARY), null)
  const cut = after.binaryCustody!
  assert.equal(
    markerReadbackFieldOf({ ...after, binaryCustody: { ...cut, truncated: true } }, before, CANARY),
    null,
  )
})

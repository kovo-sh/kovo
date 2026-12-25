// @kernel
/**
 * PGT2-K3 `/ToUnicode` glyph-ID PDF text (`kernel/support/pdf-tounicode.ts` via `responseLeaves`; pure kernel, `<5s`).
 * Pins: (a) a subsetted `Type0` font whose `/ToUnicode` CMap (`bfchar` + offset / array `bfrange`) maps glyph IDs shown
 * by a split `TJ` run (Flate) or 1-byte `Tj` / `'` shows (raw) projects the exact cross-tenant canary leaf, and the
 * host-custody marker readback selects it; (b) truncated custody, a missing `%%EOF`, a corrupt Adler-32 or `/Length`
 * fail closed with no canary; (c) clean twins never carry the canary: glyphs outside show operators, a font name bound
 * to two fonts, an unmapped code, overlapping / `usecmap` CMaps, object streams, a font without `/ToUnicode`;
 * (d) nesting past the markup depth ceiling is `truncated`; (e) ZIP / XLSX binary custody still flows end to end.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { crc32, deflateRawSync, deflateSync } from 'node:zlib'
import {
  responseLeaves,
  type ResponseLeaves,
} from '../src/server/kernel/support/response-leaves.ts'
import { markerReadbackFieldOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const CANARY = 'kovo_tc_7f3a9c21d4e8b06f5a1c2e3d4b5a6978'

/** Glyph IDs: digits via an offset `bfrange`, `a`-`f` via an array `bfrange`, every other char via `bfchar`. */
const DIGITS = 0x10,
  HEXLETTERS = 0x20
const OTHERS = ['k', 'o', 'v', '_', 't', 'x', 'z']
function glyphOf(ch: string): number {
  if (ch >= '0' && ch <= '9') return DIGITS + ch.charCodeAt(0) - 48
  if (ch >= 'a' && ch <= 'f') return HEXLETTERS + ch.charCodeAt(0) - 97
  const k = OTHERS.indexOf(ch)
  assert.ok(k >= 0, `unmapped test glyph ${ch}`)
  return 0x40 + k
}
const hex = (n: number, bytes: number): string => n.toString(16).padStart(bytes * 2, '0')
const u16hex = (ch: string): string => hex(ch.charCodeAt(0), 2)
const glyphHex = (text: string, width = 2): string =>
  [...text].map(ch => hex(glyphOf(ch), width)).join('')

interface CMapOpts {
  readonly width?: number
  readonly overlap?: boolean
  readonly usecmap?: boolean
  readonly dropChar?: string
}
function cmap(o: CMapOpts = {}): string {
  const w = o.width ?? 2
  const chars = OTHERS.filter(ch => ch !== o.dropChar)
  const letters = ['a', 'b', 'c', 'd', 'e', 'f'].map(u16hex).map(h => `<${h}>`)
  return [
    '/CIDInit /ProcSet findresource begin 12 dict begin begincmap',
    '/CMapName /Adobe-Identity-UCS def /CMapType 2 def',
    ...(o.usecmap ? ['/Identity-H usecmap'] : []),
    `1 begincodespacerange <${hex(0, w)}> <${hex(w === 1 ? 0xff : 0xffff, w)}> endcodespacerange`,
    `${chars.length} beginbfchar`,
    ...chars.map(ch => `<${hex(glyphOf(ch), w)}> <${u16hex(ch)}>`),
    'endbfchar',
    `${o.overlap ? 3 : 2} beginbfrange`,
    `<${hex(DIGITS, w)}> <${hex(DIGITS + 9, w)}> <0030>`,
    `<${hex(HEXLETTERS, w)}> <${hex(HEXLETTERS + 5, w)}> [${letters.join(' ')}]`,
    ...(o.overlap ? [`<${hex(DIGITS + 5, w)}> <${hex(DIGITS + 12, w)}> <0041>`] : []),
    'endbfrange endcmap CMapName currentdict /CMap defineresource pop end end',
  ].join('\n')
}

interface Obj {
  readonly dict: string
  readonly stream?: Buffer
  readonly flate?: boolean
}
/** A classic-xref-shaped PDF of numbered objects (1-based), `%%EOF` unless `eof: false`. */
function pdfOf(objs: readonly Obj[], opts: { eof?: boolean; adlerObj?: number } = {}): Buffer {
  const parts: Buffer[] = [Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1')]
  objs.forEach((o, k) => {
    if (o.stream === undefined) {
      parts.push(Buffer.from(`${k + 1} 0 obj\n${o.dict}\nendobj\n`))
      return
    }
    const data = o.flate ? deflateSync(o.stream) : o.stream
    if (opts.adlerObj === k + 1) data[data.length - 1] = data[data.length - 1]! ^ 1
    const filter = o.flate ? ' /Filter /FlateDecode' : ''
    parts.push(
      Buffer.from(`${k + 1} 0 obj\n<< ${o.dict} /Length ${data.length}${filter} >>\nstream\n`),
      data,
      Buffer.from('\nendstream\nendobj\n'),
    )
  })
  parts.push(
    Buffer.from(`trailer\n<< /Root 1 0 R >>\nstartxref\n9\n${opts.eof === false ? '' : '%%EOF\n'}`),
  )
  return Buffer.concat(parts)
}

interface DocOpts {
  readonly content?: string
  readonly cmap?: CMapOpts
  readonly flate?: boolean
  readonly toUnicode?: boolean
  readonly extra?: readonly Obj[]
  readonly eof?: boolean
  readonly adlerObj?: number
}
/** Catalog, page, content stream, `Type0` font `/F1.0` with its `/ToUnicode` CMap (objects 1..6). */
function doc(o: DocOpts = {}): Buffer {
  const half = Math.floor(CANARY.length / 2)
  const content =
    o.content ??
    `BT /F1.0 12 Tf 72 712 Td [<${glyphHex(CANARY.slice(0, half))}> -20 <${glyphHex(CANARY.slice(half))}>] TJ ET`
  const flate = o.flate ?? true
  return pdfOf(
    [
      { dict: '<< /Type /Catalog /Pages 2 0 R >>' },
      { dict: '<< /Type /Pages /Kids [3 0 R] /Count 1 >>' },
      {
        dict: '<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1.0 5 0 R >> >> /Contents 4 0 R >>',
      },
      { dict: '', stream: Buffer.from(content), flate },
      {
        dict:
          '<< /Type /Font /Subtype /Type0 /BaseFont /KOVOAA+DejaVuSans /Encoding /Identity-H' +
          `${o.toUnicode === false ? '' : ' /ToUnicode 6 0 R'} >>`,
      },
      { dict: '', stream: Buffer.from(cmap(o.cmap)), flate },
      ...(o.extra ?? []),
    ],
    {
      ...(o.eof === undefined ? {} : { eof: o.eof }),
      ...(o.adlerObj ? { adlerObj: o.adlerObj } : {}),
    },
  )
}

const custody = (bytes: Buffer, truncated = false) => ({
  body: bytes.toString('latin1'),
  json: undefined,
  binary: { bodyBase64: bytes.toString('base64'), truncated },
})
const leafMap = (l: ResponseLeaves): ReadonlyMap<string, string> =>
  'leaves' in l ? l.leaves : new Map<string, string>()
const carriesCanary = (l: ResponseLeaves): boolean =>
  [...leafMap(l).values()].some(v => v.includes(CANARY))

test('@kernel pgt2-k3 (a) /ToUnicode glyph-ID TJ run projects the exact cross-tenant canary leaf', () => {
  const bytes = doc()
  assert.ok(!bytes.includes(CANARY), 'the canary exists only as glyph IDs')
  const l = responseLeaves(custody(bytes), 'exact')
  assert.equal(l.kind, 'markup')
  assert.equal(leafMap(l).get('!pdf/~stream[0]/~glyph[0]'), CANARY)
  // Additive: the raw string projection of the same run is still there beside the glyph leaf.
  assert.ok(leafMap(l).has('!pdf/~stream[0]/~str[0]'))
  const folded = responseLeaves(custody(doc({ content: undefined })), 'folded')
  assert.equal(leafMap(folded).get('!pdf/~stream[0]/~glyph[0]'), CANARY)

  // Prawn-style: raw content, 1-byte codes, `Tj` then `'`, font set inside q/Q and restored.
  const one = (t: string): string => glyphHex(t, 1)
  const raw = doc({
    flate: false,
    cmap: { width: 1 },
    content: `q BT /F1.0 9 Tf <${one('kovo_tc_')}> Tj <${one(CANARY.slice(8))}> ' ET Q BT <${one('cafe')}> Tj ET`,
  })
  const r = leafMap(responseLeaves(custody(raw), 'exact'))
  assert.equal(r.get('!pdf/~stream[0]/~glyph[0]'), 'kovo_tc_')
  assert.equal(r.get('!pdf/~stream[0]/~glyph[1]'), CANARY.slice(8))
  assert.equal(r.get('!pdf/~stream[0]/~glyph[2]'), undefined, 'Q restores the font-less state')
})

const read = (id: string, bytes: Buffer, truncated = false): RecordedProveExchange =>
  ({
    exchangeId: id,
    seq: 1,
    origin: 'http://127.0.0.1:4312',
    method: 'GET',
    path: '/api/tenants/t-b/invoices/7.pdf',
    pathAndQuery: '/api/tenants/t-b/invoices/7.pdf',
    query: {},
    rawRequestUrl: '/api/tenants/t-b/invoices/7.pdf',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/pdf' },
    responseBody: bytes.toString('latin1'),
    responseJson: undefined,
    binaryCustody: { bodyBase64: bytes.toString('base64'), truncated },
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-alice',
    usedHandles: [],
  }) as RecordedProveExchange

test('@kernel pgt2-k3 (a) host binary custody: the marker readback selects the glyph leaf; a cut prefix selects none', () => {
  const before = read('b', doc({ content: `BT /F1.0 12 Tf <${glyphHex('cafe')}> Tj ET` })),
    after = read('a', doc())
  assert.equal(markerReadbackFieldOf(after, before, CANARY), '!pdf/~stream[0]/~glyph[0]')
  assert.equal(markerReadbackFieldOf(after, after, CANARY), null)
  assert.equal(markerReadbackFieldOf(read('c', doc(), true), before, CANARY), null)
})

test('@kernel pgt2-k3 (b) truncated / tampered glyph PDFs fail closed with no canary leaf', () => {
  const cases: Array<[string, ResponseLeaves, ResponseLeaves['kind']]> = [
    ['custody prefix flag', responseLeaves(custody(doc(), true), 'exact'), 'truncated'],
    ['missing %%EOF', responseLeaves(custody(doc({ eof: false })), 'exact'), 'truncated'],
    [
      'corrupt Adler-32 (CMap)',
      responseLeaves(custody(doc({ adlerObj: 6 })), 'exact'),
      'undecodable',
    ],
    [
      'corrupt Adler-32 (content)',
      responseLeaves(custody(doc({ adlerObj: 4 })), 'exact'),
      'undecodable',
    ],
  ]
  const cut = doc()
  cases.push([
    'cut inside the CMap stream (direct /Length overruns)',
    responseLeaves(
      custody(Buffer.concat([cut.subarray(0, cut.length - 120), Buffer.from('\n%%EOF')])),
      'exact',
    ),
    'truncated',
  ])
  for (const [label, got, kind] of cases) {
    assert.equal(got.kind, kind, label)
    assert.ok(!carriesCanary(got), `${label}: no canary leaf`)
  }
})

test('@kernel pgt2-k3 (c) clean twins never carry the canary through the CMap', () => {
  const g = glyphHex(CANARY)
  const otherFont = (cm: CMapOpts): Obj[] => [
    { dict: '<< /Type /Page /Resources << /Font << /F1.0 8 0 R >> >> /Contents 4 0 R >>' },
    { dict: '<< /Type /Font /Subtype /Type0 /ToUnicode 9 0 R >>' },
    { dict: '', stream: Buffer.from(cmap(cm)) },
  ]
  const twins: Array<[string, Buffer]> = [
    [
      'glyphs outside show operators',
      doc({ content: `BT /F1.0 12 Tf /P << /ActualText <${g}> >> BDC <${g}> 12 TL EMC ET` }),
    ],
    ['glyphs shown before any Tf', doc({ content: `BT <${g}> Tj /F1.0 12 Tf ET` })],
    ['font name bound to two fonts', doc({ extra: otherFont({}) })],
    ['unmapped code in the run (never partial)', doc({ cmap: { dropChar: 'v' } })],
    ['overlapping bfrange', doc({ cmap: { overlap: true } })],
    ['usecmap inheritance', doc({ cmap: { usecmap: true } })],
    ['font without /ToUnicode', doc({ toUnicode: false })],
    [
      'object stream present',
      doc({ extra: [{ dict: '/Type /ObjStm /N 0 /First 0', stream: Buffer.from(' ') }] }),
    ],
    ['uneven code width', doc({ content: `BT /F1.0 12 Tf <${g}00> Tj ET` })],
    [
      'inline image in the content stream',
      doc({ content: `BT /F1.0 12 Tf <${g}> Tj ET BI /W 1 ID x EI` }),
    ],
  ]
  for (const [label, bytes] of twins) {
    const l = responseLeaves(custody(bytes), 'exact')
    assert.equal(l.kind, 'markup', label)
    assert.ok(!carriesCanary(l), `${label}: no canary leaf`)
    assert.ok(![...leafMap(l).keys()].some(k => k.includes('~glyph')), `${label}: no glyph leaf`)
  }
  // A duplicate object number (incremental update redefining the font) is ambiguous: no glyph leaf.
  const dup = Buffer.concat([
    doc(),
    Buffer.from('5 0 obj\n<< /Type /Font /ToUnicode 6 0 R >>\nendobj\n%%EOF\n'),
  ])
  assert.ok(!carriesCanary(responseLeaves(custody(dup), 'exact')))
})

test('@kernel pgt2-k3 (d) object nesting past the markup depth ceiling is truncated', () => {
  const deep = `${'['.repeat(600)}${']'.repeat(600)}`
  const l = responseLeaves(custody(doc({ extra: [{ dict: deep }] })), 'exact')
  assert.equal(l.kind, 'truncated')
})

test('@kernel pgt2-k3 R3-05 an ExtGState font switch (gs) never decodes through the Tf font CMap', () => {
  // `/GS1 gs` sets font 8 (CMap: every code -> another glyph table) after `/F1.0 Tf`: the shown codes are font 8's.
  const g = glyphHex(CANARY)
  const gsFont: Obj[] = [
    { dict: '<< /Type /ExtGState /Font [8 0 R 12] >>' },
    { dict: '<< /Type /Font /Subtype /Type0 /ToUnicode 9 0 R >>' },
    { dict: '', stream: Buffer.from(cmap({})) },
  ]
  const page =
    '<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1.0 5 0 R >> /ExtGState << /GS1 7 0 R >> >> ' +
    '/Contents 4 0 R >>'
  const bytes = pdfOf([
    { dict: '<< /Type /Catalog /Pages 2 0 R >>' },
    { dict: '<< /Type /Pages /Kids [3 0 R] /Count 1 >>' },
    { dict: page },
    { dict: '', stream: Buffer.from(`BT /F1.0 12 Tf /GS1 gs <${g}> Tj ET`) },
    { dict: '<< /Type /Font /Subtype /Type0 /ToUnicode 6 0 R >>' },
    { dict: '', stream: Buffer.from(cmap({})) },
    ...gsFont,
  ])
  const l = responseLeaves(custody(bytes), 'exact')
  assert.equal(l.kind, 'markup')
  assert.ok(![...leafMap(l).keys()].some(k => k.includes('~glyph')), 'no glyph leaf')
})

test('@kernel pgt2-k3 R3-05 a huge array / dict object never throws out of the leaf projection', () => {
  const big = `[${' 0'.repeat(300_000)} ]`
  const dict = `<< ${Array.from({ length: 150_000 }, (_, k) => `/K${k} 0`).join(' ')} >>`
  for (const extra of [big, dict]) {
    const l = responseLeaves(custody(doc({ extra: [{ dict: extra }] })), 'exact')
    assert.equal(leafMap(l).get('!pdf/~stream[0]/~glyph[0]'), CANARY)
  }
})

interface ZipFile {
  readonly name: string
  readonly data: Buffer
}
const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
function zip(files: readonly ZipFile[]): Buffer {
  const locals: Buffer[] = [],
    cds: Buffer[] = []
  let offset = 0
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8'),
      body = deflateRawSync(f.data)
    const common = [
      u16(20),
      u16(0),
      u16(8),
      u16(0),
      u16(0),
      u32(crc32(f.data)),
      u32(body.length),
      u32(f.data.length),
    ]
    const lfh = Buffer.concat([u32(0x04034b50), ...common, u16(name.length), u16(0), name])
    const cd = [
      u32(0x02014b50),
      u16(20),
      ...common,
      u16(name.length),
      u16(0),
      u16(0),
      u16(0),
      u16(0),
      u32(0),
    ]
    cds.push(Buffer.concat([...cd, u32(offset), name]))
    locals.push(lfh, body)
    offset += lfh.length + body.length
  }
  const cd = Buffer.concat(cds)
  const n = u16(files.length)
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

test('@kernel pgt2-k3 (e) ZIP / XLSX binary custody flows end to end through responseLeaves', () => {
  const sheet = zip([
    { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
    { name: 'xl/sharedStrings.xml', data: Buffer.from(`<sst><si><t>${CANARY}</t></si></sst>`) },
  ])
  const l = responseLeaves(custody(sheet), 'exact')
  assert.equal(leafMap(l).get('!zip:"xl/sharedStrings.xml"/sst[0]/si[0]/t[0]/~text[0]'), CANARY)
  assert.equal(responseLeaves(custody(sheet, true), 'exact').kind, 'truncated')
})

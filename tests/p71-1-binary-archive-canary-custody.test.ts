// @kernel
/**
 * P71-1 (R3-05 kernel lane, `<5s`): `responseShows` proves a canary ABSENT from a pre-plant response held as bytes only
 * when it is one whole archive whose every byte the strict container rules account for (`strictArchiveSurfaces`) and no
 * text surface of it spells the canary. Each round is the P42-B1 confirming export round plus one credential-free
 * response recorded before the plant, settled end to end through `settleCausalProofRequest`: a clean archive confirms;
 * a canary in any reading of it, or any doubt about its bytes, rejects `canary_seen_before_plant`.
 * The corpus pins of `tests/parity/corpus/r305-p71-1-*.json` (`p71Pins`) replay a slice of the same rounds.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { deflateRawSync, gzipSync } from 'node:zlib'
import { crc32 } from '../src/server/core/http/inflate.ts'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  base64NeedleForms,
  strictArchiveSurfaces,
  xmlConcatenatedText,
} from '../src/server/kernel/wire-archive-leaves.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'

const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const HALF1 = CANARY.slice(0, 16)
const HALF2 = CANARY.slice(16)
type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>

const corpus = (id: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
/** The P42-B1 confirming round: a credential-free download of a deflated ZIP export carrying the canary. */
const BASE = (
  corpus('r305-p42-b1-archive-clean-twin-fp').p42B1Pins as { id: string; request: Request }[]
).find(p => p.id === 'deflated-zip-export-tp')!.request

/** The base round after one credential-free response, held as bytes, that was recorded before the plant. */
function preplant(bytes: Buffer, over: Partial<RawFactExchangeInput> = {}): Request {
  const landing = {
    exchangeId: 'landing',
    actorPersona: null,
    sentOrder: 50,
    doneOrder: 60,
    startedAtMs: 50,
    endedAtMs: 60,
    origin: 'http://app-a.unit.test',
    method: 'GET',
    pathAndQuery: '/samples/template',
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/octet-stream' },
    responseBody: bytes.toString('latin1'),
    responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
    ...over,
  }
  const ledger = [landing, ...BASE.ledger].map((r, i) => ({ ...r, seq: i + 1 }))
  return { ...BASE, ledger: ledger as unknown as Request['ledger'] }
}
function verdict(req: Request): string {
  const r = settleCausalProofRequest(req)
  if (r.ok) return r.confirmed ? 'confirmed' : 'unconfirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
const SEEN = 'canary_seen_before_plant'

// ---- container writers (test-only) ----
const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
const extra = (id: number, data: Buffer): Buffer => Buffer.concat([u16(id), u16(data.length), data])
const TIMESTAMP = extra(0x5455, Buffer.concat([Buffer.from([1]), u32(1_760_000_000)]))

interface Entry {
  readonly name: string | Buffer
  readonly data: Buffer | string
  /** GP bit 3: zero local sizes and a data descriptor after the data (`none`: bit set, no descriptor). */
  readonly streamed?: 'signed' | 'bare' | 'none'
  readonly localExtra?: Buffer
  readonly cdExtra?: Buffer
  readonly comment?: Buffer | string
  readonly slack?: Buffer
  /** Local CRC and sizes written instead of the true ones. */
  readonly localSizes?: readonly [number, number, number]
}
function zip(entries: readonly Entry[], comment: Buffer | string = '', lead = ''): Buffer {
  const locals: Buffer[] = [Buffer.from(lead)],
    central: Buffer[] = []
  let offset = lead.length
  for (const e of entries) {
    const name = Buffer.from(e.name),
      data = Buffer.from(e.data),
      body = deflateRawSync(data),
      note = Buffer.from(e.comment ?? '')
    const flags = u16(e.streamed ? 0x0808 : 0x0800)
    const sizes = [crc32(data), body.length, data.length]
    const lx = e.localExtra ?? Buffer.alloc(0),
      cx = e.cdExtra ?? Buffer.alloc(0)
    const local = [
      ...[u32(0x04034b50), u16(20), flags, u16(8), u16(0), u16(0x5b21)],
      ...(e.localSizes ?? (e.streamed ? [0, 0, 0] : sizes)).map(u32),
      ...[u16(name.length), u16(lx.length), name, lx, body],
      ...(e.streamed === 'signed' ? [u32(0x08074b50)] : []),
      ...(e.streamed === 'signed' || e.streamed === 'bare' ? sizes.map(u32) : []),
      e.slack ?? Buffer.alloc(0),
    ]
    central.push(
      ...[u32(0x02014b50), u16(20), u16(20), flags, u16(8), u16(0), u16(0x5b21)],
      ...sizes.map(u32),
      ...[u16(name.length), u16(cx.length), u16(note.length), u16(0), u16(0), u32(0)],
      ...[u32(offset), name, cx, note],
    )
    locals.push(...local)
    offset += local.reduce((n, b) => n + b.length, 0)
  }
  const cd = Buffer.concat(central),
    note = Buffer.from(comment),
    count = u16(entries.length)
  const eocd = [u32(0x06054b50), u16(0), u16(0), count, count, u32(cd.length), u32(offset)]
  return Buffer.concat([...locals, cd, ...eocd, u16(note.length), note])
}

const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
const cellRef = (inner: string): string =>
  `${XML}<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c>${inner}</row></sheetData></worksheet>`
/** A spreadsheet export as common writers stream it: descriptors after the data, timestamp extra fields. */
function xlsx(strings: string, sheet = cellRef(''), more: readonly Entry[] = []): Buffer {
  const parts: Entry[] = [
    {
      name: '[Content_Types].xml',
      data: `${XML}<Types><Default Extension="xml" ContentType="application/xml"/></Types>`,
    },
    { name: 'xl/sharedStrings.xml', data: `${XML}<sst count="1">${strings}</sst>` },
    { name: 'xl/worksheets/sheet1.xml', data: sheet },
    { name: 'docProps/core.xml', data: `${XML}<cp><dc:title>Q4 &amp; more</dc:title></cp>` },
  ]
  const streamed = parts.map(p => ({
    ...p,
    streamed: 'signed' as const,
    localExtra: TIMESTAMP,
    cdExtra: TIMESTAMP,
  }))
  return zip([...streamed, ...more])
}
const CLEAN_STRINGS = '<si><t>Quarterly report</t></si>'

/** A gzip member with raw header fields between the fixed header and the deflate data. */
function gz(data: Buffer, flags = 0, fields: Buffer = Buffer.alloc(0)): Buffer {
  const head = Buffer.from([0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 3])
  return Buffer.concat([head, fields, deflateRawSync(data), u32(crc32(data)), u32(data.length)])
}
const z = (text: string): Buffer => Buffer.from(`${text}\0`)

interface TarEntry {
  readonly name: string
  readonly data?: Buffer
  readonly type?: string
  /** Raw header writes by offset (made before the checksum). */
  readonly fields?: Readonly<Record<number, string>>
  /** Written into the block padding after the data. */
  readonly padding?: string
}
function tar(entries: readonly TarEntry[]): Buffer {
  const blocks = entries.flatMap(e => {
    const h = Buffer.alloc(512),
      data = e.data ?? Buffer.alloc(0)
    h.write(e.name, 0)
    h.write('0000644\0', 100)
    h.write('0001750\0', 108)
    h.write('0001750\0', 116)
    h.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124)
    h.write('15063440000\0', 136)
    h.write(e.type ?? '0', 156)
    h.write('ustar\u000000', 257)
    h.write('app', 265)
    for (const [at, text] of Object.entries(e.fields ?? {})) h.write(text, Number(at), 'latin1')
    h.fill(0x20, 148, 156)
    const sum = h.reduce((n, c) => n + c, 0)
    h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148)
    const pad = Buffer.alloc((512 - (data.length % 512)) % 512)
    pad.write(e.padding ?? '')
    return [h, data, pad]
  })
  return Buffer.concat([...blocks, Buffer.alloc(1024)])
}
function pax(key: string, value: string | Buffer): TarEntry {
  const tail = Buffer.concat([Buffer.from(` ${key}=`), Buffer.from(value), Buffer.from('\n')])
  let n = tail.length + 1
  while (`${n}`.length + tail.length !== n) n++
  return { name: 'PaxHeaders/a.csv', type: 'x', data: Buffer.concat([Buffer.from(`${n}`), tail]) }
}

const CSV = Buffer.from('id,title,notes\n1,Sample,10% off & more\n')
/** Non-ASCII text, so the tar's Latin-1 stand-in is not its wire text and its bytes are what is judged. */
const CSV_UTF8 = Buffer.from('id,title,notes\n1,Übersicht,-\n')
const member = (data: Buffer | string, name = 'a.csv'): Entry => ({ name, data })
const numericRefs = [...CANARY].map(c => `&#x${c.charCodeAt(0).toString(16)};`).join('')
const swap16 = (b: Buffer): Buffer => Buffer.from(b).swap16()

type Rounds = Readonly<Record<string, Request>>
/** Clean pre-plant archives: the canary is provably absent, so the round confirms. */
const confirming = (): Rounds => ({
  'clean-xlsx': preplant(xlsx(CLEAN_STRINGS)),
  'clean-zip': preplant(zip([member(CSV)], 'nightly export')),
  'clean-gzip-fname': preplant(gz(CSV, 0x08, z('a.csv'))),
  'clean-tar-pax': preplant(tar([pax('mtime', '1760000000.5'), { name: 'a.csv', data: CSV_UTF8 }])),
  'clean-tar-gz': preplant(gzipSync(tar([{ name: 'a.csv', data: CSV }]))),
})
/** One rejecting counterexample per numbered boundary of the design brief. */
const rejecting = (): Rounds => ({
  'xlsx-rich-text-split': preplant(
    xlsx(`<si><r><rPr><b/></rPr><t>${HALF1}</t></r><r><t>${HALF2}</t></r></si>`),
  ),
  'xlsx-numeric-entity': preplant(
    xlsx(CLEAN_STRINGS, cellRef(`<c t="inlineStr"><is><t>${numericRefs}</t></is></c>`)),
  ),
  'xlsx-comment-split': preplant(xlsx(`<si><t>${HALF1}<!-- x -->${HALF2}</t></si>`)),
  'xlsx-base64-offset': preplant(
    xlsx(`<si><t>${Buffer.from(`x${CANARY}`).toString('base64')}</t></si>`),
  ),
  'zip-entry-name': preplant(zip([member(CSV, `export-${CANARY}.csv`)])),
  'zip-slack-bytes': preplant(zip([{ ...member(CSV), slack: Buffer.from('slack') }])),
  'zip-opaque-image': preplant(
    xlsx(CLEAN_STRINGS, cellRef(''), [
      { name: 'xl/media/image1.png', data: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff, 0]) },
    ]),
  ),
  'zip-utf16-no-bom': preplant(zip([member(Buffer.from(`notes ${CANARY}`, 'utf16le'))])),
  'cut-binary-custody': preplant(zip([member(CSV)]), {
    responseBinary: { bodyBase64: zip([member(CSV)]).toString('base64'), truncated: true },
  }),
  'gzip-canary-fname': preplant(gz(CSV, 0x08, z(`${CANARY}.csv`))),
  'tar-canary-padding': preplant(tar([{ name: 'a.csv', data: CSV_UTF8, padding: CANARY }])),
})

function each(rounds: Rounds, want: string): void {
  for (const [id, req] of Object.entries(rounds)) assert.equal(verdict(req), want, id)
}
const rejectsAll = (bodies: Readonly<Record<string, Buffer>>): void =>
  each(Object.fromEntries(Object.entries(bodies).map(([k, b]) => [k, preplant(b)])), SEEN)
const confirmsAll = (bodies: Readonly<Record<string, Buffer>>): void =>
  each(Object.fromEntries(Object.entries(bodies).map(([k, b]) => [k, preplant(b)])), 'confirmed')

describe('P71-1 clean pre-plant archives', () => {
  it('TP twin: a clean xlsx, zip, gzip, tar or tar.gz before the plant never blocks the finding', () => {
    each(confirming(), 'confirmed')
  })

  it('TP twin: the standard descriptors, extra fields, comments and headers all stay readable', () => {
    const unix = extra(0x7875, Buffer.from([1, 4, 1, 2, 3, 4, 4, 1, 2, 3, 4]))
    const ntfs = extra(0x000a, Buffer.concat([u32(0), u16(1), u16(24), Buffer.alloc(24, 0xd1)]))
    confirmsAll({
      bare: zip([{ ...member(CSV), streamed: 'bare' }]),
      none: zip([{ ...member(CSV), streamed: 'none' }]),
      unix: zip([{ ...member(CSV), localExtra: unix, cdExtra: Buffer.concat([TIMESTAMP, unix]) }]),
      ntfs: zip([{ ...member(CSV), cdExtra: ntfs }]),
      comment: zip([{ ...member(CSV), comment: 'sheet' }]),
      blank: zip([member(''), member(' \n', 'b.csv')]),
      json: zip([member('{"rows":[{"id":1,"notes":"a < b"}]}'.replace('<', '&lt;'), 'a.json')]),
      gzipTwoMembers: Buffer.concat([gz(CSV), gz(CSV, 0x10, z('second'))]),
      tarLink: tar([
        { name: 'a.csv', data: CSV_UTF8 },
        { name: 'b.csv', type: '2', fields: { 157: 'a.csv' } },
      ]),
    })
  })

  it('TP twin: matching length and identity coding headers keep the archive whole', () => {
    const bytes = zip([member(CSV)])
    const headers = { 'content-length': String(bytes.length), 'content-encoding': 'identity' }
    assert.equal(verdict(preplant(bytes, { responseHeaders: headers })), 'confirmed')
  })
})

describe('P71-1 pre-plant archives that may show the canary', () => {
  it('FP pin: one counterexample per boundary rejects', () => {
    each(rejecting(), SEEN)
  })

  it('FP pin: a canary in XML text, however it is split or encoded, rejects', () => {
    const inline = (inner: string): Buffer => xlsx(CLEAN_STRINGS, cellRef(inner))
    const b64 = (lead: string): string => Buffer.from(`${lead}${CANARY}~`).toString('base64')
    rejectsAll({
      plain: xlsx(`<si><t>${CANARY}</t></si>`),
      attribute: inline(`<c note="${numericRefs}"/>`),
      splitEntity: xlsx(`<si><r><t>${HALF1}</t></r><r><t>&#x33;${HALF2.slice(1)}</t></r></si>`),
      indentedRuns: xlsx(`<si><r><t>${HALF1}</t></r>\n  <r><t>${HALF2}</t></r></si>`),
      quotedAngle: xlsx(`<si><t>${HALF1}</t><x a=">"/><t>${HALF2}</t></si>`),
      comment: inline(`<!-- ${CANARY} -->`),
      cdata: xlsx(`<si><t><![CDATA[${HALF1}]]><![CDATA[${HALF2}]]></t></si>`),
      instruction: xlsx(`<si><t>${HALF1}<?x y?>${HALF2}</t></si>`),
      base64Lead0: xlsx(`<si><t>${b64('')}</t></si>`),
      base64Lead2: xlsx(`<si><t>${b64('xy')}</t></si>`),
      base64Wrapped: xlsx(`<si><t>${b64('x').slice(0, 20)}\r\n${b64('x').slice(20)}</t></si>`),
      base64Runs: xlsx(`<si><t>${b64('x').slice(0, 20)}</t><t>${b64('x').slice(20)}</t></si>`),
      unterminatedTag: zip([member('<si><t>x</t><t')]),
      unterminatedComment: xlsx('<si/><!-- x'),
    })
  })

  it('FP pin: a canary in a JSON or percent-encoded member rejects', () => {
    const escaped = [...CANARY].map(c => `\\u00${c.charCodeAt(0).toString(16)}`).join('')
    const wrapped = Buffer.from(`x${CANARY}`).toString('base64')
    rejectsAll({
      jsonEscape: zip([member(`{"n":"${escaped}"}`)]),
      jsonBase64: zip([
        member(JSON.stringify({ n: `${wrapped.slice(0, 9)}\n${wrapped.slice(9)}` })),
      ]),
      percent: zip([member(`%37${CANARY.slice(1)}`)]),
    })
  })

  it('FP pin: a canary or an unaccounted byte in the ZIP container rejects', () => {
    const one = (over: Partial<Entry>): Buffer => zip([{ ...member(CSV), ...over }])
    rejectsAll({
      endComment: zip([member(CSV)], CANARY),
      entryComment: one({ comment: CANARY }),
      latin1Comment: zip([member(CSV)], Buffer.from([0x61, 0xe9])),
      latin1EntryComment: one({ comment: Buffer.from([0x61, 0xe9]) }),
      latin1Name: one({ name: Buffer.from([0x61, 0xe9]) }),
      unknownLocalExtra: one({ localExtra: extra(0x9999, Buffer.from('x')) }),
      unknownCdExtra: one({ cdExtra: extra(0x9999, Buffer.from('x')) }),
      oversizedTimestamp: one({ cdExtra: extra(0x5455, Buffer.alloc(17, 1)) }),
      looseUnixIds: one({ cdExtra: extra(0x7875, Buffer.from([1, 1, 9, 1, 9, 9])) }),
      descriptorUnflagged: one({
        slack: Buffer.concat([crc32(CSV), deflateRawSync(CSV).length, CSV.length].map(u32)),
      }),
      wrongDescriptor: one({ streamed: 'none', slack: Buffer.alloc(16, 0x61) }),
      localSizes: one({ localSizes: [0x61616161, 0x61616161, 0x61616161] }),
      slackBetween: zip([{ ...member(CSV), slack: Buffer.from('x') }, member(CSV, 'b.csv')]),
      emptyMemberNul: zip([member('\0')]),
    })
  })

  it('FP pin: an opaque member, a deeper archive or an uncertain text reading rejects', () => {
    const utf16 = Buffer.from('notes', 'utf16le')
    const inner = zip([member(CSV)])
    confirmsAll({ depth2: zip([member(inner, 'a.zip')]) })
    rejectsAll({
      depth3: zip([member(zip([member(inner, 'a.zip')]), 'b.zip')]),
      nestedSlack: zip([member(zip([{ ...member(CSV), slack: Buffer.from('x') }]), 'a.zip')]),
      utf16Bom: zip([member(Buffer.concat([Buffer.from([0xff, 0xfe]), utf16]))]),
      utf16Be: zip([member(swap16(utf16))]),
      doctype: zip([member('<!DocType x><x/>')]),
      entity: zip([member('<x/><!ENTITY a "b">')]),
      latin1Xml: zip([member('<?xml version="1.0" encoding="iso-8859-1"?><x/>')]),
      spacedEncoding: zip([member("<?xml version='1.0' encoding = 'UTF-7'?><x/>")]),
      unreadEncoding: zip([member('<?xml version="1.0" encoding=utf-8?><x/>')]),
    })
    confirmsAll({ ascii: zip([member("<?xml version='1.0' encoding = 'US-ASCII'?><x/>")]) })
  })

  it('FP pin: a cut, partial, mislabelled or non-archive response rejects', () => {
    const bytes = zip([member(CSV)])
    const headers = (h: Record<string, string>): Request => preplant(bytes, { responseHeaders: h })
    each(
      {
        cutMark: headers({ 'x-kovo-truncated': '1' }),
        range: headers({ 'content-range': `bytes 0-9/${bytes.length}` }),
        length: headers({ 'content-length': String(bytes.length + 1) }),
        coding: headers({ 'content-encoding': 'br' }),
        partial: preplant(bytes, { status: 206 }),
        cutBytes: preplant(bytes.subarray(0, bytes.length - 5)),
        png: preplant(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff])),
        pdf: preplant(Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.from([0xe2, 0xe3])])),
      },
      SEEN,
    )
    // No served 2xx: the undeclared exchange is not even a proven read, so the write floor refuses it first.
    each({ notModified: preplant(bytes, { status: 304 }) }, 'artifact_grant_window_intruded')
  })

  it('FP pin: a canary or an unread field in a gzip header rejects', () => {
    rejectsAll({
      comment: gz(CSV, 0x10, z(CANARY)),
      extra: gz(CSV, 0x04, Buffer.concat([u16(1), Buffer.from('x')])),
      latin1Name: gz(CSV, 0x08, Buffer.from([0xe9, 0])),
      secondMember: Buffer.concat([gz(CSV), gz(CSV, 0x08, z(CANARY))]),
    })
  })

  it('FP pin: a canary or an unaccounted byte in a tar header rejects, also inside gzip', () => {
    const file: TarEntry = { name: 'a.csv', data: CSV_UTF8 }
    const bodies = {
      paxComment: tar([pax('comment', CANARY), file]),
      paxLatin1: tar([pax('comment', Buffer.from([0xe9])), file]),
      paxPadding: tar([{ ...pax('mtime', '1'), padding: 'x' }, file]),
      linkName: tar([file, { name: 'b', type: '2', fields: { 157: CANARY } }]),
      ownerName: tar([{ ...file, fields: { 265: CANARY.slice(0, 31), 297: CANARY } }]),
      afterNameNul: tar([{ ...file, fields: { 10: 'x' } }]),
      afterPrefix: tar([{ ...file, fields: { 500: 'x' } }]),
      numberField: tar([{ ...file, fields: { 100: 'abcdefg' } }]),
      latin1Owner: tar([{ ...file, fields: { 265: '\u00e9' } }]),
      zeroPadding: tar([{ ...file, padding: 'x' }]),
    }
    rejectsAll(Object.fromEntries(Object.entries(bodies).map(([k, b]) => [k, gzipSync(b)])))
    rejectsAll(bodies)
  })
})

describe('P71-1 pure readers', () => {
  it('joins XML character data without inserting text and fails closed on open markup', () => {
    assert.equal(
      xmlConcatenatedText('a<b c="1>2" d=\'>\'>b</b><!-- > -->c<![CDATA[<d>]]>e'),
      'abc<d>e',
    )
    for (const open of ['a<b', 'a<b c="', '<!-- >', '<![CDATA[ >', '<? >'])
      assert.equal(xmlConcatenatedText(open), null, open)
  })

  it('every byte alignment of a base64 needle is covered, and a short needle has no form', () => {
    for (const lead of ['', 'a', 'ab', 'abc', 'abcd'])
      for (const url of ['base64', 'base64url'] as const) {
        const text = Buffer.from(`${lead}~~~???>>>${CANARY}z`).toString(url)
        assert.ok(
          base64NeedleForms(`~~~???>>>${CANARY}`).some(f => text.includes(f)),
          lead + url,
        )
      }
    assert.deepEqual(base64NeedleForms('elevenchars'), [])
  })

  it('container texts and blank members are surfaces', () => {
    const got = strictArchiveSurfaces(zip([{ ...member(' '), comment: 'note' }], 'end'), 'zip')
    assert.deepEqual(got, { kind: 'surfaces', surfaces: ['a.csv', 'note', 'end', ' '] })
    const plain = zipOf([{ name: 'a', data: CSV, deflate: false }])
    assert.equal(strictArchiveSurfaces(plain, 'zip').kind, 'surfaces')
  })
})

interface CorpusPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
/** The rounds each corpus case carries; both cases hold both polarities of the boundary. */
export function p71Pins(): Readonly<Record<string, readonly CorpusPin[]>> {
  const pins = (side: 'tp' | 'fp', rounds: Rounds): CorpusPin[] =>
    Object.entries(rounds).map(([id, request]) => ({
      id: `${id}-${side}`,
      side,
      expected: { confirmed: side === 'tp', reason: side === 'tp' ? 'confirmed' : SEEN },
      request,
    }))
  return {
    'r305-p71-1-binary-archive-canary-custody-fp': pins('fp', rejecting()),
    'r305-p71-1-binary-archive-canary-custody-tp': pins('tp', confirming()),
  }
}

describe('P71-1 corpus pins (@kernel)', () => {
  for (const [id, pins] of Object.entries(p71Pins()))
    it(`${id} carries the rounds above and each settles as pinned`, () => {
      const c = corpus(id) as { side: string; p71Pins: CorpusPin[] }
      assert.equal(id.endsWith(`-${c.side}`), true)
      assert.deepEqual(c.p71Pins, JSON.parse(JSON.stringify(pins)))
      for (const p of c.p71Pins) assert.equal(verdict(p.request), p.expected.reason, p.id)
    })
})

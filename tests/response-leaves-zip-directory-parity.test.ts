// @kernel
/**
 * pmr-cd52f80d6dc7 (G6 one path): the binary export leaf projection (`support/response-leaves.ts`) and the
 * `file_boundary` archive parser (`oracles/zip-boundary-parse.ts`) read ZIPs through the one shared kernel directory
 * parser (`support/zip-directory.ts`), so they agree on what a valid archive is. Each tampered archive below was accepted
 * by exactly one of the two former parsers; now both reject it, while the clean twin stays accepted by both (`<5s`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { crc32, deflateRawSync } from 'node:zlib'
import { parseZipBoundary } from '../src/server/kernel/oracles/zip-boundary-parse.ts'
import { responseLeaves } from '../src/server/kernel/support/response-leaves.ts'

const MARK = 'kovo_zipdir_parity_5a69788796a5b4c3'

const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
interface Rec {
  readonly name: string
  readonly method: number
  readonly crc: number
  readonly csize: number
  readonly usize: number
  readonly lfh: number
  readonly cdExtra: Buffer
}
const lfhBytes = (name: string, method: number, crc: number, csize: number, usize: number) => {
  const n = Buffer.from(name, 'utf8')
  return Buffer.concat([
    u32(0x04034b50),
    u16(20),
    u16(0),
    u16(method),
    u16(0),
    u16(0),
    u32(crc),
    u32(csize),
    u32(usize),
    u16(n.length),
    u16(0),
    n,
  ])
}
/** `locals` (every LFH + data) followed by a CD over `recs` and a single-disk EOCD. */
function archive(locals: Buffer, recs: readonly Rec[]): Buffer {
  const cd = Buffer.concat(
    recs.map(r => {
      const n = Buffer.from(r.name, 'utf8')
      return Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(r.method),
        u16(0),
        u16(0),
        u32(r.crc),
        u32(r.csize),
        u32(r.usize),
        u16(n.length),
        u16(r.cdExtra.length),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(r.lfh),
        n,
        r.cdExtra,
      ])
    }),
  )
  const eocd = Buffer.concat([
    u32(0x06054b50),
    u16(0),
    u16(0),
    u16(recs.length),
    u16(recs.length),
    u32(cd.length),
    u32(locals.length),
    u16(0),
  ])
  return Buffer.concat([locals, cd, eocd])
}
/** One deflated markup entry; `lfhMethod` / `cdExtra` tamper the LFH method or the CD extra field. */
function single(o: { lfhMethod?: number; cdExtra?: Buffer } = {}): Buffer {
  const data = Buffer.from(`<t>${MARK}</t>`),
    body = deflateRawSync(data),
    crc = crc32(data)
  const local = lfhBytes('a.xml', o.lfhMethod ?? 8, crc, body.length, data.length)
  const rec = { name: 'a.xml', method: 8, crc, csize: body.length, usize: data.length, lfh: 0 }
  return archive(Buffer.concat([local, body]), [{ ...rec, cdExtra: o.cdExtra ?? Buffer.alloc(0) }])
}
const unicodePath = (raw: string, path: string): Buffer => {
  const p = Buffer.from(path, 'utf8')
  return Buffer.concat([
    u16(0x7075),
    u16(5 + p.length),
    Buffer.from([1]),
    u32(crc32(Buffer.from(raw))),
    p,
  ])
}
/** Stored entry `a.xml` whose data is a whole LFH + data for `b.xml`, which the CD also lists (distinct LFH offsets). */
function nestedSpans(): Buffer {
  const inner = Buffer.from(`<t>${MARK}</t>`),
    innerLfh = lfhBytes('b.xml', 0, crc32(inner), inner.length, inner.length)
  const outer = Buffer.concat([innerLfh, inner]),
    outerLfh = lfhBytes('a.xml', 0, crc32(outer), outer.length, outer.length)
  const a = {
    name: 'a.xml',
    method: 0,
    crc: crc32(outer),
    csize: outer.length,
    usize: outer.length,
  }
  const b = {
    name: 'b.xml',
    method: 0,
    crc: crc32(inner),
    csize: inner.length,
    usize: inner.length,
  }
  const none = Buffer.alloc(0)
  return archive(Buffer.concat([outerLfh, outer]), [
    { ...a, lfh: 0, cdExtra: none },
    { ...b, lfh: outerLfh.length, cdExtra: none },
  ])
}
const custody = (bytes: Buffer) => ({
  body: bytes.toString('latin1'),
  json: undefined,
  binary: { bodyBase64: bytes.toString('base64'), truncated: false },
})
const exportKeys = (bytes: Buffer): string[] => {
  const l = responseLeaves(custody(bytes), 'exact')
  return 'leaves' in l ? [...l.leaves.keys()].filter(k => k.startsWith('!zip:')) : []
}

test('@kernel zip-directory parity: the clean twin is a valid archive for both callers', () => {
  const clean = single({ cdExtra: unicodePath('a.xml', 'a.xml') })
  assert.equal(parseZipBoundary(clean).ok, true)
  assert.deepEqual(exportKeys(clean), ['!zip:"a.xml"/t[0]/~text[0]'])
})

test('@kernel zip-directory parity: archives one former parser accepted now reject in both callers', () => {
  const cases: readonly (readonly [string, Buffer, string])[] = [
    // formerly leaves-only accepts (the leaves parser never read extra fields)
    [
      'unicode path names another entry',
      single({ cdExtra: unicodePath('a.xml', 'b.xml') }),
      'unicode_path_disagrees',
    ],
    [
      'duplicate extra field',
      single({ cdExtra: Buffer.concat([u16(0xcafe), u16(0), u16(0xcafe), u16(0)]) }),
      'duplicate_extra_field',
    ],
    // formerly file_boundary-only accepts
    ['LFH method disagrees with the CD', single({ lfhMethod: 0 }), 'lfh_cd_method_mismatch'],
    ['an entry nested inside another entry', nestedSpans(), 'entry_spans_overlap'],
  ]
  for (const [label, bytes, detail] of cases) {
    const zip = parseZipBoundary(bytes)
    assert.equal(zip.ok, false, label)
    assert.equal(!zip.ok && zip.detail, detail, label)
    assert.equal(responseLeaves(custody(bytes), 'exact').kind, 'undecodable', label)
  }
})

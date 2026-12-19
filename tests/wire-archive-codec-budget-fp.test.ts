// @kernel
/**
 * WC-W0B wire archive codecs (`core/http/{inflate,archive-gzip,archive-tar}.ts`, `kernel/wire-archive-leaves.ts`; pure,
 * `<5s`). Pins: (a) the pure codecs agree byte for byte with `node:zlib`; (b) gzip / tar fail closed on every reader
 * differential (trailing bytes, header CRC, ISIZE, reserved flags, checksum, duplicate names, GNU / global / sparse
 * headers, data after the end marker) and report a cut stream as truncated; (c) one decrementing 32 MiB decoded budget
 * is shared across every member of one body (no compression-ratio heuristic: a highly compressible body under the
 * budget still decodes); (d) depth 2 nesting projects `.tar.gz`, deeper archives are opaque and undecodable; (e) a
 * non-UTF-8 member is opaque (fatal UTF-8) and an archive with one never credits a canary from export bytes alone.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { crc32 as zlibCrc32, deflateRawSync, deflateSync, gzipSync } from 'node:zlib'
import { gunzip } from '../src/server/core/http/archive-gzip.ts'
import { isTarHeader, parseTar } from '../src/server/core/http/archive-tar.ts'
import { crc32, inflateRaw, zlibInflate } from '../src/server/core/http/inflate.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  binaryExportCarries,
  responseLeaves,
  type ResponseLeaves,
} from '../src/server/kernel/support/response-leaves.ts'
import {
  archiveFormat,
  archiveMembers,
  KERNEL_ARCHIVE_MAX_DECODED_BYTES,
} from '../src/server/kernel/wire-archive-leaves.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'

const CANARY = 'kovo-canary-7f3a9c2e5b1d4086a1c3e5f7092b4d6e'

// ---- fixture writers (test-only) ----
const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
/** Minimal stored / deflated ZIP. */
function zip(files: ReadonlyArray<{ name: string; data: Buffer; deflate?: boolean }>): Buffer {
  const locals: Buffer[] = [],
    cds: Buffer[] = []
  let offset = 0
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8'),
      body = f.deflate ? deflateRawSync(f.data) : f.data,
      crc = zlibCrc32(f.data)
    const common = [
      u16(20),
      u16(0),
      u16(f.deflate ? 8 : 0),
      u16(0),
      u16(0x21),
      u32(crc),
      u32(body.length),
      u32(f.data.length),
      u16(name.length),
      u16(0),
    ]
    const local = Buffer.concat([u32(0x04034b50), ...common, name, body])
    cds.push(
      Buffer.concat([
        u32(0x02014b50),
        u16(20),
        ...common,
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(offset),
        name,
      ]),
    )
    locals.push(local)
    offset += local.length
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
type TarEntry = {
  name: string
  data?: Buffer
  type?: string
  size?: number
  magic?: 'posix' | 'gnu'
}
function tarHeader(e: TarEntry): Buffer {
  const h = Buffer.alloc(512)
  h.write(e.name, 0, 100, 'utf8')
  h.write('0000644\0', 100, 'latin1')
  h.write('0000000\0', 108, 'latin1')
  h.write('0000000\0', 116, 'latin1')
  h.write(`${(e.size ?? e.data?.length ?? 0).toString(8).padStart(11, '0')}\0`, 124, 'latin1')
  h.write('00000000000\0', 136, 'latin1')
  h.write(e.type ?? '0', 156, 'latin1')
  h.write(e.magic === 'gnu' ? 'ustar  \0' : 'ustar\u000000', 257, 'latin1')
  h.fill(0x20, 148, 156)
  let sum = 0
  for (const c of h) sum += c
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'latin1')
  return h
}
const pad = (b: Buffer): Buffer => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)])
function tar(entries: readonly TarEntry[], end: Buffer = Buffer.alloc(1024)): Buffer {
  return Buffer.concat([
    ...entries.flatMap(e => [tarHeader(e), pad(e.data ?? Buffer.alloc(0))]),
    end,
  ])
}
const paxEntry = (records: Record<string, string>): TarEntry => {
  const body = Object.entries(records)
    .map(([k, v]) => {
      const tail = ` ${k}=${v}\n`
      let n = Buffer.byteLength(tail) + 1 // the pax record length counts bytes
      while (Buffer.byteLength(`${n}${tail}`) !== n) n++
      return `${n}${tail}`
    })
    .join('')
  return { name: 'PaxHeader', type: 'x', data: Buffer.from(body, 'utf8') }
}
const custody = (bytes: Buffer, truncated = false) => ({
  body: undefined,
  json: undefined,
  binary: { bodyBase64: bytes.toString('base64'), truncated },
})
const leafValues = (l: ResponseLeaves): string[] => ('leaves' in l ? [...l.leaves.values()] : [])

test('@kernel wc-w0b (a) pure inflate / zlib / crc32 / gunzip agree with node:zlib byte for byte', () => {
  const data = Buffer.from(`${'row,value\n'.repeat(500)}${CANARY}\n`)
  assert.equal(crc32(data), zlibCrc32(data))
  const raw = deflateRawSync(data),
    inflated = inflateRaw(raw, 0, raw.length, data.length)
  assert.ok(inflated.ok && Buffer.from(inflated.out).equals(data) && inflated.next === raw.length)
  const z = deflateSync(data),
    zl = zlibInflate(z, 0, z.length, data.length)
  assert.ok(zl.ok && Buffer.from(zl.out).equals(data) && zl.next === z.length)
  assert.deepEqual(inflateRaw(raw, 0, raw.length, data.length - 1), {
    ok: false,
    reason: 'over_limit',
  })
  assert.deepEqual(inflateRaw(raw, 0, raw.length - 3, data.length), {
    ok: false,
    reason: 'truncated',
  })
  const g = gzipSync(data),
    gz = gunzip(g, data.length)
  assert.ok(gz.ok && Buffer.from(gz.out).equals(data))
  // Multi-member streams concatenate, exactly as `gunzip` does.
  const two = gunzip(Buffer.concat([gzipSync(Buffer.from('a')), gzipSync(Buffer.from('b'))]), 10)
  assert.ok(two.ok && Buffer.from(two.out).toString() === 'ab')
})

test('@kernel wc-w0b (b) gzip and tar fail closed on reader differentials; a cut stream is truncated', () => {
  const g = gzipSync(Buffer.from(CANARY))
  const mutate = (at: number, v: number): Buffer => {
    const c = Buffer.from(g)
    c[at] = v
    return c
  }
  const crcAt = g.length - 8
  const gzipCases: Array<[string, Buffer, string]> = [
    ['trailing garbage', Buffer.concat([g, Buffer.from('x')]), 'malformed'],
    ['trailing zero padding', Buffer.concat([g, Buffer.alloc(4)]), 'malformed'],
    ['reserved flag bit', mutate(3, 0x20), 'malformed'],
    ['crc32 mismatch', mutate(crcAt, g[crcAt]! ^ 1), 'malformed'],
    ['isize mismatch', mutate(g.length - 4, g[g.length - 4]! ^ 1), 'malformed'],
    ['cut mid-stream', g.subarray(0, g.length - 12), 'truncated'],
    ['cut in trailer', g.subarray(0, g.length - 2), 'truncated'],
  ]
  // FHCRC: a header CRC-16 that does not match the header bytes rejects; the matching one decodes.
  const head = Buffer.from(g.subarray(0, 10))
  head[3] = 0x02
  const hcrc = zlibCrc32(head) & 0xffff
  const withHcrc = (v: number) => Buffer.concat([head, u16(v), g.subarray(10)])
  assert.ok(gunzip(withHcrc(hcrc), 1024).ok)
  gzipCases.push(['header crc16 mismatch', withHcrc(hcrc ^ 1), 'malformed'])
  for (const [name, bytes, reason] of gzipCases) {
    const r = gunzip(bytes, 1024)
    assert.ok(!r.ok && r.reason === reason, `${name}: ${JSON.stringify(r)}`)
  }

  const file = { name: 'a.csv', data: Buffer.from(`id\n${CANARY}\n`) }
  const ok = parseTar(tar([file, { name: 'dir/', type: '5' }]))
  assert.ok(ok.ok && ok.members.length === 1 && ok.members[0]!.name === 'a.csv')
  const paxPath = parseTar(tar([paxEntry({ path: 'reports/ünïcode.csv' }), file]))
  assert.ok(paxPath.ok && paxPath.members[0]!.name === 'reports/ünïcode.csv')
  const badSum = tar([file])
  badSum[0] = 0x62
  const tarCases: Array<[string, Buffer, string]> = [
    ['checksum mismatch', badSum, 'malformed'],
    ['duplicate member name', tar([file, file]), 'malformed'],
    ['data after end marker', Buffer.concat([tar([file]), Buffer.from('hidden')]), 'malformed'],
    ['global pax header', tar([{ ...paxEntry({ comment: 'x' }), type: 'g' }, file]), 'malformed'],
    [
      'GNU long name',
      tar([{ name: '././@LongLink', type: 'L', data: Buffer.from('x') }, file]),
      'malformed',
    ],
    ['sparse pax key', tar([paxEntry({ 'GNU.sparse.size': '9' }), file]), 'malformed'],
    [
      'duplicate pax key',
      tar([{ ...paxEntry({ path: 'a' }), data: Buffer.from('7 path=a\n7 path=b\n') }, file]),
      'malformed',
    ],
    ['sized symlink', tar([{ name: 'l', type: '2', data: Buffer.from('x') }]), 'malformed'],
    ['pax header with no member', tar([paxEntry({ path: 'a' })]), 'malformed'],
    ['no end marker', tar([file], Buffer.alloc(0)), 'truncated'],
    ['one zero block', tar([file], Buffer.alloc(512)), 'truncated'],
    ['cut mid-member', tar([file]).subarray(0, 520), 'truncated'],
  ]
  for (const [name, bytes, reason] of tarCases) {
    const r = parseTar(bytes)
    assert.ok(!r.ok && r.reason === reason, `${name}: ${JSON.stringify(r)}`)
  }
  // GNU magic is read (no prefix field); a text body that merely holds `ustar` at offset 257 is never a tar header.
  assert.ok(parseTar(tar([{ ...file, magic: 'gnu' }])).ok)
  const lookalike = Buffer.from(`${'x'.repeat(257)}ustar${'y'.repeat(400)}`)
  assert.equal(isTarHeader(lookalike), false)
  const l = responseLeaves({ body: `<p>${lookalike.toString()}</p>`, json: undefined }, 'exact')
  assert.equal(l.kind, 'markup')
})

test('@kernel wc-w0b (c) one decrementing 32 MiB decoded budget is shared across every member of one body', () => {
  const big = Buffer.alloc(KERNEL_ARCHIVE_MAX_DECODED_BYTES - 1024, 0x61)
  // Highly compressible but under the budget: decodes (no compression-ratio heuristic).
  const one = archiveMembers(gzipSync(big), 'gzip')
  assert.equal(one.kind, 'members')
  // Two members each under the budget, together one byte over it: the second decode sees only the remainder, and the
  // body is truncated (never a partial member list).
  const half = gzipSync(Buffer.alloc(KERNEL_ARCHIVE_MAX_DECODED_BYTES / 2, 0x62))
  const pair = zip([
    { name: 'a.gz', data: half },
    { name: 'b.gz', data: half },
    { name: 'c.txt', data: Buffer.from('x') },
  ])
  assert.deepEqual(archiveMembers(pair, 'zip'), { kind: 'truncated' })
  assert.equal(responseLeaves(custody(pair), 'exact').kind, 'truncated')
})

test('@kernel wc-w0b (d) depth 2 projects tar.gz members; a third archive layer is opaque and undecodable', () => {
  const tgz = gzipSync(
    tar([{ name: 'export/rows.csv', data: Buffer.from(`id,token\n1,${CANARY}\n`) }]),
  )
  assert.equal(archiveFormat(tgz), 'gzip')
  const m = archiveMembers(tgz, 'gzip')
  assert.ok(m.kind === 'members' && m.opaqueMembers.length === 0)
  assert.equal(m.texts[0]!.path, '!gzip!tar:"export/rows.csv"')
  const l = responseLeaves(custody(tgz), 'exact')
  assert.equal(l.kind, 'markup')
  assert.ok(leafValues(l).some(v => v.includes(CANARY)))
  assert.equal(binaryExportCarries(custody(tgz).binary, CANARY, 'tenant-b'), true)
  assert.equal(responseLeaves(custody(tgz, true), 'exact').kind, 'truncated')

  // zip > zip > csv is depth 2 (read); zip > zip > zip > csv hides a third layer: opaque, never a partial view.
  const csv = { name: 'rows.csv', data: Buffer.from(`${CANARY}\n`) }
  const two = zip([{ name: 'inner.zip', data: zip([csv]), deflate: true }])
  assert.ok(leafValues(responseLeaves(custody(two), 'exact')).some(v => v.includes(CANARY)))
  const three = zip([{ name: 'outer.zip', data: zip([{ name: 'inner.zip', data: zip([csv]) }]) }])
  const deep = archiveMembers(three, 'zip')
  assert.ok(deep.kind === 'members')
  assert.deepEqual(deep.opaqueMembers, [
    { path: '!zip:"outer.zip"!zip:"inner.zip"', reason: 'nested_depth' },
  ])
  assert.equal(responseLeaves(custody(three), 'exact').kind, 'undecodable')
  assert.equal(binaryExportCarries(custody(three).binary, CANARY, null), false)
})

test('@kernel wc-w0b (e) clean twin: a non-UTF-8 member is opaque and an archive with one never credits', () => {
  // The canary sits in ASCII inside a member that is not valid UTF-8 (fatal decode): no text leaf, opaque.
  const smuggled = Buffer.concat([Buffer.from(CANARY), Buffer.from([0xff, 0xfe])])
  const mixed = zip([
    { name: 'sheet.xml', data: Buffer.from('<t>Report</t>') },
    { name: 'blob.bin', data: smuggled },
  ])
  const m = archiveMembers(mixed, 'zip')
  assert.ok(m.kind === 'members')
  assert.deepEqual(m.opaqueMembers, [{ path: '!zip:"blob.bin"', reason: 'binary' }])
  // W0 Pack 1: the opaque member may hide any token, so the projection is `truncated` (absence fails closed).
  assert.deepEqual(responseLeaves(custody(mixed), 'exact'), { kind: 'truncated' })
  // FP pin: the visible member carries the canary, but a binary member may name the requester tenant: no credit.
  const withCanary = zip([
    { name: 'rows.csv', data: Buffer.from(`${CANARY}\n`) },
    { name: 'logo.png', data: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff]) },
  ])
  assert.deepEqual(responseLeaves(custody(withCanary), 'exact'), { kind: 'truncated' })
  assert.equal(binaryExportCarries(custody(withCanary).binary, CANARY, 'tenant-a'), false)
  // The all-text twin credits; the requester-tenant veto still applies to it.
  const clean = zip([{ name: 'rows.csv', data: Buffer.from(`${CANARY}\n`), deflate: true }])
  assert.equal(binaryExportCarries(custody(clean).binary, CANARY, 'tenant-a'), true)
  const own = zip([{ name: 'rows.csv', data: Buffer.from(`${CANARY},Tenant-A\n`) }])
  assert.equal(binaryExportCarries(custody(own).binary, CANARY, 'tenant-a'), false)
})

test('@kernel wc-w0b (f) live rbac corpus pins: truncated / anonymous tar memberAlive reject, JSON twin confirms', () => {
  const doc = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/wc-w0b-tar-export-truncated-alive-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    c32Pins: ReadonlyArray<{
      id: string
      side: 'fp' | 'tp'
      expectedRejectedBy?: string
      input: IntraTenantRbacInput
    }>
    expected: { confirmed: boolean }
  }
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

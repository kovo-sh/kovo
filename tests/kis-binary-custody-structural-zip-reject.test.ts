/**
 * Proof (P1 candidate 6): a ZIP that ends in a valid EOCD but that the strict shared directory parser rejects for a
 * structural reason (duplicate entry name, LFH/CD flag mismatch, bytes before the archive) must not be read as "no members". A deflated member
 * carrying a secret is invisible to the raw-byte scan, so the custody must be withheld (fail closed). Clean twin: a
 * well-formed clean archive and non-ZIP bytes stay byte-identical.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { deflateRawSync, gzipSync } from 'node:zlib'
import { crc32 } from '../src/server/core/http/inflate.ts'
import { parseZipDirectory } from '../src/server/core/http/zip-directory.ts'
import { sanitizeKisBinaryCustody } from '../src/server/verify/replay/kis-wire-fidelity.ts'

interface Member {
  readonly name: string
  readonly data: Buffer
  readonly deflate: boolean
  /** General-purpose flags written to the local header only (CD keeps 0). */
  readonly lfhFlags?: number
}

/** Minimal single-disk ZIP with the central directory adjacent to a valid EOCD. */
function zipOf(members: readonly Member[]): Buffer {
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
    lfh.writeUInt16LE(m.lfhFlags ?? 0, 6)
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

describe('KIS binary custody: structurally rejected ZIP with a deflated secret member', () => {
  const cases = [
    {
      detail: 'duplicate_entry_name',
      zip: zipOf([
        { name: 'export.json', data: CLEAN_ROW, deflate: false },
        { name: 'export.json', data: SECRET_ROW, deflate: true },
      ]),
    },
    {
      detail: 'lfh_cd_flag_mismatch',
      zip: zipOf([{ name: 'export.json', data: SECRET_ROW, deflate: true, lfhFlags: 0x0800 }]),
    },
    {
      detail: 'cd_not_adjacent_to_eocd',
      zip: Buffer.concat([
        Buffer.from('#!/bin/sh\n'),
        zipOf([{ name: 'export.json', data: SECRET_ROW, deflate: true }]),
      ]),
    },
  ] as const

  for (const c of cases)
    it(`withholds custody when the parser rejects with ${c.detail}`, () => {
      const parsed = parseZipDirectory(c.zip)
      assert.deepEqual(parsed, { ok: false, detail: c.detail })
      assert.equal(c.zip.includes('hunter2hunter2'), false, 'secret only inside deflated data')
      assert.deepEqual(sanitizeKisBinaryCustody(c.zip.toString('base64'), false, []), WITHHELD)
    })

  it('withholds a gzip body and a prefixed ZIP nested in a clean archive', () => {
    const nested = zipOf([{ name: 'inner.bin', data: cases[2].zip, deflate: false }])
    for (const bytes of [gzipSync(SECRET_ROW), nested])
      assert.deepEqual(sanitizeKisBinaryCustody(bytes.toString('base64'), false, []), WITHHELD)
  })

  it('clean twin: a well-formed clean archive, an empty archive and non-ZIP bytes stay byte-identical', () => {
    const clean = zipOf([{ name: 'export.csv', data: CLEAN_ROW, deflate: true }])
    const raw = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3])
    for (const bytes of [clean, zipOf([]), raw]) {
      const b64 = bytes.toString('base64')
      assert.deepEqual(sanitizeKisBinaryCustody(b64, false, []), {
        responseBodyBase64: b64,
        responseBodyTruncated: false,
      })
    }
  })
})

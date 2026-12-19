/**
 * Archive test fixtures: a minimal single-disk ZIP (stored or raw-deflated members, central directory adjacent to the
 * EOCD) and a minimal POSIX ustar archive (regular-file members, checksummed headers, two zero end blocks).
 */
import { deflateRawSync } from 'node:zlib'
import { crc32 } from '../../src/server/core/http/inflate.ts'

export interface ZipFixtureMember {
  readonly name: string
  readonly data: Buffer
  readonly deflate: boolean
}

export function zipOf(members: readonly ZipFixtureMember[]): Buffer {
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

/** One 512-byte POSIX ustar header for a regular file of `size` bytes, checksum filled in. */
function ustarHeader(name: string, size: number): Buffer {
  const h = Buffer.alloc(512)
  h.write(name, 0, 100, 'utf8')
  h.write('0000644\0', 100, 'latin1')
  h.write('0000000\0', 108, 'latin1')
  h.write('0000000\0', 116, 'latin1')
  h.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 'latin1')
  h.write('00000000000\0', 136, 'latin1')
  h.write('0', 156, 'latin1')
  h.write('ustar\u000000', 257, 'latin1')
  h.fill(0x20, 148, 156)
  let sum = 0
  for (const c of h) sum += c
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'latin1')
  return h
}

export function tarOf(
  members: readonly { readonly name: string; readonly data: Buffer }[],
): Buffer {
  const pad = (b: Buffer): Buffer => Buffer.alloc((512 - (b.length % 512)) % 512)
  return Buffer.concat([
    ...members.flatMap(m => [ustarHeader(m.name, m.data.length), m.data, pad(m.data)]),
    Buffer.alloc(1024),
  ])
}

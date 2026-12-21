// Byte-level .tar.gz fixtures for the extractor tests: ustar headers, pax `x`/`g` and GNU `L`/`K` long-name records,
// written by hand so hostile archives (absolute paths, `..`, devices, escaping links) can be built exactly.
import { gzipSync } from 'node:zlib'

const oct = (n, len) => `${n.toString(8).padStart(len - 1, '0')}\0`

/**
 * @param {{ name: string, type?: string, mode?: number, size?: number, linkname?: string, prefix?: string }} h
 * @returns {Buffer}
 */
export function header({ name, type = '0', mode = 0o644, size = 0, linkname = '', prefix = '' }) {
  const block = Buffer.alloc(512)
  block.write(name, 0, 100, 'utf8')
  block.write(oct(mode, 8), 100, 'latin1')
  block.write(oct(0, 8), 108, 'latin1')
  block.write(oct(0, 8), 116, 'latin1')
  block.write(oct(size, 12), 124, 'latin1')
  block.write(oct(0, 12), 136, 'latin1')
  block.fill(0x20, 148, 156)
  block.write(type, 156, 'latin1')
  block.write(linkname, 157, 100, 'utf8')
  block.write('ustar\0', 257, 'latin1')
  block.write('00', 263, 'latin1')
  block.write(prefix, 345, 155, 'utf8')
  let sum = 0
  for (const byte of block) sum += byte
  block.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'latin1')
  return block
}

const pad = size => Buffer.alloc((512 - (size % 512)) % 512)

/** One member with its data. @param {{ name: string, type?: string, mode?: number, linkname?: string, prefix?: string, data?: string | Buffer }} e */
export function entry(e) {
  const data = Buffer.from(e.data ?? '')
  return Buffer.concat([header({ ...e, size: data.length }), data, pad(data.length)])
}

/** A pax extended (`x`) or global (`g`) header carrying `records`. */
export function pax(records, type = 'x') {
  const lines = Object.entries(records).map(([k, v]) => {
    const body = ` ${k}=${v}\n`
    let len = Buffer.byteLength(body)
    while (`${len}`.length + Buffer.byteLength(body) !== len)
      len = `${len}`.length + Buffer.byteLength(body)
    return `${len}${body}`
  })
  return entry({ name: 'PaxHeader', type, data: lines.join('') })
}

/** A GNU long name (`L`) or long link name (`K`) record for the next member. */
export function gnuLong(value, type = 'L') {
  return entry({ name: '././@LongLink', type, data: `${value}\0` })
}

/** Gzip the members plus the two end-of-archive zero blocks. @param {Buffer[]} members */
export function tgz(members) {
  return gzipSync(Buffer.concat([...members, Buffer.alloc(1024)]))
}

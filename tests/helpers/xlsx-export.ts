/** A minimal real XLSX export (a deflate ZIP) for fixtures that serve a record as binary document data. */
import { crc32, deflateRawSync } from 'node:zlib'

const u16 = (v: number): Buffer => Buffer.from([v & 255, (v >> 8) & 255])
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0)
  return b
}
/** A deflate ZIP of `files` (local headers, central directory, EOCD). */
export function zip(files: readonly { readonly name: string; readonly data: string }[]): Buffer {
  const locals: Buffer[] = [],
    cds: Buffer[] = []
  let offset = 0
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8'),
      data = Buffer.from(f.data, 'utf8'),
      body = deflateRawSync(data)
    const common = [u16(20), u16(0), u16(8), u16(0), u16(0), u32(crc32(data))]
    const sizes = [u32(body.length), u32(data.length)]
    const lfh = Buffer.concat([
      u32(0x04034b50),
      ...common,
      ...sizes,
      u16(name.length),
      u16(0),
      name,
    ])
    const tail = [u16(name.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(offset), name]
    cds.push(Buffer.concat([u32(0x02014b50), u16(20), ...common, ...sizes, ...tail]))
    locals.push(lfh, body)
    offset += lfh.length + body.length
  }
  const cd = Buffer.concat(cds),
    n = u16(files.length)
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
/** An XLSX workbook whose one sheet has header row `cols` and one data row `cells` (shared strings). */
export function xlsx(cols: readonly string[], cells: readonly string[]): Buffer {
  const strings = [...cols, ...cells].map(s => `<si><t>${s}</t></si>`).join('')
  return zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'xl/sharedStrings.xml', data: `<sst>${strings}</sst>` },
    { name: 'xl/worksheets/sheet1.xml', data: '<worksheet><sheetData/></worksheet>' },
  ])
}

/**
 * The regular files in a tar stream of the engine (`layer: runtime`), each with its first bytes. The engine writes the
 * headers, but the names in them are the lab's: they are only ever compared or sent back to the engine as JSON or as a
 * query value.
 */

export interface TarFile {
  readonly path: string
  readonly start: Buffer
}

const BLOCK = 512

const field = (header: Buffer, at: number, size: number): string => {
  const raw = header.subarray(at, at + size)
  const end = raw.indexOf(0)
  return raw.subarray(0, end < 0 ? size : end).toString('utf8')
}

/** A size field: octal text, or big-endian binary when its first bit is set. */
function sizeOf(header: Buffer): number {
  const raw = header.subarray(124, 136)
  const size =
    ((raw[0] ?? 0) & 0x80) === 0
      ? Number.parseInt(field(header, 124, 12).trim() || '0', 8)
      : Number(BigInt(`0x${raw.subarray(1).toString('hex')}`))
  if (!Number.isSafeInteger(size) || size < 0) throw new Error('a tar entry has no readable size')
  return size
}

/** The records of an extended header: `<length> <key>=<value>\n`, each length counting its whole record. */
function paxRecords(body: Buffer): ReadonlyMap<string, string> {
  const records = new Map<string, string>()
  let at = 0
  while (at < body.length) {
    const space = body.indexOf(0x20, at)
    const length = Number(body.subarray(at, space).toString('latin1'))
    if (space < 0 || !Number.isSafeInteger(length) || length <= space - at)
      throw new Error('a tar extended header is not in its form')
    const record = body.subarray(space + 1, at + length - 1).toString('utf8')
    const eq = record.indexOf('=')
    records.set(record.slice(0, eq), record.slice(eq + 1))
    at += length
  }
  return records
}

/**
 * Every regular file of `stream` with the first `keep` bytes of it, in the archive's order. Reads the stream to its end, or
 * closes it when the caller stops earlier or an entry is broken: the engine answers nothing else about a container, not
 * even whether it runs, while an archive of it is still open.
 */
export async function* tarFiles(
  stream: AsyncIterable<Buffer>,
  keep: number,
): AsyncGenerator<TarFile> {
  const chunks = stream[Symbol.asyncIterator]()
  try {
    yield* filesOf(chunks, keep)
  } finally {
    await chunks.return?.()
  }
}

async function* filesOf(chunks: AsyncIterator<Buffer>, keep: number): AsyncGenerator<TarFile> {
  let rest: Buffer = Buffer.alloc(0)
  /** Takes `size` bytes off the stream and returns the first `wanted` of them, null at the stream's end. */
  const take = async (size: number, wanted: number): Promise<Buffer | null> => {
    const kept: Buffer[] = []
    let missing = wanted
    for (let left = size; left > 0;) {
      if (rest.length === 0) {
        const next = await chunks.next()
        if (next.done === true) {
          if (left === size) return null
          throw new Error('a tar stream ended inside an entry')
        }
        rest = next.value
        continue
      }
      const part = rest.subarray(0, left)
      if (missing > 0) kept.push(part.subarray(0, missing))
      missing -= part.length
      left -= part.length
      rest = rest.subarray(part.length)
    }
    return Buffer.concat(kept)
  }
  let pax: ReadonlyMap<string, string> = new Map()
  let longName: string | null = null
  for (;;) {
    const header = await take(BLOCK, BLOCK)
    if (header === null) return
    if (header.every(byte => byte === 0)) continue // the end marker, then padding
    const type = String.fromCharCode(header[156] ?? 0)
    const paxSize = pax.get('size')
    const size = paxSize === undefined ? sizeOf(header) : Number(paxSize)
    // Only a file has contents; a hard link's size, when set, is that of the file it names.
    const stored = '\0' + '07xgLK'
    const bodySize = stored.includes(type) ? size : 0
    const extended = type === 'x' || type === 'L'
    const body = bodySize === 0 ? Buffer.alloc(0) : await take(bodySize, extended ? size : keep)
    const padding = (BLOCK - (bodySize % BLOCK)) % BLOCK
    if (body === null || (padding > 0 && (await take(padding, 0)) === null))
      throw new Error('a tar stream ended inside an entry')
    if (type === 'x') pax = paxRecords(body)
    else if (type === 'L') longName = field(body, 0, body.length)
    else if (type !== 'g' && type !== 'K') {
      const prefix = field(header, 257, 5) === 'ustar' ? field(header, 345, 155) : ''
      const short = field(header, 0, 100)
      const path = pax.get('path') ?? longName ?? (prefix === '' ? short : `${prefix}/${short}`)
      if (type === '0' || type === '\0' || type === '7') yield { path, start: body }
      pax = new Map()
      longName = null
    }
  }
}

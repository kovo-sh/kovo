/**
 * Fresh text primary keys for `DbPlant.insertOwned` (`layer: runtime`, `db-plant-insert.ts` sibling). An app that
 * decodes its own keys (a uuid column type, `xid.FromString`) fails on a row keyed in another grammar, so the plant
 * mints the published grammar the table's smallest AND largest existing key both parse as. Only the table's own rows
 * are evidence: an empty table, mixed or free-text keys take the plant's own `kovo_pk_<16hex>` (never a guess from a
 * declared length or another table).
 */
import { randomBytes, randomUUID } from 'node:crypto'
import type { DbSchemaGraph } from './db-plant.ts'
import { type KeyBounds, type KeyBoundsRead, singlePkOf } from './db-plant-reads.ts'

/**
 * `hex32` an undashed uuid, `uuid36` an RFC 9562 hyphenated one, `xid20` a 12-byte `xid` (4-byte big-endian unix
 * seconds + 8 bytes) in lowercase unpadded base32hex, `prefixed` the plant's own key.
 */
export type TextKeyShape = 'hex32' | 'uuid36' | 'xid20' | 'prefixed'

const XID_ALPHABET = '0123456789abcdefghijklmnopqrstuv'
const XID_BYTES = 12
const XID_LENGTH = 20
/** 20 base32hex chars carry 100 bits: the 96 of the `xid`, then 4 zero pad bits. */
const XID_PAD_BITS = 4n

/** A fresh `xid`: the current unix second, then 8 random bytes (its machine / pid / counter slots). */
function mintXid(): string {
  const bytes = Buffer.alloc(XID_BYTES)
  bytes.writeUInt32BE(Math.floor(Date.now() / 1000))
  randomBytes(XID_BYTES - 4).copy(bytes, 4)
  const bits = BigInt(`0x${bytes.toString('hex')}`) << XID_PAD_BITS
  return bits.toString(32).padStart(XID_LENGTH, '0')
}

/** Whether `xid.FromString` accepts `v` (zero pad bits), an all-decimal run (a numeric text key) excepted. */
function isXid(v: string): boolean {
  const chars = [...v]
  if (chars.length !== XID_LENGTH || !chars.every(ch => XID_ALPHABET.includes(ch))) return false
  if (XID_ALPHABET.indexOf(chars[XID_LENGTH - 1]!) % 2 ** Number(XID_PAD_BITS) !== 0) return false
  return chars.some(ch => ch > '9')
}

export function mintTextKey(shape: TextKeyShape): string {
  switch (shape) {
    case 'hex32':
      return randomUUID().replaceAll('-', '')
    case 'uuid36':
      return randomUUID()
    case 'xid20':
      return mintXid()
    case 'prefixed':
      return `kovo_pk_${randomBytes(8).toString('hex')}`
    default:
      return assertNever(shape)
  }
}

const HEX_DIGITS = '0123456789abcdefABCDEF'
const UUID_GROUPS = [8, 4, 4, 4, 12]
const isHexRun = (v: string, length: number): boolean =>
  v.length === length && [...v].every(ch => HEX_DIGITS.includes(ch))

/** The grammar one existing key parses as (`prefixed`: none of the published ones). */
function shapeOfKey(v: string): TextKeyShape {
  if (isHexRun(v, 32)) return 'hex32'
  if (isXid(v)) return 'xid20'
  const groups = v.split('-')
  const isUuid =
    groups.length === UUID_GROUPS.length && groups.every((g, i) => isHexRun(g, UUID_GROUPS[i]!))
  return isUuid ? 'uuid36' : 'prefixed'
}

function shapeOfBounds({ lo, hi }: KeyBounds): TextKeyShape {
  if (lo === null || hi === null) return 'prefixed'
  const shape = shapeOfKey(lo)
  return shape === shapeOfKey(hi) ? shape : 'prefixed'
}

/** The fresh-key shape of each of `tables` whose single primary key is a required text column (one batched read). */
export async function textKeyShapesOf(
  graph: DbSchemaGraph,
  tables: Iterable<string>,
  keyBounds: KeyBoundsRead,
  signal: AbortSignal,
): Promise<ReadonlyMap<string, TextKeyShape>> {
  const specs = [...new Set(tables)].flatMap(table => {
    const column = singlePkOf(graph, table)
    const c = column === null ? undefined : graph.tables.get(table)?.columns.get(column)
    return column !== null && c?.valueClass === 'text' && c.fill === 'required'
      ? [{ table, column }]
      : []
  })
  const bounds = await keyBounds(specs, signal)
  return new Map(specs.map(({ table }, at) => [table, shapeOfBounds(bounds[at]!)]))
}

function assertNever(value: never): never {
  throw new Error(`Unhandled text key shape ${JSON.stringify(value)}`)
}

/**
 * Fresh text primary keys for `DbPlant.insertOwned` (`layer: runtime`, `db-plant-insert.ts` sibling): the shape the
 * table's existing keys share (undashed / hyphenated uuid, or a 20-char `xid`), else the plant's own prefixed key. An
 * app that parses its own key grammar on read (e.g. `xid.FromString`) fails on a key of another grammar, so the plant
 * mints the existing grammar whenever the smallest and the largest existing key both carry it. An empty table whose
 * declared length fixes no grammar inherits a peer grammar over populated single-text-key tables keyed by a column of
 * the same name: first the one structured grammar of its FK-connected component (undirected over declared FKs), else
 * the one structured grammar >= 2 such tables share database-wide. Unstructured keys (a key / value settings table)
 * never veto; two structured grammars mean no inheritance (never guess).
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { type KeyBounds, type KeyBoundsRead, singlePkOf } from './db-plant-reads.ts'
import type { DbColumnSchema, DbSchemaGraph } from './db-plant.ts'

/** A fresh text primary key `kovo_pk_<16hex>`: a key column never holds the canary, and a shorter column refuses. */
const PK_PREFIX = 'kovo_pk_'

/**
 * The shape of a fresh text primary key: `hex32` an undashed uuid (32 hex digits), `uuid36` an RFC 4122 hyphenated
 * uuid, `xid20` a 12-byte `xid` (4-byte big-endian unix seconds + 8 bytes) in lowercase unpadded base32hex, `prefixed`
 * the plant's own `kovo_pk_<16hex>`.
 */
export type TextKeyShape = 'hex32' | 'uuid36' | 'xid20' | 'prefixed'

/** The base32hex alphabet `xid` encodes with (lowercase, unpadded). */
const XID_ALPHABET = '0123456789abcdefghijklmnopqrstuv'
const XID_BYTES = 12
const XID_LENGTH = 20

/** `bytes` (12) as an `xid` string: 96 bits read 5 at a time, the last char carrying 1 bit + 4 zero pad bits. */
function encodeXid(bytes: Uint8Array): string {
  if (bytes.length !== XID_BYTES) throw new Error(`lab db plant: an xid is ${XID_BYTES} bytes`)
  let out = ''
  let acc = 0
  let bits = 0
  for (const byte of bytes) {
    acc = (acc << 8) | byte
    bits += 8
    while (bits >= 5) {
      bits -= 5
      out += XID_ALPHABET[(acc >> bits) & 0x1f]
      acc &= (1 << bits) - 1
    }
  }
  return bits > 0 ? out + XID_ALPHABET[(acc << (5 - bits)) & 0x1f] : out
}

/** A fresh `xid`: the current unix second (big-endian) then 8 random bytes (machine / pid / counter slots). */
function mintXid(): string {
  const bytes = new Uint8Array(XID_BYTES)
  new DataView(bytes.buffer).setUint32(0, Math.floor(Date.now() / 1000) >>> 0)
  bytes.set(randomBytes(XID_BYTES - 4), 4)
  return encodeXid(bytes)
}

/**
 * Whether `v` is an `xid` string: 20 chars of the lowercase base32hex alphabet whose last char's 4 pad bits are zero
 * (what `xid.FromString` accepts), and not an all-decimal run (a numeric text key, not an `xid`).
 */
function isXid(v: string): boolean {
  if (v.length !== XID_LENGTH || ![...v].every(ch => XID_ALPHABET.includes(ch))) return false
  if ((XID_ALPHABET.indexOf(v[XID_LENGTH - 1]!) & 0x0f) !== 0) return false
  return ![...v].every(ch => ch >= '0' && ch <= '9')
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
      return `${PK_PREFIX}${randomBytes(8).toString('hex')}`
    default:
      return assertNever(shape)
  }
}

const HEX_DIGITS = '0123456789abcdefABCDEF'
const isHexRun = (v: string, length: number): boolean =>
  v.length === length && [...v].every(ch => HEX_DIGITS.includes(ch))

/** A structured text key grammar (the plant's own prefixed key is none). */
type KeyGrammar = Exclude<TextKeyShape, 'prefixed'>

/** The textual key grammar of `v` (32 hex digits, RFC 4122 8-4-4-4-12 hex groups, or an `xid`), else null. */
function keyGrammarOf(v: string): KeyGrammar | null {
  if (isHexRun(v, 32)) return 'hex32'
  if (isXid(v)) return 'xid20'
  const groups = v.split('-')
  const lengths = [8, 4, 4, 4, 12]
  if (groups.length === lengths.length && groups.every((g, i) => isHexRun(g, lengths[i]!)))
    return 'uuid36'
  return null
}

/** What one table's existing keys show: no row, the one grammar its smallest and largest key share, or neither. */
type SampledKeys =
  | { readonly kind: 'empty' }
  | { readonly kind: 'grammar'; readonly grammar: KeyGrammar }
  | { readonly kind: 'unstructured' }

function sampledKeysOf(bounds: KeyBounds): SampledKeys {
  const samples = [bounds.lo, bounds.hi].filter((v): v is string => v !== null)
  if (samples.length === 0) return { kind: 'empty' }
  const grammars = new Set(samples.map(keyGrammarOf))
  const [only] = grammars
  return grammars.size === 1 && only !== null && only !== undefined
    ? { kind: 'grammar', grammar: only }
    : { kind: 'unstructured' }
}

/** A populated-or-empty single-text-key table's sampled keys, under its key column's name. */
interface KeyPeer {
  readonly table: string
  readonly column: string
  readonly sampled: SampledKeys
}

/** What a set of peers' structured keys agree on: no structured peer, one grammar (over `tables` peers), or two. */
type PeerAgreement =
  | { readonly kind: 'none' }
  | { readonly kind: 'agreed'; readonly grammar: KeyGrammar; readonly tables: number }
  | { readonly kind: 'conflict' }

function agreementOf(peers: readonly KeyPeer[]): PeerAgreement {
  let grammar: KeyGrammar | null = null
  let tables = 0
  for (const { sampled } of peers) {
    switch (sampled.kind) {
      case 'empty':
      case 'unstructured':
        break
      case 'grammar':
        if (grammar !== null && grammar !== sampled.grammar) return { kind: 'conflict' }
        grammar = sampled.grammar
        tables += 1
        break
      default:
        return assertNever(sampled)
    }
  }
  return grammar === null ? { kind: 'none' } : { kind: 'agreed', grammar, tables }
}

/** Database-wide inheritance needs this many populated structured tables to agree (one lone table is no grammar). */
const DB_WIDE_MIN_AGREEING_TABLES = 2

/** Each table's FK-connected component (undirected over declared single-column FKs), as a representative table. */
function fkComponentsOf(graph: DbSchemaGraph): (table: string) => string {
  const parent = new Map<string, string>()
  const find = (t: string): string => {
    let root = t
    while (parent.has(root) && parent.get(root) !== root) root = parent.get(root)!
    for (let at = t; at !== root;) {
      const next = parent.get(at)!
      parent.set(at, root)
      at = next
    }
    return root
  }
  for (const [table, schema] of graph.tables)
    for (const fk of schema.foreignKeys) {
      const [a, b] = [find(table), find(fk.refTable)]
      if (a !== b) parent.set(a, b)
    }
  return find
}

/**
 * The structured grammar an empty `table` (key column `column`) inherits from populated `pool` tables keyed by a
 * same-named column: its FK component's one structured grammar, else (no structured FK peer) the one grammar >= 2
 * tables share database-wide; two structured grammars at either step, or too few tables: null.
 */
function inheritedKeyGrammar(
  table: string,
  column: string,
  pool: readonly KeyPeer[],
  componentOf: (table: string) => string,
): KeyGrammar | null {
  const sameKey = pool.filter(p => p.table !== table && p.column === column)
  const component = componentOf(table)
  const linked = agreementOf(sameKey.filter(p => componentOf(p.table) === component))
  switch (linked.kind) {
    case 'agreed':
      return linked.grammar
    case 'conflict':
      return null
    case 'none': {
      const wide = agreementOf(sameKey)
      return wide.kind === 'agreed' && wide.tables >= DB_WIDE_MIN_AGREEING_TABLES
        ? wide.grammar
        : null
    }
    default:
      return assertNever(linked)
  }
}

/** The grammar an empty column's declared length fixes (an undashed / hyphenated uuid), else null. */
const declaredGrammarOf = (c: DbColumnSchema): KeyGrammar | null =>
  c.maxLength === 32 ? 'hex32' : c.maxLength === 36 ? 'uuid36' : null

/** Whether the column's shape rests on an inherited grammar: an empty text table its declared length leaves open. */
const needsInherited = (c: DbColumnSchema, bounds: KeyBounds): boolean =>
  c.valueClass === 'text' && sampledKeysOf(bounds).kind === 'empty' && declaredGrammarOf(c) === null

/**
 * A text / uuid key column's fresh-key shape: the key grammar both the smallest and the largest existing key share;
 * with no row, the declared length of an undashed (32) / hyphenated (36) uuid, else (a text column) the `inherited`
 * peer grammar when it fits; anything else the plant's own prefixed key (a `uuid` column, whose text form the engine or app
 * fixes, an RFC 4122 hyphenated uuid instead).
 */
export function textKeyShapeOf(
  c: DbColumnSchema,
  bounds: KeyBounds,
  inherited: KeyGrammar | null,
): TextKeyShape {
  const otherwise = c.valueClass === 'uuid' ? 'uuid36' : 'prefixed'
  const sampled = sampledKeysOf(bounds)
  switch (sampled.kind) {
    case 'grammar':
      return sampled.grammar === 'xid20' && c.valueClass === 'uuid' ? otherwise : sampled.grammar
    case 'unstructured':
      return otherwise
    case 'empty': {
      const declared = declaredGrammarOf(c)
      if (declared !== null) return declared
      const fits =
        inherited !== null && (c.maxLength === null || c.maxLength >= keyLength(inherited))
      return c.valueClass === 'text' && fits ? inherited : otherwise
    }
    default:
      return assertNever(sampled)
  }
}

/**
 * Each of `columns`' tables' (single text / uuid key column) fresh-key shape: ONE batched key-bounds read of them, and
 * only when an empty text table needs an inherited grammar, ONE more of every other single-text-key table.
 */
export async function textKeyShapesOf(
  graph: DbSchemaGraph,
  columns: ReadonlyMap<string, DbColumnSchema & { readonly name: string }>,
  keyBounds: KeyBoundsRead,
  signal: AbortSignal,
): Promise<Map<string, TextKeyShape>> {
  const tables = [...columns.keys()]
  const read = await keyBounds(
    tables.map(table => ({ table, column: columns.get(table)!.name })),
    signal,
  )
  const bounds = new Map(tables.map((table, at) => [table, read[at]!]))
  const inheriting = tables.filter(table => needsInherited(columns.get(table)!, bounds.get(table)!))
  const inherited = new Map<string, KeyGrammar | null>()
  if (inheriting.length > 0) {
    const others = [...graph.tables.keys()].flatMap(table => {
      const pk = singlePkOf(graph, table)
      const text = pk !== null && graph.tables.get(table)!.columns.get(pk)?.valueClass === 'text'
      return text && !bounds.has(table) ? [{ table, column: pk }] : []
    })
    const otherBounds = await keyBounds(others, signal)
    const pool: KeyPeer[] = [
      ...tables
        .filter(table => columns.get(table)!.valueClass === 'text')
        .map(table => ({
          table,
          column: columns.get(table)!.name,
          sampled: sampledKeysOf(bounds.get(table)!),
        })),
      ...others.map((spec, at) => ({ ...spec, sampled: sampledKeysOf(otherBounds[at]!) })),
    ]
    const componentOf = fkComponentsOf(graph)
    for (const table of inheriting)
      inherited.set(table, inheritedKeyGrammar(table, columns.get(table)!.name, pool, componentOf))
  }
  return new Map(
    tables.map(table => [
      table,
      textKeyShapeOf(columns.get(table)!, bounds.get(table)!, inherited.get(table) ?? null),
    ]),
  )
}

export function keyLength(shape: TextKeyShape): number {
  switch (shape) {
    case 'hex32':
      return 32
    case 'uuid36':
      return 36
    case 'xid20':
      return XID_LENGTH
    case 'prefixed':
      return PK_PREFIX.length + 16
    default:
      return assertNever(shape)
  }
}

function assertNever(value: never): never {
  throw new Error(`lab db plant: unexpected ${String(value)}`)
}

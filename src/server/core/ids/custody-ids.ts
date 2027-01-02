/**
 * Single authoritative minting module for the custody identifier brands (`RunFolder`, `SessionId`, `ArtifactId`,
 * `BlobRef`) declared in `src/shared/brands.ts` (owner registry: `scripts/brand-registry.json`). These ids become
 * filesystem segments (`agent-sessions/<sessionId>.sqlite`, `artifacts/<runId>/<bucket>/<id>.txt`), so every
 * path builder parses them here first.
 *
 * Parsing is fail-closed: a raw value becomes a brand only when it is a single printable token from the custody
 * id alphabet. Empty / whitespace / control characters, path separators or traversal segments, and
 * `METHOD /path`-shaped operation strings are all rejected (`null`), so an id can never double as a filesystem
 * path fragment or an operation key.
 */
import type {
  ArtifactId,
  BlobRef,
  ExchangeId,
  RunFolder,
  SessionId,
} from '../../../shared/brands.ts'
import { creditReading, parseWireJsonText } from '../json/wire-json.ts'

/** One token of the custody alphabet, 1..256 chars, starting with an alphanumeric (never `.`/`..`). */
const CUSTODY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@+=-]{0,255}$/
/** Content-addressed artifact blob id (`blob-<sha256 hex>`), the only accepted `BlobRef` shape. */
const BLOB_REF_RE = /^blob-[0-9a-f]{64}$/
/** Opaque exchange custody key (never a filesystem segment): non-blank, unpadded, no control chars. */
const EXCHANGE_ID_RE =
  /^[^\s\u0000-\u001f\u007f](?:[^\u0000-\u001f\u007f]*[^\s\u0000-\u001f\u007f])?$/u

/**
 * Validates one custody id token. Rejects non-strings, surrounding whitespace (never silently trimmed: a
 * padded id is a different id), any `..` run (traversal-shaped even without a separator), and anything outside
 * the custody alphabet (which excludes `/`, `\`, spaces, NUL and every other control character).
 */
function validCustodyToken(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  if (!CUSTODY_ID_RE.test(raw)) return null
  if (raw.includes('..')) return null
  return raw
}

export function parseRunId(raw: unknown): RunFolder | null {
  const token = validCustodyToken(raw)
  return token === null ? null : (token as RunFolder)
}

export function parseSessionId(raw: unknown): SessionId | null {
  const token = validCustodyToken(raw)
  return token === null ? null : (token as SessionId)
}

export function parseArtifactId(raw: unknown): ArtifactId | null {
  const token = validCustodyToken(raw)
  return token === null ? null : (token as ArtifactId)
}

/** Accepts only a content-addressed `blob-<64 lowercase hex>` artifact blob id. */
export function parseBlobRef(raw: unknown): BlobRef | null {
  if (typeof raw !== 'string' || !BLOB_REF_RE.test(raw)) return null
  return raw as BlobRef
}

/** Parses a `HostFactLog` exchange id (route-derived characters allowed, unlike filesystem custody ids). */
export function parseExchangeId(raw: unknown): ExchangeId | null {
  if (typeof raw !== 'string' || !EXCHANGE_ID_RE.test(raw)) return null
  return raw as ExchangeId
}

/** Fail-closed `ExchangeId` for recording a host fact: an invalid exchange id is never keyed. */
export function mintExchangeId(raw: unknown): ExchangeId {
  const id = parseExchangeId(raw)
  if (id === null) throw new TypeError('ExchangeId: invalid exchange id (fail-closed).')
  return id
}

// ---- AUDIT20 PR3: the host DB row key of a composite primary key ----
// One canonical spelling shared by the host's DB row reader (`runtime/lab`) and the kernel's DB row diff: a composite
// key spells `[[column, spelling], ...]` (JSON) in the catalog's declared key order, so two reads of one row always
// spell one key and no component can be confused with another. A single-column key keeps its own spelling.

/** One composite primary-key component: its catalog column and the cell's spelling. */
export type DbRowKeyComponent = readonly [column: string, spelling: string]

/** The canonical row key of a composite primary key (`components` in the catalog's declared key order). */
export function compositeRowPk(components: readonly DbRowKeyComponent[]): string {
  return JSON.stringify(components.map(([column, spelling]) => [column, spelling]))
}

/**
 * The components of a canonical `compositeRowPk` key (two or more `[column, spelling]` pairs, decoded losslessly and
 * re-encoded byte-for-byte), or `null` for any other spelling (a single-column key, or a non-canonical one).
 */
export function compositePkComponents(pk: string): readonly DbRowKeyComponent[] | null {
  if (!pk.startsWith('[[')) return null
  const reading = creditReading(parseWireJsonText(pk))
  if (reading === null || !Array.isArray(reading.value) || reading.value.length < 2) return null
  const pairs: DbRowKeyComponent[] = []
  for (const pair of reading.value as unknown[]) {
    if (!Array.isArray(pair) || pair.length !== 2) return null
    const [column, spelling] = pair as unknown[]
    if (typeof column !== 'string' || typeof spelling !== 'string') return null
    pairs.push([column, spelling])
  }
  return compositeRowPk(pairs) === pk ? pairs : null
}

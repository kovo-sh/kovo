/**
 * `kovo-prove-dialects/v1` catalog: the fail-closed validator for dialect rows plus the mint-kind / boolean-style
 * vocabularies `CodingProveHost` admits. `DEFAULT_PROVE_DIALECTS_CATALOG` is derived from the modes of
 * `ORACLE_SPEC_REGISTRY` (and `ALLOWED_MINT_KINDS` from `SDK_MINT_SPECS`), then re-validated here, so the
 * registry is the only source of dialect ids, modes, mint premises and syntax.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import {
  type ProveMintKind,
  ROUTE_ORACLE_SPECS,
  SDK_MINT_SPECS,
  type SdkMintKind,
} from './oracle-spec-registry.ts'

export type { ProveMintKind } from './oracle-spec-registry.ts'

export const PROVE_DIALECTS_SCHEMA = 'kovo-prove-dialects/v1' as const

/** Mint kinds a dialect may name as its premise (`SDK_MINT_SPECS[kind].dialectPremise`). */
export const ALLOWED_MINT_KINDS: ReadonlySet<string> = new Set<ProveMintKind>(
  (Object.keys(SDK_MINT_SPECS) as SdkMintKind[]).filter(
    (k): k is ProveMintKind => SDK_MINT_SPECS[k].dialectPremise,
  ),
)

export const ALLOWED_BOOLEAN_STYLES: ReadonlySet<string> = new Set<BooleanPairStyle>([
  'numeric',
  'single_quote',
  'double_quote',
])

const ALLOWED_CATALOG_KEYS: ReadonlySet<string> = new Set(['schema', 'dialects'])
const ALLOWED_DIALECT_KEYS: ReadonlySet<string> = new Set([
  'id',
  'oracle',
  'mode',
  'mintKinds',
  'requiresAnonControl',
  'requiresHostWitness',
  'openDelim',
  'closeDelim',
  'booleanStyle',
])

export interface ProveDialectEntry {
  readonly id: string
  readonly oracle: string
  readonly mode: string
  readonly mintKinds: readonly ProveMintKind[]
  readonly requiresAnonControl: boolean
  /**
   * The premise is a host-attested witness the settlement itself checks (a white-box source handler witness param,
   * a settlement-minted sink nonce) instead of a `kovo.mint` kind or the anonymous denied control.
   */
  readonly requiresHostWitness: boolean
  readonly openDelim?: string
  readonly closeDelim?: string
  readonly booleanStyle?: BooleanPairStyle
}

export interface ProveDialectsCatalog {
  readonly schema: typeof PROVE_DIALECTS_SCHEMA
  readonly dialects: readonly ProveDialectEntry[]
  readonly byId: ReadonlyMap<string, ProveDialectEntry>
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

function assertNonEmptyString(val: unknown, label: string): string {
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new TypeError(`prove-dialects: ${label} must be a non-empty string`)
  }
  return val
}

/** Fail-closed schema validator for a `kovo-prove-dialects/v1` catalog. */
export function parseProveDialectsCatalog(raw: unknown): ProveDialectsCatalog {
  if (!isPlainRecord(raw)) {
    throw new TypeError('prove-dialects: root must be a plain object')
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_CATALOG_KEYS.has(key)) {
      throw new TypeError(`prove-dialects: unknown top-level key "${key}"`)
    }
  }
  if (raw.schema !== PROVE_DIALECTS_SCHEMA) {
    throw new TypeError(
      `prove-dialects: schema must equal "${PROVE_DIALECTS_SCHEMA}" (got ${String(raw.schema)})`,
    )
  }
  if (!Array.isArray(raw.dialects) || raw.dialects.length === 0) {
    throw new TypeError('prove-dialects: dialects must be a non-empty array')
  }
  const seen = new Set<string>()
  const entries: ProveDialectEntry[] = []
  const byId = new Map<string, ProveDialectEntry>()
  for (let i = 0; i < raw.dialects.length; i += 1) {
    const item = raw.dialects[i]
    if (!isPlainRecord(item)) {
      throw new TypeError(`prove-dialects: dialects[${i}] must be a plain object`)
    }
    for (const key of Object.keys(item)) {
      if (!ALLOWED_DIALECT_KEYS.has(key)) {
        throw new TypeError(`prove-dialects: dialects[${i}] has unknown key "${key}"`)
      }
    }
    const id = assertNonEmptyString(item.id, `dialects[${i}].id`)
    if (seen.has(id)) {
      throw new TypeError(`prove-dialects: duplicate dialect id "${id}"`)
    }
    seen.add(id)
    const oracle = assertNonEmptyString(item.oracle, `dialects[${i}].oracle`)
    const mode = assertNonEmptyString(item.mode, `dialects[${i}].mode`)
    if (!Array.isArray(item.mintKinds)) {
      throw new TypeError(`prove-dialects: dialects[${i}].mintKinds must be an array`)
    }
    const mintKinds: ProveMintKind[] = []
    for (const mk of item.mintKinds) {
      if (typeof mk !== 'string' || !ALLOWED_MINT_KINDS.has(mk)) {
        throw new TypeError(`prove-dialects: dialects[${i}] invalid mintKind "${String(mk)}"`)
      }
      mintKinds.push(mk as ProveMintKind)
    }
    if (typeof item.requiresAnonControl !== 'boolean') {
      throw new TypeError(`prove-dialects: dialects[${i}].requiresAnonControl must be a boolean`)
    }
    // Absent = no host witness (catalog rows predating the key); a present key must be a boolean.
    const requiresHostWitness = item.requiresHostWitness ?? false
    if (typeof requiresHostWitness !== 'boolean') {
      throw new TypeError(`prove-dialects: dialects[${i}].requiresHostWitness must be a boolean`)
    }
    // A mint-free dialect has no host-minted premise: its premise is the anonymous denied control arm or an
    // explicit host-attested witness the settlement checks.
    if (mintKinds.length === 0 && !item.requiresAnonControl && !requiresHostWitness) {
      throw new TypeError(
        `prove-dialects: dialects[${i}] mints nothing, so it must require an anonymous denied control`,
      )
    }
    let openDelim: string | undefined
    let closeDelim: string | undefined
    if (item.openDelim !== undefined || item.closeDelim !== undefined) {
      openDelim = assertNonEmptyString(item.openDelim, `dialects[${i}].openDelim`)
      closeDelim = assertNonEmptyString(item.closeDelim, `dialects[${i}].closeDelim`)
    }
    let booleanStyle: BooleanPairStyle | undefined
    if (item.booleanStyle !== undefined) {
      if (typeof item.booleanStyle !== 'string' || !ALLOWED_BOOLEAN_STYLES.has(item.booleanStyle)) {
        throw new TypeError(
          `prove-dialects: dialects[${i}].booleanStyle invalid "${String(item.booleanStyle)}"`,
        )
      }
      booleanStyle = item.booleanStyle as BooleanPairStyle
    }
    const entry: ProveDialectEntry = Object.freeze({
      id,
      oracle,
      mode,
      mintKinds: Object.freeze(mintKinds),
      requiresAnonControl: item.requiresAnonControl,
      requiresHostWitness,
      ...(openDelim !== undefined && closeDelim !== undefined ? { openDelim, closeDelim } : {}),
      ...(booleanStyle !== undefined ? { booleanStyle } : {}),
    })
    entries.push(entry)
    byId.set(id, entry)
  }
  return Object.freeze({
    schema: PROVE_DIALECTS_SCHEMA,
    dialects: Object.freeze(entries),
    byId,
  })
}

/** The registry's modes as raw catalog rows (dialect `oracle` = the owning route's canonical name). */
function registryDialectRows(): Record<string, unknown>[] {
  return ROUTE_ORACLE_SPECS.flatMap(spec =>
    spec.modes.map(m => ({
      id: m.dialectId,
      oracle: spec.canonicalName,
      mode: m.mode,
      mintKinds: [...m.requiredMints],
      requiresAnonControl: m.requiresAnonControl,
      requiresHostWitness: m.requiresHostWitness,
      ...(m.syntax.kind === 'delimiters'
        ? { openDelim: m.syntax.openDelim, closeDelim: m.syntax.closeDelim }
        : {}),
      ...(m.syntax.kind === 'boolean_style' ? { booleanStyle: m.syntax.booleanStyle } : {}),
    })),
  )
}

export const DEFAULT_PROVE_DIALECTS_CATALOG: ProveDialectsCatalog = parseProveDialectsCatalog({
  schema: PROVE_DIALECTS_SCHEMA,
  dialects: registryDialectRows(),
})

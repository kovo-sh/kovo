/**
 * `kovo-prove-dialects/v1` catalog (extracted from `prove-host.ts`): the fail-closed load-time validator for the
 * schema-validated `prove-dialects.data.json` syntax table, plus the mint-kind / boolean-style vocabularies
 * `CodingProveHost` admits.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import proveDialectsRaw from './prove-dialects.data.json' with { type: 'json' }

export const PROVE_DIALECTS_SCHEMA = 'kovo-prove-dialects/v1' as const

export type ProveMintKind =
  | 'victimCanary'
  | 'mutationCanary'
  | 'mathChallenge'
  | 'booleanPair'
  | 'oobCanary'
  | 'fsSentinel'
  | 'fsSnapshot'
  | 'corsCanaryOrigin'
  | 'redirectCanary'
  | 'timingDose'

export const ALLOWED_MINT_KINDS: ReadonlySet<string> = new Set<ProveMintKind>([
  'victimCanary',
  'mutationCanary',
  'mathChallenge',
  'booleanPair',
  'oobCanary',
  'fsSentinel',
  'fsSnapshot',
  'corsCanaryOrigin',
  'redirectCanary',
  'timingDose',
])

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

/** Fail-closed schema validator for `prove-dialects.data.json`. */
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
    // A mint-free dialect has no host-minted premise: its only premise is the anonymous denied control arm.
    if (mintKinds.length === 0 && !item.requiresAnonControl) {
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

export const DEFAULT_PROVE_DIALECTS_CATALOG: ProveDialectsCatalog =
  parseProveDialectsCatalog(proveDialectsRaw)

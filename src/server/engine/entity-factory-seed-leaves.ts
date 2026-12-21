/**
 * Seed-leaf classifiers of `RunEntityFactory` (pure, zero transport, zero word lists): which writable request-body
 * slot of a replayed create may carry a fresh host canary.
 *
 * Entity refs / FKs (id-keyed fields or opaque id-shaped values), URLs and paths, emails, numerals, boolean / null
 * literals and timestamps are never seed slots (`seedRejection`): overwriting them turns the replayed create into a
 * 4xx. Closed-set code literals (`OIDC`, `in_progress`, `inProgress`) are never seeded either (`isClosedSetLeaf`), and
 * a leaf nested inside a child object that carries its own id (`items.0.headline` beside `items.0.id`) binds the
 * CHILD id, never the created root entity (`isNestedUnderOwnIdObject`).
 *
 * GraphQL slots are classified structurally: a quoted inline argument literal is String-typed (enum literals are
 * unquoted), and a `variables` value that is not a legal GraphQL Name can never be an enum value.
 *
 * DEL-LEGACY W2A-2: relocated from the retired witness compiler (`verify/compiler/trace-witness-{seed-slots,
 * slot-key,target-alignment}.ts`); the entity factory is the sole remaining consumer.
 */
import type { SlotNode } from '../protocol/slot-codec.ts'
import {
  baselineIdKeyKind,
  isValidBaselineId,
  TENANCY_MUT_CANARY_RE,
} from '../verify/inline/live-tenancy-baseline-helpers.ts'
import {
  asciiLower,
  everyChar,
  isAsciiAlnum,
  isAsciiDigit,
  isAsciiLetter,
  isAsciiLower,
  isAsciiUpper,
  isNonEmptyRun,
  isSpaceChar,
  isUrlSafeChar,
  isWordChar,
  leadingRun,
  someChar,
  type CharTest,
} from '../core/text/ascii-chars.ts'

// kovo-cap: render:longest single-token value treated as a closed-set (enum-shaped) slot value
const ENUM_TOKEN_CHARS = 32
// kovo-cap: render:fewest separator-joined segments of a free-text slug (`kovo-ub-org-a-task`); shorter lower-case
// tokens (`in_progress`, `high`) stay closed-set enum literals
const SLUG_MIN_SEGMENTS = 3
/** Separators that join the segments of one code token (`READ_WRITE`, `in_progress`, `a.b`, `ns:key`, `kebab-case`). */
const isTokenSeparator: CharTest = ch => ch === '_' || ch === '.' || ch === ':' || ch === '-'
/** Segments of `v` split on every token separator (empty segments kept, like `String#split`). */
function tokenSegments(v: string): string[] {
  const out: string[] = []
  let start = 0
  for (let i = 0; i < v.length; i++) {
    if (isTokenSeparator(v[i])) {
      out.push(v.slice(start, i))
      start = i + 1
    }
  }
  out.push(v.slice(start))
  return out
}
/** Separator-joined token whose every segment is a non-empty run of `segChar` (`OIDC`, `READ_WRITE`, `in_progress`). */
const isJoinedToken = (v: string, segChar: CharTest): boolean =>
  tokenSegments(v).every(seg => isNonEmptyRun(seg, segChar))
const isUpperOrDigit: CharTest = ch => isAsciiUpper(ch) || isAsciiDigit(ch)
const isLowerOrDigit: CharTest = ch => isAsciiLower(ch) || isAsciiDigit(ch)
/** A single camelCase token (`inProgress`, `openText`): lowercase-led ASCII alphanumerics with >= 1 uppercase hump. */
const isCamelToken = (v: string): boolean =>
  isAsciiLower(v[0]) && everyChar(v, isAsciiAlnum) && someChar(v, isAsciiUpper)
/** RFC 3986 `scheme ":" "//"` authority prefix (`https://`, `git+ssh://`). */
const isUrlSchemeChar: CharTest = ch => isAsciiAlnum(ch) || ch === '+' || ch === '.' || ch === '-'
function isUrlOrPath(v: string): boolean {
  if (v.startsWith('/') || asciiLower(v.slice(0, 4)) === 'www.') return true
  if (!isAsciiLetter(v[0])) return false
  return v.startsWith('://', 1 + leadingRun(v, isUrlSchemeChar, 1))
}
/** `local@domain.tld` shape: one `@`, no whitespace, a non-empty local part and a dot strictly inside the domain. */
function isEmail(v: string): boolean {
  const at = v.indexOf('@')
  if (at < 1 || v.indexOf('@', at + 1) >= 0 || someChar(v, isSpaceChar)) return false
  return v.slice(at + 2, -1).includes('.')
}
/** Signed integer or `.` / `,` grouped numeral (`-12`, `1,000.50`). */
function isNumeral(v: string): boolean {
  const unsigned = v[0] === '-' || v[0] === '+' ? v.slice(1) : v
  return unsigned
    .split('.')
    .flatMap(part => part.split(','))
    .every(seg => isNonEmptyRun(seg, isAsciiDigit))
}
/** Scalar literal spellings that are never free text (ASCII case-insensitive). */
const SCALAR_LITERALS: Readonly<Record<'true' | 'false' | 'null' | 'undefined' | 'nan', true>> = {
  true: true,
  false: true,
  null: true,
  undefined: true,
  nan: true,
}
const isScalarLiteral = (v: string): boolean => Object.hasOwn(SCALAR_LITERALS, asciiLower(v))
/** Digits at `[from, to)` of `v`. */
const digitsAt = (v: string, from: number, to: number): boolean =>
  isNonEmptyRun(v.slice(from, to), isAsciiDigit)
/** ISO 8601 calendar date `YYYY-MM-DD`, optionally followed by `T`/space `HH:MM` and any non-space tail. */
function isTimestamp(v: string): boolean {
  if (
    v.length < 10 ||
    !digitsAt(v, 0, 4) ||
    v[4] !== '-' ||
    !digitsAt(v, 5, 7) ||
    v[7] !== '-' ||
    !digitsAt(v, 8, 10)
  )
    return false
  if (v.length === 10) return true
  return (
    (v[10] === 'T' || v[10] === ' ') &&
    v.length >= 16 &&
    digitsAt(v, 11, 13) &&
    v[13] === ':' &&
    digitsAt(v, 14, 16) &&
    !someChar(v.slice(16), isSpaceChar)
  )
}
/** GraphQL `Name` (spec §2.1.9): a letter or `_`, then letters, digits or `_`. */
const isGraphqlName = (v: string): boolean =>
  (v[0] === '_' || isAsciiLetter(v[0])) && everyChar(v, isWordChar)
/** Host readback / tenancy marker prefixes (`kovo_rb_*` / `kovo_tc_*`). */
const HOST_MARKER_PREFIXES = ['kovo_rb_', 'kovo_tc_'] as const
/** Whole host marker token: a marker prefix, then 16-128 URL-safe characters ending on a word character. */
function isHostMarkerShape(v: string): boolean {
  const prefix = HOST_MARKER_PREFIXES.find(p => v.startsWith(p))
  if (prefix === undefined) return false
  const body = v.slice(prefix.length)
  return (
    body.length >= 16 &&
    body.length <= 128 &&
    everyChar(body, isUrlSafeChar) &&
    isWordChar(body.at(-1))
  )
}
/** Slot-path separators (`body.0.input.ids.0`, `a[0]`, JSON pointer `/a/0`). */
const isSlotSeparator: CharTest = ch => ch === '.' || ch === '/' || ch === '[' || ch === ']'
/** Non-empty segments of a slot path split on every separator run. */
function slotSegments(path: string): string[] {
  const out: string[] = []
  let start = 0
  for (let i = 0; i <= path.length; i++) {
    if (i === path.length || isSlotSeparator(path[i])) {
      if (i > start) out.push(path.slice(start, i))
      start = i + 1
    }
  }
  return out
}
/** Slot location roots of a compiled request template. */
const SLOT_ROOTS: Readonly<Record<'body' | 'query' | 'path' | 'header', true>> = {
  body: true,
  query: true,
  path: true,
  header: true,
}
/** Array index segment of a slot path. */
const isIndexSegment = (seg: string): boolean => isNonEmptyRun(seg, isAsciiDigit)

/**
 * Property key of a slot: the last non-array-index segment after the location root (`body.0.input.tagIds.0` ->
 * `tagIds`), else the final segment when every segment is an index (`body.0` -> `0`).
 */
function slotPropertyKey(slotPath: string): string {
  const all = slotSegments(slotPath)
  const segs =
    !slotPath.startsWith('/') && all.length > 1 && Object.hasOwn(SLOT_ROOTS, all[0]!)
      ? all.slice(1)
      : all
  for (let i = segs.length - 1; i >= 0; i--) if (!isIndexSegment(segs[i]!)) return segs[i]!
  return segs.at(-1) ?? slotPath
}

/**
 * Closed-set literal: an ALL-CAPS token (`OIDC`, `READ_WRITE`) or a short lower-case token of fewer than
 * `SLUG_MIN_SEGMENTS` segments (`high`, `in_progress`). Hyphenated free-text slugs (`kovo-ub-org-a-task`) are NOT enums.
 */
function isEnumShaped(v: string): boolean {
  if (v.length > ENUM_TOKEN_CHARS) return false
  if (isJoinedToken(v, isUpperOrDigit)) return true
  return isJoinedToken(v, isLowerOrDigit) && tokenSegments(v).length < SLUG_MIN_SEGMENTS
}

/** Code-identifier literal (`OIDC`, `READ_WRITE`, `inProgress`): an UPPER_CASE or camelCase single token, never prose. */
export const isIdentifierLiteral = (v: string): boolean =>
  v.length <= ENUM_TOKEN_CHARS && (isJoinedToken(v, isUpperOrDigit) || isCamelToken(v))

/**
 * Closed-set literal of THIS slot (enum-shaped or a camelCase identifier): GraphQL String literals and non-Name variable
 * values are never enum values.
 */
export function isClosedSetLeaf(leaf: SlotNode): boolean {
  const v = String(leaf.value)
  if (leaf.meta?.graphqlInlineArg === true) return false
  if (leaf.meta?.graphqlVariable === true && !isGraphqlName(v)) return false
  return isEnumShaped(v) || isIdentifierLiteral(v)
}

/** A host canary / readback marker the agent wrote into a text field is free text: exactly where it was seeded. */
const isHostMarkerToken = (v: string): boolean =>
  TENANCY_MUT_CANARY_RE.test(v) || isHostMarkerShape(v)

/** Entity-ref value under a non-id key (`project: "prj_a_4410"`, a UUID / cuid): a digit-bearing baseline-id token. */
const isIdShapedValue = (v: string): boolean =>
  isValidBaselineId(v) && someChar(v, isAsciiDigit) && !isHostMarkerToken(v)

type SeedRejection = 'id_ref' | 'url_or_path' | 'email' | 'scalar_literal' | 'timestamp'

const VALUE_REJECTIONS: readonly (readonly [(v: string) => boolean, SeedRejection])[] = [
  [isUrlOrPath, 'url_or_path'],
  [isEmail, 'email'],
  [isNumeral, 'scalar_literal'],
  [isScalarLiteral, 'scalar_literal'],
  [isTimestamp, 'timestamp'],
]

/** Why a body slot can never carry a canary (`null` = free text the host may overwrite without breaking the create). */
export function seedRejection(leaf: SlotNode): SeedRejection | null {
  const v = String(leaf.value).trim()
  if (!v || baselineIdKeyKind(slotPropertyKey(leaf.path)) !== null || isIdShapedValue(v))
    return 'id_ref'
  return VALUE_REJECTIONS.find(([rejects]) => rejects(v))?.[1] ?? null
}

const isSelfIdKey = (k: string): boolean => baselineIdKeyKind(k) === 'self'
const scalarId = (v: unknown): string | null =>
  typeof v === 'string' || typeof v === 'number' ? String(v).trim() || null : null

/**
 * True when a request leaf sits inside a nested object (below the root argument / entity container) whose sibling
 * leaves carry an own `'self'` id key: `body.items.0.headline.default` beside `body.items.0.id`.
 */
export function isNestedUnderOwnIdObject(leaf: SlotNode, leaves: readonly SlotNode[]): boolean {
  const segs = slotSegments(leaf.path)
  // Root container: the location root plus leading positional argument indices (`body`, `body.0`).
  let root = 1
  while (root < segs.length && isIndexSegment(segs[root]!)) root++
  for (let end = segs.length - 1; end > root; end--) {
    const prefix = `${segs.slice(0, end).join('.')}.`
    const hasOwnId = leaves.some(l => {
      if (l === leaf || !l.path.startsWith(prefix)) return false
      const rest = l.path.slice(prefix.length)
      return !someChar(rest, isSlotSeparator) && isSelfIdKey(rest) && scalarId(l.value) !== null
    })
    if (hasOwnId) return true
  }
  return false
}

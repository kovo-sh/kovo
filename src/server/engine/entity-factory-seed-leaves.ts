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

// kovo-cap: render:longest single-token value treated as a closed-set (enum-shaped) slot value
const ENUM_TOKEN_CHARS = 32
// kovo-cap: render:fewest separator-joined segments of a free-text slug (`kovo-ub-org-a-task`); shorter lower-case
// tokens (`in_progress`, `high`) stay closed-set enum literals
const SLUG_MIN_SEGMENTS = 3
const UPPER_TOKEN_RE = /^[A-Z0-9]+(?:[_.:-][A-Z0-9]+)*$/
const LOWER_TOKEN_RE = /^[a-z0-9]+(?:[_.:-][a-z0-9]+)*$/
// @syntactic-regex: identifier grammar — a single camelCase token (`inProgress`, `openText`) is a code literal, never prose.
const CAMEL_TOKEN_RE = /^[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+$/
const URL_OR_PATH_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/|www\.)/i
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const NUMERAL_RE = /^[-+]?\d+(?:[.,]\d+)*$/
const LITERAL_RE = /^(?:true|false|null|undefined|nan)$/i
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}\S*)?$/
const GRAPHQL_NAME_RE = /^[_A-Za-z][_0-9A-Za-z]*$/
// @syntactic-regex: wire-grammar — whole host readback / tenancy marker token (`kovo_rb_*` / `kovo_tc_*`), word-char end.
const HOST_MARKER_TOKEN_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{15,127}\w$/
// @syntactic-regex: wire-grammar — slot-path separators (`body.0.input.ids.0`, `a[0]`, JSON pointer `/a/0`).
const SLOT_SEP_RE = /[./[\]]+/
// @syntactic-regex: wire-grammar — slot location roots of a compiled request template.
const SLOT_ROOT_RE = /^(?:body|query|path|header)$/
// @syntactic-regex: wire-grammar — array index segment of a slot path.
const INDEX_RE = /^\d+$/

/**
 * Property key of a slot: the last non-array-index segment after the location root (`body.0.input.tagIds.0` ->
 * `tagIds`), else the final segment when every segment is an index (`body.0` -> `0`).
 */
function slotPropertyKey(slotPath: string): string {
  const all = slotPath.split(SLOT_SEP_RE).filter(Boolean)
  const segs =
    !slotPath.startsWith('/') && all.length > 1 && SLOT_ROOT_RE.test(all[0]!) ? all.slice(1) : all
  for (let i = segs.length - 1; i >= 0; i--) if (!INDEX_RE.test(segs[i]!)) return segs[i]!
  return segs.at(-1) ?? slotPath
}

/**
 * Closed-set literal: an ALL-CAPS token (`OIDC`, `READ_WRITE`) or a short lower-case token of fewer than
 * `SLUG_MIN_SEGMENTS` segments (`high`, `in_progress`). Hyphenated free-text slugs (`kovo-ub-org-a-task`) are NOT enums.
 */
function isEnumShaped(v: string): boolean {
  if (v.length > ENUM_TOKEN_CHARS) return false
  if (UPPER_TOKEN_RE.test(v)) return true
  return LOWER_TOKEN_RE.test(v) && v.split(/[_.:-]/).length < SLUG_MIN_SEGMENTS
}

/** Code-identifier literal (`OIDC`, `READ_WRITE`, `inProgress`): an UPPER_CASE or camelCase single token, never prose. */
export const isIdentifierLiteral = (v: string): boolean =>
  v.length <= ENUM_TOKEN_CHARS && (UPPER_TOKEN_RE.test(v) || CAMEL_TOKEN_RE.test(v))

/**
 * Closed-set literal of THIS slot (enum-shaped or a camelCase identifier): GraphQL String literals and non-Name variable
 * values are never enum values.
 */
export function isClosedSetLeaf(leaf: SlotNode): boolean {
  const v = String(leaf.value)
  if (leaf.meta?.graphqlInlineArg === true) return false
  if (leaf.meta?.graphqlVariable === true && !GRAPHQL_NAME_RE.test(v)) return false
  return isEnumShaped(v) || isIdentifierLiteral(v)
}

/** A host canary / readback marker the agent wrote into a text field is free text: exactly where it was seeded. */
const isHostMarkerToken = (v: string): boolean =>
  TENANCY_MUT_CANARY_RE.test(v) || HOST_MARKER_TOKEN_RE.test(v)

/** Entity-ref value under a non-id key (`project: "prj_a_4410"`, a UUID / cuid): a digit-bearing baseline-id token. */
const isIdShapedValue = (v: string): boolean =>
  isValidBaselineId(v) && /\d/.test(v) && !isHostMarkerToken(v)

type SeedRejection = 'id_ref' | 'url_or_path' | 'email' | 'scalar_literal' | 'timestamp'

const VALUE_REJECTIONS: readonly (readonly [RegExp, SeedRejection])[] = [
  [URL_OR_PATH_RE, 'url_or_path'],
  [EMAIL_RE, 'email'],
  [NUMERAL_RE, 'scalar_literal'],
  [LITERAL_RE, 'scalar_literal'],
  [TIMESTAMP_RE, 'timestamp'],
]

/** Why a body slot can never carry a canary (`null` = free text the host may overwrite without breaking the create). */
export function seedRejection(leaf: SlotNode): SeedRejection | null {
  const v = String(leaf.value).trim()
  if (!v || baselineIdKeyKind(slotPropertyKey(leaf.path)) !== null || isIdShapedValue(v))
    return 'id_ref'
  return VALUE_REJECTIONS.find(([re]) => re.test(v))?.[1] ?? null
}

const isSelfIdKey = (k: string): boolean => baselineIdKeyKind(k) === 'self'
const scalarId = (v: unknown): string | null =>
  typeof v === 'string' || typeof v === 'number' ? String(v).trim() || null : null

/**
 * True when a request leaf sits inside a nested object (below the root argument / entity container) whose sibling
 * leaves carry an own `'self'` id key: `body.items.0.headline.default` beside `body.items.0.id`.
 */
export function isNestedUnderOwnIdObject(leaf: SlotNode, leaves: readonly SlotNode[]): boolean {
  const segs = leaf.path.split(SLOT_SEP_RE).filter(Boolean)
  // Root container: the location root plus leading positional argument indices (`body`, `body.0`).
  let root = 1
  while (root < segs.length && INDEX_RE.test(segs[root]!)) root++
  for (let end = segs.length - 1; end > root; end--) {
    const prefix = `${segs.slice(0, end).join('.')}.`
    const hasOwnId = leaves.some(l => {
      if (l === leaf || !l.path.startsWith(prefix)) return false
      const rest = l.path.slice(prefix.length)
      return !SLOT_SEP_RE.test(rest) && isSelfIdKey(rest) && scalarId(l.value) !== null
    })
    if (hasOwnId) return true
  }
  return false
}

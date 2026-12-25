/**
 * Structural operation identity for the host coverage ledger and the swarm surfaces: route family, route shape, API
 * namespace and operation protocol.
 *
 * Everything here is structural over the operation (path segment shapes, protocol opIds), never target names, semantic
 * words, or numeric caps, and nothing here ranks work: the model decides what to investigate. Static build-asset
 * exclusion is not decided here: every coverage caller routes through the shared structural classifier
 * (`core/discovery/harvest-route-class.ts`).
 *
 * Pure, synchronous, zero I/O, zero module-level mutable state.
 */
import {
  MULTIPLEXED_OP_ID_PROTOCOLS,
  operationProtocolOpId,
  wireTemplateIdentity,
} from '../../protocol/operation-key.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { OperationProtocol, RouteFamilyKey } from '../ports/surface-types.ts'
import { isPlaceholderSegment, normalizeRouteTemplate } from '../url/route-template.ts'

export const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

const pathOnly = (path: string): string => {
  const cut = path.search(/[?#]/)
  return cut === -1 ? path : path.slice(0, cut)
}

// ---- branded identity constructors (`OperationKey` is minted by `protocol/operation-key.ts`) ------------------

/** Fail-closed: a route family is always an absolute path (optionally `#<protocol>`-marked). */
function toRouteFamilyKey(raw: string): RouteFamilyKey {
  if (!raw.startsWith('/')) throw new TypeError('malformed route family key')
  return raw as RouteFamilyKey
}

// ---- operation protocol identity -----------------------------------------------------------------------------

/** Canonical protocol union lives at the ports boundary (`surface-types.ts`); re-exported for existing importers. */
export type { OperationProtocol }

/** Wire-template identity + protocol opId parsing live in the framework-agnostic `protocol/operation-key.ts`. */
export { operationProtocolOpId, wireTemplateIdentity }

const suffixProtocolOf = (protocolOpId: string): OperationProtocol | undefined =>
  MULTIPLEXED_OP_ID_PROTOCOLS.get(protocolOpId.slice(0, protocolOpId.indexOf(':')))

/**
 * Protocol of an operation from its protocol opId: the explicit `opId` / `#<opId>` template suffix wins (so
 * `POST /page#next-action:<id>` is always `next-action`, never a page POST), else the canonical protocol decoder's opId
 * for a URL-addressed operation (`/api/trpc/<proc>` -> `trpc:<proc>`); anything else is `rest`. Path segment words
 * never imply a protocol.
 */
export function detectOperationProtocol(pathTemplate: string, opId?: string): OperationProtocol {
  const stated = suffixProtocolOf(operationProtocolOpId(pathTemplate, opId))
  if (stated) return stated
  const decoded = decodeProtocolRequest({ method: 'GET', path: pathOnly(pathTemplate) || '/' })
  return suffixProtocolOf(decoded.opId) ?? 'rest'
}

/** Protocols a minted family / namespace key may carry as its trailing `#<protocol>` marker. */
const FAMILY_KEY_PROTOCOLS: ReadonlySet<string> = new Set(MULTIPLEXED_OP_ID_PROTOCOLS.values())

/**
 * `#<protocol>` marker for an operation multiplexed behind its URL by a protocol opId (`''` otherwise). An input
 * that is already a minted family / namespace key (`/page#next-action`, `/graphql#graphql`) keeps its marker, so
 * re-keying a family (focus families, board areas) is idempotent instead of collapsing it into the page family.
 */
const multiplexMarker = (pathTemplate: string, opId: string | undefined): string => {
  const p = suffixProtocolOf(operationProtocolOpId(pathTemplate, opId))
  if (p) return `#${p}`
  const hash = pathTemplate.lastIndexOf('#')
  const keyMarker = hash === -1 ? '' : pathTemplate.slice(hash + 1)
  return FAMILY_KEY_PROTOCOLS.has(keyMarker) ? `#${keyMarker}` : ''
}

// ---- route family / namespace --------------------------------------------------------------------------------

/** API version segment (`v1`, `v2beta`, `v1.2`). */
const VERSION_SEGMENT_RE = /^v\d+(?:[.\w-]*)$/i

/**
 * Template placeholder, or a concrete object identifier per the canonical route normalizer (UUIDs, ULIDs, CUIDs and
 * other opaque tokens, numeric / hex / prefixed ids), so every producer's concrete ids fold into one route family.
 * Digit-bearing static words (`enable-2fa` / `disable-2fa`) stay literal, as in `canonicalLeadOperationKey`: folding
 * them would merge distinct writes into one shape.
 */
const isObjectIdSegment = (s: string): boolean =>
  isPlaceholderSegment(s) ||
  normalizeRouteTemplate(`/${s}`, { literalDigitBearingWords: true }) === '/:id'

function segmentsOf(pathTemplate: string): string[] {
  return pathOnly(pathTemplate)
    .split('/')
    .filter(s => s.length > 0)
}

/**
 * Concrete leading segments of a numeric mount (`['app', '2']` for `/app/2/...`), the numeric segment last; empty when
 * the observed routes prove none. Inferred over a whole route set by `observedNumericMountOf` (`core/url/mount-prefix`):
 * one path alone never tells a mount from a record id.
 */
export type NumericMount = readonly string[]
const NO_NUMERIC_MOUNT: NumericMount = []

/** Whether `segments` start with `mount`; a placeholder at the numeric slot is the folded spelling of the same route. */
const isUnderMount = (segments: readonly string[], mount: NumericMount): boolean =>
  segments.length >= mount.length &&
  mount.every((m, i) => {
    const s = segments[i]!
    return s === m || (i === mount.length - 1 && isPlaceholderSegment(s))
  })

/**
 * Route shape: every object-id segment replaced by `{id}` (concrete ids and template syntaxes collapse together),
 * except the leading segments of the observed numeric `mount`, which stay concrete.
 */
export function normalizeRouteShape(
  pathTemplate: string,
  mount: NumericMount = NO_NUMERIC_MOUNT,
): string {
  const segments = segmentsOf(pathTemplate)
  const kept = isUnderMount(segments, mount) ? mount : NO_NUMERIC_MOUNT
  const rest = segments.slice(kept.length).map(s => (isObjectIdSegment(s) ? '{id}' : s))
  return `/${[...kept, ...rest].join('/')}`
}

/**
 * Resource family of a route: the path with every object-id segment removed, so a collection and its per-object
 * routes share one family (`/x/items` and `/x/items/[itemId]`) while nested sub-resources stay distinct. A
 * protocol-multiplexed operation (`#next-action:` / `#gql:` / `#trpc:` / `#jsonrpc:` opId) gets a `#<protocol>`
 * marker, so Server Actions / RPC ops form their own family instead of hiding inside the page's family.
 * `opId` is deliberately required (`undefined` only when the operation's opId already rides in `pathTemplate` or the
 * input is a family key): a multiplexed row (`{ pathTemplate: '/graphql', opId: 'gql:…' }`) keyed without its opId
 * collapses into the transport family and misses its triage rank, so `tsc` flags every call site that drops it.
 */
export function extractRouteFamily(pathTemplate: string, opId: string | undefined): RouteFamilyKey {
  const family = `/${segmentsOf(pathTemplate)
    .filter(s => !isObjectIdSegment(s))
    .join('/')}`
  return toRouteFamilyKey(`${family}${multiplexMarker(pathTemplate, opId)}`)
}

/** API namespace: first segment plus a following version segment (`/api/v1`, `/rest`, `/`), `#<protocol>`-marked. */
export function extractApiNamespace(pathTemplate: string, opId: string | undefined): string {
  const marker = multiplexMarker(pathTemplate, opId)
  const [first, second] = segmentsOf(pathTemplate)
  if (first === undefined || isObjectIdSegment(first)) return `/${marker}`
  return second !== undefined && VERSION_SEGMENT_RE.test(second)
    ? `/${first}/${second}${marker}`
    : `/${first}${marker}`
}

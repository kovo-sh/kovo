/**
 * The origin a board lead speaks about. `kovo-board lead` takes a bare `METHOD /path`, so most posts name none and the
 * run's routes decide. Several approved origins may serve one route template: that reading is `ambiguous`, never the
 * first match, so what the wire settled on one origin cannot silence a claim that may concern another.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'

export type BoardOrigin =
  | { readonly kind: 'unique'; readonly origin: CanonicalOrigin }
  | {
      readonly kind: 'ambiguous'
      readonly candidates: readonly [CanonicalOrigin, CanonicalOrigin, ...CanonicalOrigin[]]
    }
  | { readonly kind: 'none' }

/** The run's origins and known routes, as the review intake holds them. */
export interface RunOrigins {
  readonly approvedOrigins: readonly string[]
  readonly routes: readonly {
    readonly origin: string
    readonly method: string
    readonly pathTemplate: string
  }[]
}

const distinctOrigins = (raw: readonly string[]): readonly CanonicalOrigin[] => [
  ...new Set(raw.flatMap(o => toCanonicalOrigin(o) ?? [])),
]

function readingOf([first, second, ...rest]: readonly CanonicalOrigin[]): BoardOrigin {
  if (first === undefined) return { kind: 'none' }
  return second === undefined
    ? { kind: 'unique', origin: first }
    : { kind: 'ambiguous', candidates: [first, second, ...rest] }
}

/**
 * The origin of a post on `method path`. An origin the post names stands alone, and only when the run knows it. Otherwise
 * every origin whose route covers the operation is a candidate, else every one serving the URL it is multiplexed on (a
 * route catalog names `/graphql`, not always the operation), else every approved origin.
 */
export function boardOriginOf(
  posted: CanonicalOrigin | null,
  { method, path }: { readonly method: string; readonly path: string },
  { approvedOrigins, routes }: RunOrigins,
): BoardOrigin {
  const approved = distinctOrigins(approvedOrigins)
  if (posted !== null) {
    const known = [...approved, ...distinctOrigins(routes.map(r => r.origin))]
    return readingOf(known.includes(posted) ? [posted] : [])
  }
  const serving = (key: LeadOperationKey): readonly CanonicalOrigin[] =>
    distinctOrigins(
      routes
        .filter(r =>
          leadOperationKeyCovers(canonicalLeadOperationKey(r.method, r.pathTemplate), key),
        )
        .map(r => r.origin),
    )
  const tiers = [
    serving(canonicalLeadOperationKey(method, path)),
    serving(canonicalLeadOperationKey(method, splitOperationSuffix(path).path)),
    approved,
  ]
  return readingOf(tiers.find(t => t.length > 0) ?? [])
}

/** Every origin a post may speak about, in reading order (`[]`: none). */
export function originCandidatesOf(reading: BoardOrigin): readonly CanonicalOrigin[] {
  switch (reading.kind) {
    case 'unique':
      return [reading.origin]
    case 'ambiguous':
      return reading.candidates
    case 'none':
      return []
    default:
      return assertNever(reading, 'BoardOrigin')
  }
}

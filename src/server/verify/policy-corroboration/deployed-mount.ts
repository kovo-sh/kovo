/**
 * The mount prefix a whole origin is deployed under (`/app-ctx`), proved from the run's recorded surface, so a board lead
 * spelled from source (`GET /docs/:id`) and the effect the wire recorded (`GET /app-ctx/docs/:id`) read as one operation.
 *
 * A prefix is a mount only when all of this holds, else the origin has none and no key is ever joined:
 *   - it is the one base path the specs served on the origin declare (two, `/v1` beside `/v2` or beside the root, name none);
 *   - nothing outside it was seen on the wire: no answer but a `404`, no browser frame, and at `/` only a redirect into it;
 *   - no source reading registered a route under it: a prefix the source itself spells (`/admin`) is a namespace of the app.
 *
 * Even then a mount joins only the bare operations it lists as `unserved`: the run sent that very operation and got nothing
 * but `404`. A root route known from source, or not known at all, may be a handler of its own until it is asked.
 */
import type {
  RunSurfaceSnapshot,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  canonicalizeLeadOperationKey,
  leadOperationKeyCovers,
  leadPathTemplateOf,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { foldStatus } from '../../protocol/wire-outcome.ts'

/** The one mount prefix of an origin (`/app-ctx`: rooted, literal, no trailing slash). */
export interface DeployedMount {
  readonly origin: CanonicalOrigin
  readonly prefix: string
  /** Lead keys of the operations outside the prefix that this run asked for and the origin answered `404`. */
  readonly unserved: ReadonlySet<string>
}

const isUnder = (path: string, prefix: string): boolean =>
  path === prefix || path.startsWith(`${prefix}/`)

function withoutTrailingSlashes(path: string): string {
  let end = path.length
  while (path[end - 1] === '/') end -= 1
  return path.slice(0, end)
}

/** A plain not-found. A `410` says something was served there, so it is no such answer. */
function servesNothing(status: number): boolean {
  const outcome = foldStatus(status)
  return outcome.kind === 'not_found' && !outcome.gone
}

/** Whether the recorded operation shows the origin serves, or the source names, more than the app mounted at `prefix`. */
function contradictsMount(
  { identity, sources, answers }: SurfaceOperationRecord,
  prefix: string,
): boolean {
  const { template } = identity.operation
  if (isUnder(template, prefix)) return sources.includes('source_attested')
  const entersMount = (location: string | null): boolean =>
    template === '/' && location !== null && isUnder(location, prefix)
  return (
    (template !== '/' && sources.includes('wire_index')) ||
    answers.some(a => !servesNothing(a.status) && !entersMount(a.locationTemplate))
  )
}

/** Whether this run's own requests show the origin serves nothing there; an operation never sent shows nothing. */
function isUnserved({ identity, answers }: SurfaceOperationRecord): boolean {
  // Another run's answers may be another deployment's, and a lead key drops the dispatch query the answer was for.
  const own = answers.filter(a => a.phase !== 'prior_run')
  return (
    identity.operation.dispatch === '' &&
    own.length > 0 &&
    answers.every(a => servesNothing(a.status))
  )
}

/** Every origin's proved mount prefix. */
export function deployedMountsOf({
  mounts,
  operations,
}: Pick<RunSurfaceSnapshot, 'mounts' | 'operations'>): readonly DeployedMount[] {
  const declared = new Map<CanonicalOrigin, Set<string>>()
  // A redirect target or a login path names a page, never by itself a mount.
  for (const { kind, origin, path } of mounts)
    if (kind === 'served_spec')
      declared.set(origin, (declared.get(origin) ?? new Set()).add(withoutTrailingSlashes(path)))
  return [...declared].flatMap(([origin, prefixes]): DeployedMount[] => {
    const [prefix, second] = prefixes
    // A prefix lead keys fold (`/17`) reads as an object id there.
    if (!prefix || second !== undefined || leadPathTemplateOf(prefix) !== prefix) return []
    const served = operations.filter(o => o.identity.origin === origin)
    if (served.some(o => contradictsMount(o, prefix))) return []
    const unserved = served
      .filter(o => !isUnder(o.identity.operation.template, prefix) && isUnserved(o))
      .map(o => canonicalizeLeadOperationKey(o.identity.operation.key))
    return [{ origin, prefix, unserved: new Set(unserved) }]
  })
}

/**
 * Whether `mounted` is the operation `bare` names, deployed under the mount: `bare` itself is proved unserved (the same key,
 * never one that covers it: a `404` on `/docs/:id` says nothing of `/docs/export`), the prefix matches literally, never
 * through a `:id` wildcard, and what follows it by the template coverage any two keys are compared on.
 */
export function isMountedSpellingOf(
  mounted: string,
  bare: string,
  { prefix, unserved }: DeployedMount,
): boolean {
  if (!unserved.has(canonicalizeLeadOperationKey(bare))) return false
  const { method, path } = splitLeadOperationKey(bare)
  if (!isUnder(splitLeadOperationKey(mounted).path, prefix)) return false
  const deployed = `${method} ${prefix}${path}`
  return leadOperationKeyCovers(deployed, mounted) || leadOperationKeyCovers(mounted, deployed)
}

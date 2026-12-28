/**
 * The mounted spelling of a route the source spells without its base path (`DELETE /users/:id` -> `DELETE /api/users/:id`).
 * A mount is only what the app itself said: the base path of a spec it serves, or a redirect of its own that added one.
 * No prefix is guessed from the shape of the live paths, and no ledger record is re-keyed: only the open-work lists read this.
 */
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { surfaceOperationOf, type SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import { isMountRedirect } from '../../core/url/mount-prefix.ts'

/** The mounted operation a source spelling stands for; `record` is `null` while nothing named or sent that method there. */
export interface MountedSpelling {
  readonly operation: SurfaceOperation
  readonly record: SurfaceOperationRecord | null
}

/** A path template or operation key on its origin. */
export const placeOf = (origin: CanonicalOrigin, spelling: string): string =>
  `${origin} ${spelling}`

/** A `3xx` that sends the client elsewhere (`304` revalidates a cached answer instead). */
export const isRedirect = (status: number): boolean =>
  status >= 300 && status < 400 && status !== 304

/** Whether a client follows this redirect with the method it sent (RFC 9110 §15.4: a write keeps it on `307` / `308`). */
const keepsMethod = (status: number, method: string): boolean =>
  isRedirect(status) && (!isStateChangingMethod(method) || status === 307 || status === 308)

/** An answer the live target itself gave this session (never a lab fork's, nor one of an unknown universe). */
const isLiveTarget = (a: SurfaceAnswer): boolean =>
  a.phase === 'live' && a.universe.kind === 'canonical'

/** Whether the live target answered on the operation with anything but `404`. */
const isHit = (o: SurfaceOperationRecord): boolean =>
  o.answers.some(a => isLiveTarget(a) && a.status !== 404)

const isBare = ({ dispatch, opId }: SurfaceOperation): boolean => dispatch === '' && opId === ''

/**
 * The mounted operation the app redirects every request of `o` to (`/admin/users` -> `/en/admin/users`), once the live
 * target answered there with anything but `404`. `null` for a spelling nobody sent, one answered any other way even
 * once, and one whose redirect does more than add a mount: each stays its own row.
 */
function redirectedRecordOf(
  o: SurfaceOperationRecord,
  byKey: ReadonlyMap<string, SurfaceOperationRecord>,
): SurfaceOperationRecord | null {
  const { origin, operation } = o.identity
  const { method, template } = operation
  if (!isBare(operation) || !o.answers.some(isLiveTarget)) return null
  const [target, ...others] = new Set(
    o.answers.map(a => (keepsMethod(a.status, method) ? a.locationTemplate : null)),
  )
  if (target === undefined || target === null || others.length > 0) return null
  if (!target.startsWith('/')) return null // another origin
  const to = surfaceOperationOf(method, target, 'template')
  if (to === null || !isMountRedirect(template, to.template)) return null
  const mounted = byKey.get(placeOf(origin, to.key))
  return mounted !== undefined && isHit(mounted) ? mounted : null
}

/** Whether only source (or the repo's own spec) spells `o`, and no request to that spelling found a route. */
const isUnservedSourceSpelling = (o: SurfaceOperationRecord): boolean =>
  o.sources.includes('source_attested') &&
  !o.sources.some(s => s === 'served_spec' || s === 'wire_index') &&
  isBare(o.identity.operation) &&
  o.proofs.length === 0 &&
  o.answers.every(a => a.status === 404)

/**
 * Reads the mounted spelling of each operation: the one the app redirected it to, else, for a source spelling no request
 * found a route at, the one observed mount of its origin under which the live target answered on that same path with any
 * method. `null`: it stands as spelled (no such mount, or several).
 */
export function mountedSpellingsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): (o: SurfaceOperationRecord) => MountedSpelling | null {
  const byKey = new Map(
    operations.map(o => [placeOf(o.identity.origin, o.identity.operation.key), o]),
  )
  const hitPaths = new Set(
    operations
      .filter(isHit)
      .map(o => placeOf(o.identity.origin, o.identity.operation.template)),
  )
  const prefixes = new Map<CanonicalOrigin, Set<string>>()
  const observe = (origin: CanonicalOrigin, path: string): void => {
    const prefix = path.endsWith('/') ? path.slice(0, -1) : path
    if (prefix !== '') prefixes.set(origin, (prefixes.get(origin) ?? new Set()).add(prefix))
  }
  // The other sightings (`root_redirect`, `auth_path`) name a page under a mount, not the mount.
  for (const m of mounts) if (m.kind === 'served_spec') observe(m.origin, m.path)
  const redirected = new Map<SurfaceOperationRecord, SurfaceOperationRecord>()
  for (const o of operations) {
    const record = redirectedRecordOf(o, byKey)
    if (record === null) continue
    redirected.set(o, record)
    const { origin, operation } = record.identity
    observe(origin, operation.template.slice(0, -o.identity.operation.template.length))
  }
  return o => {
    const to = redirected.get(o)
    if (to !== undefined) return { operation: to.identity.operation, record: to }
    if (!isUnservedSourceSpelling(o)) return null
    const { origin, operation } = o.identity
    const [only, ...others] = [...(prefixes.get(origin) ?? [])].flatMap(prefix => {
      const at = surfaceOperationOf(operation.method, `${prefix}${operation.template}`, 'template')
      return at !== null && hitPaths.has(placeOf(origin, at.template)) ? [at] : []
    })
    if (only === undefined || others.length > 0) return null
    return { operation: only, record: byKey.get(placeOf(origin, only.key)) ?? null }
  }
}

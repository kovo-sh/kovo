/**
 * The mounted spelling of a route the source spells without its base path (`DELETE /users/:id` -> `DELETE /api/users/:id`).
 * A mount is only what the app itself said: the base path of a spec it serves, or a redirect of its own that added one.
 * No ledger record is re-keyed. Only the order of open work may opt in to a mount read off the answers themselves, on an
 * origin that serves no spec ({@link MountSpellingOptions}); reports and proofs never do.
 * An app may serve one path both at its root and under a mount. Those are two routes, so a spelling stands for the mounted
 * one only once the app said it is not served as spelled. The live target and each lab fork of it speak for the app, but
 * only for themselves: the answer on the spelling and the one on its mounted twin count as a pair within one universe.
 */
import { isQueryVariant } from '../../core/coverage/operation-identity.ts'
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { exchangeUniverseIdOf } from '../../core/ids/exchange-universe.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { surfaceOperationOf, type SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import { isMountRedirect, joinMountPath } from '../../core/url/mount-prefix.ts'
import { isPlaceholderSegment } from '../../core/url/route-template.ts'

/** The mounted operation a source spelling stands for; `record` is `null` while nothing named or sent that method there. */
export interface MountedSpelling {
  readonly operation: SurfaceOperation
  readonly record: SurfaceOperationRecord | null
}

export interface MountSpellingOptions {
  /**
   * For ordering open work only: on an origin that serves no spec, also take the mount of the one live path that ends in
   * the whole source spelling, once a universe answered `404` on the spelling and `2xx` there.
   */
  readonly allowInferredPrefixWhenNoServedSpec: boolean
}

/** Only the mounts the app itself named: what every report reads. */
export const NAMED_MOUNTS_ONLY: MountSpellingOptions = {
  allowInferredPrefixWhenNoServedSpec: false,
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

/**
 * The universe that gave an answer this session: the live target or one lab fork. `null` for an earlier session's answer and
 * for one no tapped hop attests: neither pairs with anything.
 */
const witnessOf = (a: SurfaceAnswer): string | null =>
  a.phase === 'live' && a.universe.kind !== 'unattested' ? exchangeUniverseIdOf(a.universe) : null

/** Whether the app, live or on a fork, answered with anything but `404`. */
const isHit = (answers: readonly SurfaceAnswer[]): boolean =>
  answers.some(a => witnessOf(a) !== null && a.status !== 404)

/** Whether one universe answered both on the spelling and, with a status `is` admits, on its mounted twin. */
function isObservedPair(
  spelled: readonly SurfaceAnswer[],
  mounted: readonly SurfaceAnswer[],
  is: (status: number) => boolean = status => status !== 404,
): boolean {
  const asked = new Set(spelled.map(witnessOf))
  return mounted.some(a => {
    const witness = witnessOf(a)
    return witness !== null && is(a.status) && asked.has(witness)
  })
}

const isBare = ({ dispatch, opId }: SurfaceOperation): boolean => dispatch === '' && opId === ''

/**
 * The mounted operation the app redirects every request of `o` to (`/admin/users` -> `/en/admin/users`), once a
 * universe that redirected it answered there with anything but `404`. `null` for a spelling nobody sent, one
 * answered any other way even once, and one whose redirect does more than add a mount: each stays its own row.
 */
function redirectedRecordOf(
  o: SurfaceOperationRecord,
  byKey: ReadonlyMap<string, SurfaceOperationRecord>,
): SurfaceOperationRecord | null {
  const { origin, operation } = o.identity
  const { method, template } = operation
  if (!isBare(operation)) return null
  const [target, ...others] = new Set(
    o.answers.map(a => (keepsMethod(a.status, method) ? a.locationTemplate : null)),
  )
  if (target === undefined || target === null || others.length > 0) return null
  if (!target.startsWith('/')) return null // another origin
  const to = surfaceOperationOf(method, target, 'template')
  if (to === null || !isMountRedirect(template, to.template)) return null
  const mounted = byKey.get(placeOf(origin, to.key))
  return mounted !== undefined && isObservedPair(o.answers, mounted.answers) ? mounted : null
}

/** Whether only source (or the repo's own spec) spells `o`, and no request with its method found a route there. */
const isUnservedSourceSpelling = (o: SurfaceOperationRecord): boolean =>
  o.sources.includes('source_attested') &&
  !o.sources.some(s => s === 'served_spec' || s === 'wire_index') &&
  (isBare(o.identity.operation) || isQueryVariant(o.identity.operation)) &&
  o.proofs.length === 0 &&
  o.answers.every(a => a.status === 404)

/** A template and, for an item, its collection: a hidden or missing record answers `404` on a path its collection proves live. */
const withCollection = (template: string): string[] =>
  template.endsWith('/:id') ? [template, template.slice(0, -'/:id'.length) || '/'] : [template]

/** Each way to read `template` as a literal mount and the route under it; a route of parameters alone names nothing. */
function mountSplitsOf(template: string): { readonly prefix: string; readonly route: string }[] {
  const segments = template.split('/').slice(1)
  const literals = segments.findIndex(isPlaceholderSegment)
  const deepest = literals < 0 ? segments.length - 1 : literals
  return Array.from({ length: deepest }, (_, i) => ({
    prefix: `/${segments.slice(0, i + 1).join('/')}`,
    route: `/${segments.slice(i + 1).join('/')}`,
  })).filter(({ route }) => route.split('/').some(s => s !== '' && !isPlaceholderSegment(s)))
}

/**
 * Reads the mount of the one live path that ends in a whole route template, on an origin that serves no spec. `null`: no
 * such path, several (nothing says which one the source means), or one the source spells itself, a route of its own.
 */
function inferredMountReaderOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): (origin: CanonicalOrigin, template: string) => string | null {
  const specOrigins = new Set<CanonicalOrigin>([
    ...mounts.filter(m => m.kind === 'served_spec').map(m => m.origin),
    ...operations.filter(o => o.sources.includes('served_spec')).map(o => o.identity.origin),
  ])
  const sourcePlaces = new Set<string>()
  const prefixesAt = new Map<string, Set<string>>()
  for (const { identity, sources, answers } of operations) {
    const { origin, operation } = identity
    if (specOrigins.has(origin)) continue
    if (sources.includes('source_attested')) sourcePlaces.add(placeOf(origin, operation.template))
    if (!isHit(answers)) continue
    for (const { prefix, route } of mountSplitsOf(operation.template)) {
      const place = placeOf(origin, route)
      prefixesAt.set(place, (prefixesAt.get(place) ?? new Set()).add(prefix))
    }
  }
  return (origin, template) => {
    const [only, ...others] = prefixesAt.get(placeOf(origin, template)) ?? []
    if (only === undefined || others.length > 0) return null
    return sourcePlaces.has(placeOf(origin, `${only}${template}`)) ? null : only
  }
}

/**
 * Reads the mounted spelling of each operation: the one the app redirected it to, else, for a source spelling the app does
 * not serve as spelled, the one operation an observed mount of its origin joins it to, where a universe that was asked
 * for the spelling answered with any method. `null`: it stands as spelled (no such operation, several, or no word
 * yet that the path is not served there). `options` may add an inferred mount where the app named none that fits.
 */
export function mountedSpellingsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
  { allowInferredPrefixWhenNoServedSpec }: MountSpellingOptions = NAMED_MOUNTS_ONLY,
): (o: SurfaceOperationRecord) => MountedSpelling | null {
  const byKey = new Map(
    operations.map(o => [placeOf(o.identity.origin, o.identity.operation.key), o]),
  )
  /** Every answer on a path, whatever the method. */
  const answersAt = new Map<string, SurfaceAnswer[]>()
  for (const { identity, answers } of operations) {
    const place = placeOf(identity.origin, identity.operation.template)
    const known = answersAt.get(place)
    if (known === undefined) answersAt.set(place, [...answers])
    else known.push(...answers)
  }
  const answersOn = (origin: CanonicalOrigin, template: string): readonly SurfaceAnswer[] =>
    answersAt.get(placeOf(origin, template)) ?? []
  /** `template` and its collection only ever drew `404` or a redirect to `prefix`, in any universe. */
  const isOnlyUnder = (origin: CanonicalOrigin, prefix: string, template: string): boolean =>
    withCollection(template).every(path =>
      answersOn(origin, path).every(
        a =>
          a.status === 404 ||
          (isRedirect(a.status) && a.locationTemplate === joinMountPath(prefix, path)),
      ),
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
  const inferredMountOf = allowInferredPrefixWhenNoServedSpec
    ? inferredMountReaderOf(operations, mounts)
    : () => null
  /** The operation the one inferred mount of `o` joins it to, on a `404` and a `2xx` of one universe. */
  const inferredSpellingOf = (o: SurfaceOperationRecord): MountedSpelling | null => {
    const { origin, operation } = o.identity
    const { method, dispatch, template } = operation
    const prefix = inferredMountOf(origin, template)
    if (prefix === null || !isOnlyUnder(origin, prefix, template)) return null
    const variant = dispatch === '' ? '' : `?${dispatch}`
    const at = surfaceOperationOf(method, `${prefix}${template}${variant}`, 'source')
    if (at === null) return null
    const missing = answersOn(origin, template).filter(a => a.status === 404)
    const is2xx = (status: number): boolean => status >= 200 && status < 300
    if (!isObservedPair(missing, answersOn(origin, at.template), is2xx)) return null
    return { operation: at, record: byKey.get(placeOf(origin, at.key)) ?? null }
  }
  return o => {
    const to = redirected.get(o)
    if (to !== undefined) return { operation: to.identity.operation, record: to }
    if (!isUnservedSourceSpelling(o)) return null
    const { origin, operation } = o.identity
    // Nested mounts (`/x`, `/x/api`) can join one spelling to the same operation: that is one match, not two.
    const matches = new Map<string, { readonly at: SurfaceOperation; readonly prefix: string }>()
    for (const prefix of prefixes.get(origin) ?? []) {
      const variant = operation.dispatch === '' ? '' : `?${operation.dispatch}`
      const path = `${joinMountPath(prefix, operation.template)}${variant}`
      const at = surfaceOperationOf(operation.method, path, 'source')
      // A template that already spells the whole mount is no other operation.
      if (at === null || at.template === operation.template) continue
      if (isHit(answersOn(origin, at.template))) matches.set(at.key, { at, prefix })
    }
    const [only, ...others] = matches.values()
    if (only === undefined) return inferredSpellingOf(o)
    if (others.length > 0) return null
    const { template } = operation
    if (!isObservedPair(answersOn(origin, template), answersOn(origin, only.at.template)))
      return null
    if (!isOnlyUnder(origin, only.prefix, template)) return null
    return { operation: only.at, record: byKey.get(placeOf(origin, only.at.key)) ?? null }
  }
}

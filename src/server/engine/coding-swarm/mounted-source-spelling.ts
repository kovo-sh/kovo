/**
 * The mounted spelling of a route the source spells without its base path (`DELETE /users/:id` -> `DELETE /api/users/:id`).
 * A mount is only what the app itself said: the base path of a spec it serves, or a redirect of its own that added one.
 * No prefix is guessed from the shape of the live paths, and no ledger record is re-keyed: only the open-work lists read this.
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

/** One mounted operation a source spelling stands for; `record` is `null` while nothing named or sent that method there. */
export interface MountedSpelling {
  readonly operation: SurfaceOperation
  readonly record: SurfaceOperationRecord | null
}

/**
 * Whether the open-work lists name a route once, as spelled: no mount serves it, or several do and none has the operation
 * on record yet. Once one has, each mount is a row of its own, so the ones left stay open.
 */
export const standsAsSpelled = (mounted: readonly MountedSpelling[]): boolean =>
  mounted.length !== 1 && mounted.every(m => m.record === null)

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

/** Whether one universe answered both on the spelling and, with anything but `404`, on its mounted twin. */
function isObservedPair(
  spelled: readonly SurfaceAnswer[],
  mounted: readonly SurfaceAnswer[],
): boolean {
  const asked = new Set(spelled.map(witnessOf))
  return mounted.some(a => {
    const witness = witnessOf(a)
    return witness !== null && a.status !== 404 && asked.has(witness)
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

/**
 * Reads the mounted spellings of each operation: the one the app redirected it to, else, for a source spelling the app
 * does not serve as spelled, every operation an observed mount of its origin joins it to, where a universe that was asked
 * for the spelling answered with any method. Each is a route of its own: what was sent or proved under one mount says
 * nothing of another. `[]`: it stands as spelled (no such operation, or no word yet that the path is not served there).
 */
export function mountedSpellingsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): (o: SurfaceOperationRecord) => readonly MountedSpelling[] {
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
  return o => {
    const to = redirected.get(o)
    if (to !== undefined) return [{ operation: to.identity.operation, record: to }]
    if (!isUnservedSourceSpelling(o)) return []
    const { origin, operation } = o.identity
    const spelled = answersOn(origin, operation.template)
    // Nested mounts (`/x`, `/x/api`) can join one spelling to the same operation: that is one match, not two.
    const matches = new Map<string, MountedSpelling>()
    for (const prefix of prefixes.get(origin) ?? []) {
      const variant = operation.dispatch === '' ? '' : `?${operation.dispatch}`
      const path = `${joinMountPath(prefix, operation.template)}${variant}`
      const at = surfaceOperationOf(operation.method, path, 'source')
      // A template that already spells the whole mount is no other operation.
      if (at === null || at.template === operation.template) continue
      if (!isObservedPair(spelled, answersOn(origin, at.template))) continue
      if (!isOnlyUnder(origin, prefix, operation.template)) continue
      matches.set(at.key, { operation: at, record: byKey.get(placeOf(origin, at.key)) ?? null })
    }
    return [...matches.values()]
  }
}

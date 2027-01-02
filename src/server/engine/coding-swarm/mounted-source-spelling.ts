/**
 * The mounted spelling of a route the source spells without its base path (`DELETE /users/:id` -> `DELETE /api/users/:id`).
 * This is the one place a mount is inferred (`observedMountsOf`; guard `single-mount-inference`). A mount is what the app
 * itself said (the base path of a spec it serves, a redirect of its own that added one, or a path its root redirect or a
 * sign-in showed, once it answers beneath that very path), or the prefix two or more source routes share on the wire
 * (`sourceRouteMountsOf`), which the open work takes for the routes of their handler file only (`isMountOf`). One shared
 * suffix alone names no mount, and no ledger record is re-keyed.
 * An app may serve one path both at its root and under a mount. Those are two routes, so a spelling stands for the mounted
 * one only once the app said it is not served as spelled. The live target and each lab fork of it speak for the app, but
 * only for themselves: the answer on the spelling and the one on its mounted twin count as a pair within one universe.
 * A source route whose path nobody asked for needs no `404` there first: a live answer on its mounted path moves its open
 * work there. An operation already on record under the mount stands for it, and so may close it, only under a
 * mount its own file shows, where no handler file says the two are separate routes (`isSameRoute`).
 */
import { isQueryVariant, type ScopedOperationKey } from '../../core/coverage/operation-identity.ts'
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { AuthCustodyRoute } from '../../core/http/auth-custody-facts.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { isRedirectStatus } from '../../core/http/redirect-location.ts'
import { exchangeUniverseIdOf } from '../../core/ids/exchange-universe.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { surfaceOperationOf, type SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import {
  isMountRedirect,
  joinMountPath,
  observedNumericMountOf,
} from '../../core/url/mount-prefix.ts'
import type { HostAuthCustody } from '../../host-fact-log.ts'
import { assertNever } from './seam-contracts.ts'

/**
 * Open the sign-in and refresh routes the host itself used before the run, each with its path as an `auth_path` sighting, on
 * the run's own origins (an outside identity provider is none of its surface). Method and path alone: an id-shaped segment
 * reads `:id`, and no credential, query or answer is recorded. `redirectTargets`, where those sign-ins were sent on, open the
 * same way but show no mount: such a page need not sit beside the auth routes. Returns how many routes the ledger took.
 */
export function seedAuthCustodyRoutes(
  ledger: RunSurfaceLedger,
  custody: HostAuthCustody,
  redirectTargets: readonly AuthCustodyRoute[],
  allowedOrigins: readonly string[],
): number {
  const allowed = new Set(allowedOrigins.map(toCanonicalOrigin))
  const opened = new Set<ScopedOperationKey>()
  const open = ({ origin, method, path }: AuthCustodyRoute): SurfaceOperationRecord | null => {
    if (!allowed.has(toCanonicalOrigin(origin))) return null
    const out = ledger.recordDiscovery({ source: 'auth_custody', origin, method, path })
    if (out.kind !== 'recorded') return null
    opened.add(out.key)
    return ledger.operation(out.key)
  }
  const loginTargets = custody.kind === 'observed' ? custody.facts.verifiedLoginTargets : []
  for (const target of loginTargets) {
    const template = open(target)?.identity.operation.template
    if (template !== undefined)
      ledger.recordMount({ kind: 'auth_path', origin: target.origin, path: template })
  }
  for (const target of redirectTargets) open(target)
  return opened.size
}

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
export const isRedirect = isRedirectStatus

/** Whether a client follows this redirect with the method it sent (RFC 9110 §15.4: a write keeps it on `307` / `308`). */
const keepsMethod = (status: number, method: string): boolean =>
  isRedirect(status) && (!isStateChangingMethod(method) || status === 307 || status === 308)

/**
 * The universe that gave an answer this session: the live target or one lab fork. `null` for an earlier session's answer and
 * for one no tapped hop attests: neither pairs with anything.
 */
const witnessOf = (a: SurfaceAnswer): string | null =>
  a.phase === 'live' && a.universe.kind !== 'unattested' ? exchangeUniverseIdOf(a.universe) : null

/** Whether the app answered with anything but `404` this session, in a universe the host attests. */
const isLive = (a: SurfaceAnswer): boolean => witnessOf(a) !== null && a.status !== 404

/** Whether one universe answered both on the spelling and, with anything but `404`, on its mounted twin. */
export function isObservedPair(
  spelled: readonly SurfaceAnswer[],
  mounted: readonly SurfaceAnswer[],
): boolean {
  const asked = new Set(spelled.map(witnessOf))
  return mounted.some(a => isLive(a) && asked.has(witnessOf(a)))
}

const isBare = ({ dispatch, opId }: SurfaceOperation): boolean => dispatch === '' && opId === ''

/** Whether a template names anything: one without a literal segment (`/`, `/:id`, `/*`) matches any path. */
export const hasLiteral = (template: string): boolean =>
  template.split('/').some(s => s !== '' && s !== ':id' && s !== '*')

/**
 * Each origin's live paths: the templates that answered and the concrete paths kept for them, a lab fork's included. A path that only redirects to
 * itself under a prefix is not served where it is spelled.
 */
function livePathsOf(
  operations: readonly SurfaceOperationRecord[],
): ReadonlyMap<CanonicalOrigin, readonly string[]> {
  const livePaths = new Map<CanonicalOrigin, string[]>()
  for (const { identity, answers, liveExemplar, mountPaths } of operations) {
    const { template } = identity.operation
    const isServed = answers.some(
      a => isLive(a) && !(isRedirect(a.status) && a.locationTemplate?.endsWith(template)),
    )
    if (!isServed) continue
    const known = livePaths.get(identity.origin) ?? []
    livePaths.set(identity.origin, known)
    known.push(template, ...(liveExemplar === null ? [] : [liveExemplar]), ...mountPaths)
  }
  return livePaths
}

/**
 * The mounted operation the app redirects every request of `o` to (`/admin/users` -> `/en/admin/users`), once a
 * universe that redirected it answered there with anything but `404`. `null` for a spelling nobody sent, one
 * answered any other way even once, and one whose redirect does more than add a mount: each stays its own row.
 */
function redirectedRecordOf(
  o: SurfaceOperationRecord,
  byKey: ReadonlyMap<string, SurfaceOperationRecord>,
  numericMount: readonly string[] | undefined,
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
  if (to === null || !isMountRedirect(template, to.template, numericMount)) return null
  const mounted = byKey.get(placeOf(origin, to.key))
  return mounted !== undefined && isObservedPair(o.answers, mounted.answers) ? mounted : null
}

/** Whether only source (or the repo's own spec) spells `o`, and no request with its method found a route there. */
const isUnservedSourceSpelling = (o: SurfaceOperationRecord): boolean =>
  o.sources.includes('source_attested') &&
  !o.sources.some(s => s === 'served_spec' || s === 'wire_index' || s === 'auth_custody') &&
  (isBare(o.identity.operation) || isQueryVariant(o.identity.operation)) &&
  o.proofs.length === 0 &&
  o.answers.every(a => a.status === 404)

const filesOf = ({ handlers }: SurfaceOperationRecord): string[] => [
  ...new Set(handlers.map(at => at.slice(0, at.lastIndexOf(':')))),
]

/** Whether every segment of a mount path is literal: the id of a record (`/orgs/7`) heads a resource, never a mount. */
const isMountPrefix = (path: string): boolean => {
  const segments = normalizeRouteShape(path).split('/').filter(Boolean)
  return segments.length > 0 && !segments.includes('{id}')
}

/** Whether an answer shows a route at `template` itself: any final one but a `404` and a redirect to the path's own mount. */
const servesAsSpelled = (
  { status, locationTemplate }: SurfaceAnswer,
  template: string,
  numericMount: readonly string[],
): boolean =>
  status >= 200 &&
  status !== 404 &&
  !(
    isRedirect(status) &&
    locationTemplate !== null &&
    isMountRedirect(template, locationTemplate, numericMount)
  )

/** Whether one file registers both operations, as far as the files of each are known. */
export function sharesHandlerFile(a: SurfaceOperationRecord, b: SurfaceOperationRecord): boolean {
  const [own, other] = [filesOf(a), filesOf(b)]
  return own.length === 0 || other.length === 0 || other.some(f => own.includes(f))
}

/**
 * Whether the operation on record under a mount is the source route nobody asked for as spelled. A spelling several files
 * register names several routes, and a `404` under the mount names none: each leaves the source route open.
 */
const isSameRoute = (source: SurfaceOperationRecord, mounted: SurfaceOperationRecord): boolean =>
  filesOf(source).length <= 1 &&
  sharesHandlerFile(source, mounted) &&
  (mounted.answers.length === 0 || mounted.answers.some(isLive))

/** A prefix two or more source routes were answered under. */
export interface SourceMount {
  readonly prefix: string
  /** The source routes that drew `2xx` there: a guard may refuse any path beneath it, a route or not. */
  readonly served: readonly SurfaceOperationRecord[]
}

/** Whether two or more paths of the handler file of `o` were served under the mount. */
const isMountOf = ({ served }: SourceMount, o: SurfaceOperationRecord): boolean => {
  const own = served.filter(source => sharesHandlerFile(o, source))
  return new Set(own.map(source => source.identity.operation.template)).size >= 2
}

/**
 * The mounts the source routes of one origin show: a prefix `P` under which two or more routes source spells, none of their
 * paths `served` as spelled, drew an answer but `404` at `P + template` with the same method. One origin may show several
 * (`/site-a` beside `/site-b`). `numericMount`, spelled `:id` in templates, is the one number a mount may hold. A live path that other files alone registered is their own route:
 * `/admin/users` is no mounted `/users` when source spells both.
 */
function sourceRouteMountsOf(
  onOrigin: readonly SurfaceOperationRecord[],
  served: ReadonlySet<string>,
  numericMount: readonly string[],
): readonly SourceMount[] {
  const spelled = new Map(
    onOrigin
      .filter(({ sources, identity: { operation } }) => {
        const isSource = sources.includes('source_attested') && isBare(operation)
        return isSource && hasLiteral(operation.template) && !served.has(operation.template)
      })
      .map(o => [o.identity.operation.key as string, o]),
  )
  const spelledMount = numericMount.map((s, i) => (i === numericMount.length - 1 ? ':id' : s))
  const isMount = (prefix: readonly string[]): boolean => {
    const isUnder = spelledMount.length > 0 && spelledMount.every((s, i) => s === prefix[i])
    return !prefix.slice(isUnder ? spelledMount.length : 0).some(s => s === ':id' || s === '*')
  }
  const shown = new Map<string, { live: Set<string>; served: SurfaceOperationRecord[] }>()
  for (const o of onOrigin) {
    const { method, template } = o.identity.operation
    const live = o.answers.filter(isLive)
    if (!isBare(o.identity.operation) || live.length === 0 || !served.has(template)) continue
    const isOk = live.some(a => a.status >= 200 && a.status < 300)
    const segments = template.split('/').slice(1)
    for (let cut = 1; cut < segments.length; cut += 1) {
      const route = `/${segments.slice(cut).join('/')}`
      const source = spelled.get(`${method} ${route}`)
      if (source === undefined || !isMount(segments.slice(0, cut))) continue
      if (!sharesHandlerFile(source, o)) continue
      const prefix = `/${segments.slice(0, cut).join('/')}`
      const routes = shown.get(prefix) ?? { live: new Set(), served: [] }
      routes.live.add(route)
      if (isOk) routes.served.push(source)
      shown.set(prefix, routes)
    }
  }
  return [...shown].flatMap(([prefix, { live, served: ok }]) =>
    live.size >= 2 ? [{ prefix, served: ok }] : [],
  )
}

/**
 * The mount one sighting shows by itself. The base path of a served spec is one as it stands, and so is the directory
 * (`/ctx/`) a root redirect landed on. A sign-in path shows the directory it is in only below another one: `/ctx/api/auth`
 * shows `/ctx/api`, while `/auth/login` names two pages. A bare leaf (`/admin`) shows none.
 */
export function mountShownBy(m: ObservedMountFact): readonly ObservedMountFact[] {
  switch (m.kind) {
    case 'served_spec':
      return [m]
    case 'root_redirect':
      return m.path.endsWith('/') && isMountPrefix(m.path) ? [m] : []
    case 'auth_path': {
      const dir = m.path.split('/').filter(Boolean).slice(0, -1)
      const path = `/${dir.join('/')}`
      return dir.length >= 2 && isMountPrefix(path) ? [{ ...m, path }] : []
    }
    default:
      return assertNever(m.kind, 'ObservedMountKind')
  }
}

/** A template and, for an item, its collection: a hidden or missing record answers `404` on a path its collection proves live. */
export const withCollection = (template: string): string[] =>
  template.endsWith('/:id') || template.endsWith('/*')
    ? [template, template.slice(0, template.lastIndexOf('/')) || '/']
    : [template]

/** Where one run's app is mounted, as its own answers tell. */
export interface ObservedMounts {
  /** Every mount prefix the app itself showed on an origin, its number spelled `:id` as in the ledger's templates. */
  readonly prefixes: ReadonlyMap<CanonicalOrigin, ReadonlySet<string>>
  /** Each operation the app redirected to its mounted twin (`redirectedRecordOf`). */
  readonly redirected: ReadonlyMap<SurfaceOperationRecord, SurfaceOperationRecord>
  /** The ones the source routes of an origin show (`sourceRouteMountsOf`). */
  readonly sourceMounts: ReadonlyMap<CanonicalOrigin, readonly SourceMount[]>
  /** The templates each origin answered as spelled (`servesAsSpelled`). */
  readonly served: ReadonlyMap<CanonicalOrigin, ReadonlySet<string>>
}

export function observedMountsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): ObservedMounts {
  const byKey = new Map(
    operations.map(o => [placeOf(o.identity.origin, o.identity.operation.key), o]),
  )
  const prefixes = new Map<CanonicalOrigin, Set<string>>()
  const observe = (origin: CanonicalOrigin, path: string): void => {
    const prefix = path.endsWith('/') ? path.slice(0, -1) : path
    if (prefix !== '') prefixes.set(origin, (prefixes.get(origin) ?? new Set()).add(prefix))
  }
  // A `root_redirect` / `auth_path` sighting counts as the path it is, never the directory above it: `/ctx/login` names a
  // page, `/ctx/` a mount. Either way only an answer beneath it (`isObservedPair`) makes it one.
  for (const m of mounts) observe(m.origin, m.path)
  const livePaths = livePathsOf(operations)
  const spelled = new Map<CanonicalOrigin, string[]>()
  for (const { identity, sources } of operations) {
    if (!sources.includes('source_attested')) continue
    const known = spelled.get(identity.origin) ?? []
    spelled.set(identity.origin, known)
    known.push(identity.operation.template)
  }
  const numericMounts = new Map(
    [...livePaths].map(([origin, paths]) => [
      origin,
      observedNumericMountOf(paths, spelled.get(origin) ?? []),
    ]),
  )
  // The ledger spells the number `:id`, in templates and redirect targets alike.
  for (const [origin, mount] of numericMounts)
    if (mount.length > 0) observe(origin, `/${[...mount.slice(0, -1), ':id'].join('/')}`)
  const redirected = new Map<SurfaceOperationRecord, SurfaceOperationRecord>()
  for (const o of operations) {
    const record = redirectedRecordOf(o, byKey, numericMounts.get(o.identity.origin))
    if (record === null) continue
    redirected.set(o, record)
    const { origin, operation } = record.identity
    observe(origin, operation.template.slice(0, -o.identity.operation.template.length))
  }
  const served = new Map<CanonicalOrigin, ReadonlySet<string>>()
  const sourceMounts = new Map<CanonicalOrigin, readonly SourceMount[]>()
  for (const [origin, onOrigin] of Map.groupBy(operations, o => o.identity.origin)) {
    const numericMount = numericMounts.get(origin) ?? []
    const templates = onOrigin.flatMap(({ identity: { operation }, answers }) =>
      answers.some(a => servesAsSpelled(a, operation.template, numericMount))
        ? [operation.template]
        : [],
    )
    served.set(origin, new Set(templates))
    sourceMounts.set(origin, sourceRouteMountsOf(onOrigin, new Set(templates), numericMount))
  }
  return { prefixes, redirected, sourceMounts, served }
}

/**
 * Reads the mounted spellings of each operation: the one the app redirected it to, else, for a source spelling the app
 * does not serve as spelled, every operation an observed mount of its origin or of its handler file joins it to, where a
 * universe that was asked for the spelling (any universe, for a path nobody asked for) answered with any method. Each is
 * a route of its own: what was sent or proved under one mount says nothing of another. `[]`: it stands as spelled (no such
 * operation, or no word yet that the path is not served there).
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
  const { prefixes, redirected, sourceMounts } = observedMountsOf(operations, mounts)
  return o => {
    const to = redirected.get(o)
    if (to !== undefined) return [{ operation: to.identity.operation, record: to }]
    if (!isUnservedSourceSpelling(o)) return []
    const { origin, operation } = o.identity
    const spelled = answersOn(origin, operation.template)
    // Once any method drew an answer on the bare path, only a universe that gave one speaks for its mounted twin.
    const isUnasked = spelled.length === 0 && hasLiteral(operation.template)
    // Nested mounts (`/x`, `/x/api`) can join one spelling to the same operation: that is one match, not two.
    const matches = new Map<string, MountedSpelling>()
    const ofFile = new Set(
      (sourceMounts.get(origin) ?? []).flatMap(m => (isMountOf(m, o) ? [m.prefix] : [])),
    )
    for (const prefix of new Set([...(prefixes.get(origin) ?? []), ...ofFile])) {
      const variant = operation.dispatch === '' ? '' : `?${operation.dispatch}`
      const path = `${joinMountPath(prefix, operation.template)}${variant}`
      const at = surfaceOperationOf(operation.method, path, 'source')
      // A template that already spells the whole mount is no other operation.
      if (at === null || at.template === operation.template) continue
      const record = byKey.get(placeOf(origin, at.key)) ?? null
      const mounted = answersOn(origin, at.template)
      // With no `404` on the bare path, a mounted operation on record may be another route: what was sent or proved there
      // closes this one only under a mount its own handler file shows.
      const isOneRoute = record === null || (ofFile.has(prefix) && isSameRoute(o, record))
      const isProjected = isUnasked && mounted.some(isLive) && isOneRoute
      if (!isProjected && !isObservedPair(spelled, mounted)) continue
      if (!isOnlyUnder(origin, prefix, operation.template)) continue
      matches.set(at.key, { operation: at, record })
    }
    return [...matches.values()]
  }
}

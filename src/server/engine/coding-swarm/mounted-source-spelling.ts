/**
 * The mounted spelling of a route the source spells without its base path (`DELETE /users/:id` -> `DELETE /api/users/:id`).
 * A mount is what the app itself said (the base path of a spec it serves, a redirect of its own that added one, or a path
 * its root redirect or a sign-in showed, once it answers beneath that very path), or, for
 * the routes of one handler file only, the prefix two or more of them share on the wire (`handlerMountsOf`). One shared
 * suffix alone names no mount, and no ledger record is re-keyed: only the open-work lists read this.
 * An app may serve one path both at its root and under a mount. Those are two routes, so a spelling stands for the mounted
 * one only once the app said it is not served as spelled. The live target and each lab fork of it speak for the app, but
 * only for themselves: the answer on the spelling and the one on its mounted twin count as a pair within one universe.
 * A source route whose path nobody asked for needs no `404` there first: a live answer on its mounted path is enough, as
 * long as nothing has the mounted operation itself on record: until then only the open work moves, and nothing closes.
 * Nor does its mounted path need an answer of its own while nobody asked for that one either: the one mount the whole origin
 * showed (its spec's base path, its root redirect, its invariant number) is enough once the app answers beneath it.
 */
import { isQueryVariant, type ScopedOperationKey } from '../../core/coverage/operation-identity.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { AuthCustodyRoute } from '../../core/http/auth-custody-facts.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { exchangeUniverseIdOf } from '../../core/ids/exchange-universe.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { surfaceOperationOf, type SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import {
  isMountRedirect,
  joinMountPath,
  observedNumericMountOf,
} from '../../core/url/mount-prefix.ts'
import type { HostAuthCustody } from '../../host-fact-log.ts'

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

/** Whether the app answered with anything but `404` this session, in a universe the host attests. */
const isLive = (a: SurfaceAnswer): boolean => witnessOf(a) !== null && a.status !== 404

/** Whether one universe answered both on the spelling and, with anything but `404`, on its mounted twin. */
function isObservedPair(
  spelled: readonly SurfaceAnswer[],
  mounted: readonly SurfaceAnswer[],
): boolean {
  const asked = new Set(spelled.map(witnessOf))
  return mounted.some(a => isLive(a) && asked.has(witnessOf(a)))
}

const isBare = ({ dispatch, opId }: SurfaceOperation): boolean => dispatch === '' && opId === ''

/** Whether a template names anything: one without a literal segment (`/`, `/:id`) matches any path. */
const hasLiteral = (template: string): boolean =>
  template.split('/').some(s => s !== '' && s !== ':id')

/**
 * The numeric mount each origin's live paths run through (`observedNumericMountOf`), read off the templates that answered and
 * the concrete paths kept for them. A path that only redirects to itself under a prefix is not served where it is spelled.
 */
function numericMountsOf(
  operations: readonly SurfaceOperationRecord[],
): ReadonlyMap<CanonicalOrigin, readonly string[]> {
  const livePaths = new Map<CanonicalOrigin, string[]>()
  for (const { identity, answers, liveExemplar } of operations) {
    const { template } = identity.operation
    const isServed = answers.some(
      a => isLive(a) && !(isRedirect(a.status) && a.locationTemplate?.endsWith(template)),
    )
    if (!isServed) continue
    const known = livePaths.get(identity.origin) ?? []
    livePaths.set(identity.origin, known)
    known.push(template, ...(liveExemplar === null ? [] : [liveExemplar]))
  }
  return new Map([...livePaths].map(([origin, paths]) => [origin, observedNumericMountOf(paths)]))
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

/**
 * The mounts each handler file's own routes show: a literal prefix `P` under which two or more of its routes, each answered
 * only `404` as spelled, drew `2xx` at `P + template` with the same method in the same universe. A live path another file
 * registered is that file's route, and a template without a literal segment (`/`, `/:id`) matches any path: neither counts.
 */
function handlerMountsOf(
  operations: readonly SurfaceOperationRecord[],
): (o: SurfaceOperationRecord) => ReadonlySet<string> {
  interface ServedUnder {
    readonly prefix: string
    readonly answers: readonly SurfaceAnswer[]
    readonly files: readonly string[]
  }
  /** Each operation answered `2xx`, by every template that ends its path after a literal prefix. */
  const served = new Map<string, ServedUnder[]>()
  for (const o of operations) {
    const { origin, operation } = o.identity
    const answers = o.answers.filter(a => a.status >= 200 && a.status < 300)
    if (answers.length === 0 || !isBare(operation)) continue
    const segments = operation.template.split('/').slice(1)
    for (let cut = 1; cut < segments.length && segments[cut - 1] !== ':id'; cut += 1) {
      const key = placeOf(origin, `${operation.method} /${segments.slice(cut).join('/')}`)
      const under = { prefix: `/${segments.slice(0, cut).join('/')}`, answers, files: filesOf(o) }
      served.set(key, [...(served.get(key) ?? []), under])
    }
  }
  /** `<origin> <file>` -> prefix -> the routes that show it. */
  const shown = new Map<string, Map<string, Set<string>>>()
  for (const o of operations) {
    const { origin, operation } = o.identity
    if (!hasLiteral(operation.template) || !isBare(operation) || !isUnservedSourceSpelling(o))
      continue
    for (const { prefix, answers, files } of served.get(placeOf(origin, operation.key)) ?? []) {
      if (!isObservedPair(o.answers, answers)) continue
      for (const file of filesOf(o)) {
        if (files.length > 0 && !files.includes(file)) continue
        const at = placeOf(origin, file)
        const byPrefix = shown.get(at) ?? new Map<string, Set<string>>()
        shown.set(at, byPrefix.set(prefix, (byPrefix.get(prefix) ?? new Set()).add(operation.key)))
      }
    }
  }
  return o =>
    new Set(
      filesOf(o)
        .flatMap(file => [...(shown.get(placeOf(o.identity.origin, file)) ?? [])])
        .flatMap(([prefix, routes]) => (routes.size >= 2 ? [prefix] : [])),
    )
}

/** A template and, for an item, its collection: a hidden or missing record answers `404` on a path its collection proves live. */
const withCollection = (template: string): string[] =>
  template.endsWith('/:id') ? [template, template.slice(0, -'/:id'.length) || '/'] : [template]

/**
 * Reads the mounted spellings of each operation: the one the app redirected it to, else, for a source spelling the app
 * does not serve as spelled, every operation an observed mount of its origin or of its handler file joins it to, where a
 * universe that was asked for the spelling (any universe, for a path nobody asked for) answered with any method; else the
 * one operation the origin's own mount joins it to, while nobody asked for that path (`originMounts`). Each is a route of
 * its own: what was sent or proved under one mount says nothing of another. `[]`: it stands as spelled (no such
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
  const prefixes = new Map<CanonicalOrigin, Set<string>>()
  /** The places of the mounts that hold for a whole origin, `''` the root: a served spec's base, a root redirect's directory, the number. */
  const originMounts = new Set<string>()
  const observe = (origin: CanonicalOrigin, path: string, isOriginMount: boolean): void => {
    const prefix = path.endsWith('/') ? path.slice(0, -1) : path
    if (isOriginMount) originMounts.add(placeOf(origin, prefix))
    if (prefix !== '') prefixes.set(origin, (prefixes.get(origin) ?? new Set()).add(prefix))
  }
  // A `root_redirect` / `auth_path` sighting counts as the path it is, never the directory above it: `/ctx/login` names a
  // page, `/ctx/` a mount. Either way only an answer beneath it (`isObservedPair`) makes it one.
  for (const m of mounts) {
    const isDirectory = m.kind === 'root_redirect' && m.path.endsWith('/')
    observe(m.origin, m.path, m.kind === 'served_spec' || isDirectory)
  }
  // The ledger spells the number `:id`, in templates and redirect targets alike.
  const numericMounts = numericMountsOf(operations)
  for (const [origin, mount] of numericMounts)
    if (mount.length > 0) observe(origin, `/${[...mount.slice(0, -1), ':id'].join('/')}`, true)
  const redirected = new Map<SurfaceOperationRecord, SurfaceOperationRecord>()
  for (const o of operations) {
    const record = redirectedRecordOf(o, byKey, numericMounts.get(o.identity.origin))
    if (record === null) continue
    redirected.set(o, record)
    const { origin, operation } = record.identity
    observe(origin, operation.template.slice(0, -o.identity.operation.template.length), false)
  }
  const beneath = new Map<string, readonly SurfaceAnswer[]>()
  /** Every answer on a path beneath a mount, whatever the method. */
  const answersBeneath = (origin: CanonicalOrigin, prefix: string): readonly SurfaceAnswer[] => {
    const place = placeOf(origin, prefix)
    const known = beneath.get(place)
    if (known !== undefined) return known
    // The ledger spells an id in the mount `:id`, as it does in every template.
    const mount = surfaceOperationOf('GET', prefix, 'source')?.template
    const under = operations.flatMap(({ identity, answers }) =>
      identity.origin === origin && identity.operation.template.startsWith(`${mount}/`)
        ? answers
        : [],
    )
    beneath.set(place, under)
    return under
  }
  const mountsOfHandler = handlerMountsOf(operations)
  return o => {
    const to = redirected.get(o)
    if (to !== undefined) return [{ operation: to.identity.operation, record: to }]
    if (!isUnservedSourceSpelling(o)) return []
    const { origin, operation } = o.identity
    const spelled = answersOn(origin, operation.template)
    // Once any method drew an answer on the bare path, only a universe that gave one speaks for its mounted twin.
    const isUnasked = spelled.length === 0 && hasLiteral(operation.template)
    const isServedUnder = (answers: readonly SurfaceAnswer[]): boolean =>
      isUnasked ? answers.some(isLive) : isObservedPair(spelled, answers)
    // Nested mounts (`/x`, `/x/api`) can join one spelling to the same operation: that is one match, not two.
    const matches = new Map<string, MountedSpelling>()
    /** Every operation a mount the app answers beneath joins it to, nobody having asked for that path. */
    const candidates = new Map<string, { readonly at: SurfaceOperation; isOriginMount: boolean }>()
    let isMountedAsSpelled = originMounts.has(placeOf(origin, ''))
    for (const prefix of new Set([...(prefixes.get(origin) ?? []), ...mountsOfHandler(o)])) {
      const variant = operation.dispatch === '' ? '' : `?${operation.dispatch}`
      const path = `${joinMountPath(prefix, operation.template)}${variant}`
      const at = surfaceOperationOf(operation.method, path, 'source')
      // A template that already spells the whole mount is no other operation.
      if (at === null) continue
      if (at.template === operation.template) {
        isMountedAsSpelled = true
        continue
      }
      const record = byKey.get(placeOf(origin, at.key)) ?? null
      const mounted = answersOn(origin, at.template)
      // Open work alone moves: with no `404` on the bare path, a mounted operation on record may be another route, and what
      // was sent or proved there never closes this one.
      const isShown =
        (isUnasked && record === null && mounted.some(isLive)) || isObservedPair(spelled, mounted)
      const isOpen = record === null && mounted.length === 0 && hasLiteral(operation.template)
      if (!isShown && !(isOpen && isServedUnder(answersBeneath(origin, prefix)))) continue
      if (!isOnlyUnder(origin, prefix, operation.template)) continue
      if (isShown) {
        matches.set(at.key, { operation: at, record })
        continue
      }
      const isOriginMount =
        originMounts.has(placeOf(origin, prefix)) || candidates.get(at.key)?.isOriginMount === true
      candidates.set(at.key, { at, isOriginMount })
    }
    if (matches.size > 0) return [...matches.values()]
    // Two mounts that spell it differently, or a root that is one itself, leave its place open: it stands as spelled.
    const [only, ...others] = candidates.values()
    if (only === undefined || others.length > 0 || isMountedAsSpelled) return []
    return only.isOriginMount ? [{ operation: only.at, record: null }] : []
  }
}

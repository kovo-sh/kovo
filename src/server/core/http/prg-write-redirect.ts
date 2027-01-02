/**
 * The one reading of a redirect that answers a write (`layer: core`; pure, no I/O): Post/Redirect/Get, or a bounce to a
 * sign-in page. Only `302` / `303` answer a write: `307` / `308` move the request on unchanged, and a `301` moves the route.
 *
 * The auth-page table and the wire grammar stay in `next-flight.ts`; this module adds the base path an app is served under,
 * so `/ctx/login` is a sign-in page wherever the run saw `/ctx` to be a mount, and a plain page (`/team/sso`) where it did not.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ObservedMountFact } from '../coverage/surface-ledger-types.ts'
import { isNumericSegment } from '../url/id-segment-shape.ts'
import { rootRedirectMountPrefix } from '../url/mount-prefix.ts'
import { authSinkPathKind, type AuthSinkPathKind, isAuthRedirectTarget } from './next-flight.ts'
import type { RedirectEffect } from './redirect-target-types.ts'

const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)

/** Reads auth pages at the root and beneath each observed mount of their origin. */
export class MountedAuthSinkMatcher {
  private readonly mounts: readonly (readonly string[])[]

  constructor(observedMounts: readonly string[]) {
    this.mounts = observedMounts.map(segmentsOf)
  }

  /** What auth page `path` is, as spelled or past a mount; `null`: none. */
  kindOf(path: string): AuthSinkPathKind | null {
    const segments = segmentsOf(path)
    // A mount spells its number `:id`, as the surface ledger's templates do.
    const isUnder = (mount: readonly string[]): boolean =>
      mount.every((m, i) => {
        const segment = segments[i] ?? ''
        return segment === m || (m === ':id' && isNumericSegment(segment))
      })
    const mounted = this.mounts
      .filter(isUnder)
      .map(mount => authSinkPathKind(`/${segments.slice(mount.length).join('/')}`))
    return [authSinkPathKind(path), ...mounted].find(kind => kind !== null) ?? null
  }

  /** Whether a raw `Location` answered on `origin` leads to an auth page or an identity provider's request. */
  isAuthTarget(location: string, origin: string): boolean {
    if (isAuthRedirectTarget(location, origin)) return true
    const to = URL.parse(location, origin)
    return (
      to !== null && to.origin === URL.parse(origin)?.origin && this.kindOf(to.pathname) !== null
    )
  }
}

/** Where the answer points: its raw `Location`, or what the surface ledger kept of one. */
export type WriteRedirectTarget =
  | { readonly kind: 'location'; readonly location: string; readonly origin: string }
  | {
      readonly kind: 'template'
      /** A path on the app's own origin, `<origin><path>` elsewhere, or `null`. */
      readonly path: string | null
      /** `unread`: an older row that holds no reading of its target. */
      readonly effect: RedirectEffect | 'unread'
    }

export interface WriteRedirectAnswer {
  readonly status: number | null
  readonly target: WriteRedirectTarget
}

export type PrgWriteClassification =
  /** The app carried the write out and sent the browser on. */
  | { readonly kind: 'prg_write' }
  /** It turned the write away to a sign-in page. */
  | { readonly kind: 'auth_sink' }
  /** Any status but `302` / `303`. */
  | { readonly kind: 'not_see_other' }
  /** A `302` / `303` that does not tell where it leads on the app's own origin. */
  | { readonly kind: 'no_target' }

function classifyTarget(
  target: WriteRedirectTarget,
  sinks: MountedAuthSinkMatcher,
): PrgWriteClassification {
  switch (target.kind) {
    case 'location': {
      const { location, origin } = target
      if (location.trim() === '') return { kind: 'no_target' }
      return { kind: sinks.isAuthTarget(location, origin) ? 'auth_sink' : 'prg_write' }
    }
    case 'template': {
      const { path, effect } = target
      if (effect === 'sign_in_bounce') return { kind: 'auth_sink' }
      // A write that stored a cookie did more than turn the client away, wherever it leads.
      if (effect === 'session_cookie_issued') return { kind: 'prg_write' }
      const ownPath = path?.startsWith('/') ? path : null
      if (ownPath === null) return { kind: effect === 'unread' ? 'no_target' : 'prg_write' }
      return { kind: sinks.kindOf(ownPath) === null ? 'prg_write' : 'auth_sink' }
    }
    default:
      return assertNever(target, 'WriteRedirectTarget')
  }
}

/** Reads the answer to a write; the caller vouches that it was one. `observedMounts`: those of the origin that answered. */
export function classifyWriteRedirect(
  { status, target }: WriteRedirectAnswer,
  observedMounts: readonly string[],
): PrgWriteClassification {
  return status === 302 || status === 303
    ? classifyTarget(target, new MountedAuthSinkMatcher(observedMounts))
    : { kind: 'not_see_other' }
}

/** The mounts a run observed on an origin, as path prefixes (`[]`: none). */
export type SignInMountReader = (origin: string) => readonly string[]

/** The mount a sighting names, or `null`: a page alone (`/dashboard`) names none. */
function mountOf({ kind, path }: Pick<ObservedMountFact, 'kind' | 'path'>): string | null {
  const segments = segmentsOf(path)
  switch (kind) {
    case 'served_spec':
      return segments.length === 0 ? null : `/${segments.join('/')}`
    case 'root_redirect':
      return rootRedirectMountPrefix(path)
    case 'auth_path': {
      // What stands in front of the sign-in route the host itself used: `/ctx/auth/login` -> `/ctx`.
      const cut = segments.findIndex((_, i) => authSinkPathKind(`/${segments.slice(i).join('/')}`))
      return cut <= 0 ? null : `/${segments.slice(0, cut).join('/')}`
    }
    default:
      return assertNever(kind, 'ObservedMountKind')
  }
}

/** Reads the mounts that `sightings` show, per origin. */
export function signInMountsOf(
  sightings: readonly (Pick<ObservedMountFact, 'kind' | 'path'> & { readonly origin: string })[],
): SignInMountReader {
  const byOrigin = new Map<string, Set<string>>()
  for (const sighting of sightings) {
    const mount = mountOf(sighting)
    if (mount === null) continue
    byOrigin.set(sighting.origin, (byOrigin.get(sighting.origin) ?? new Set()).add(mount))
  }
  return origin => [...(byOrigin.get(origin) ?? [])]
}

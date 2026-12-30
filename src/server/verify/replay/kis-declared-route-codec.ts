/**
 * The ONE lossless encode / strict decode of the kernel's host-sealed `DeclaredProbeRoute` on a tenancy capsule's
 * `claims.declaredProbeRoute` (`layer: verify`, pure), so a read judged on declared route words replays the same.
 *
 * Wire shape: the segments by position, a spelled word or `null`. `unattested` is omitted, so an older capsule keeps its
 * exact bytes and hydrates `unattested`. Any other value is malformed and the capsule reader refuses the capsule.
 */
import type { DeclaredProbeRoute } from '../../kernel/support/tenancy-types.ts'

/** The capsule encoding of an attested route. */
export type KisDeclaredProbeRoute = readonly (string | null)[]

type KisDeclaredProbeRouteRead = DeclaredProbeRoute | { readonly kind: 'malformed' }

const UNATTESTED: DeclaredProbeRoute = Object.freeze({ kind: 'unattested' })

export function encodeKisDeclaredProbeRoute(route: DeclaredProbeRoute | undefined): {
  readonly declaredProbeRoute?: KisDeclaredProbeRoute
} {
  return route?.kind === 'attested' ? { declaredProbeRoute: [...route.segments] } : {}
}

const isSegment = (v: unknown): v is string | null =>
  v === null || (typeof v === 'string' && v !== '' && !v.includes('/'))

export function decodeKisDeclaredProbeRoute(claims: object): KisDeclaredProbeRouteRead {
  if (!Object.hasOwn(claims, 'declaredProbeRoute')) return UNATTESTED
  const raw = (claims as { readonly declaredProbeRoute?: unknown }).declaredProbeRoute
  return Array.isArray(raw) && raw.length > 0 && raw.every(isSegment)
    ? { kind: 'attested', segments: Object.freeze([...raw]) }
    : { kind: 'malformed' }
}

/** The kernel input's route; a malformed one never reaches hydrate (the reader refuses it) and still clears nothing. */
export function hydrateKisDeclaredProbeRoute(claims: object): DeclaredProbeRoute {
  const read = decodeKisDeclaredProbeRoute(claims)
  return read.kind === 'malformed' ? UNATTESTED : read
}

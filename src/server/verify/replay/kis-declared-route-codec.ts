/**
 * The ONE encode / strict decode of the kernel's host-sealed `DeclaredProbeRoute` on a tenancy capsule's
 * `claims.declaredProbeRoute` (`layer: verify`, pure), so a read judged on declared route words replays the same.
 *
 * Wire shape: one boolean per segment of the probe's path, `true` where the declared route spells it. The words are read
 * back off the recorded path. A copy in the claims would be kept as it is by the sanitizer, which then could not seal an
 * issued token of the same spelling on the path. `unattested` is omitted, so an older capsule keeps its exact bytes and
 * hydrates `unattested`. Any other value is malformed and the capsule reader refuses the capsule.
 */
import { segDecoded } from '../../kernel/oracles/missing-authentication-unauth-tokens.ts'
import type { DeclaredProbeRoute } from '../../kernel/support/tenancy-types.ts'
import type { KernelInputSnapshotV1 } from './kernel-input-snapshot.ts'

/** The capsule encoding of an attested route. */
export type KisDeclaredProbeRoute = readonly boolean[]

type KisDeclaredProbeRouteRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'recorded'; readonly spelled: KisDeclaredProbeRoute }
  | { readonly kind: 'malformed' }

const UNATTESTED: DeclaredProbeRoute = Object.freeze({ kind: 'unattested' })

/** The decoded segments of a probe path, as the kernel compares them. */
const probeSegmentsOf = (path: string): readonly (string | null)[] =>
  path.split('#', 1)[0]!.split('?', 1)[0]!.split('/').filter(Boolean).map(segDecoded)

/** A word the path does not hold at its position clears nothing in the kernel, so it is recorded as not spelled. */
export function encodeKisDeclaredProbeRoute(
  route: DeclaredProbeRoute | undefined,
  probePath: string,
): { readonly declaredProbeRoute?: KisDeclaredProbeRoute } {
  if (route?.kind !== 'attested') return {}
  const sent = probeSegmentsOf(probePath)
  if (sent.length !== route.segments.length) return {}
  return { declaredProbeRoute: route.segments.map((word, i) => word !== null && word === sent[i]) }
}

export function decodeKisDeclaredProbeRoute(claims: object): KisDeclaredProbeRouteRead {
  if (!Object.hasOwn(claims, 'declaredProbeRoute')) return { kind: 'absent' }
  const raw = (claims as { readonly declaredProbeRoute?: unknown }).declaredProbeRoute
  return Array.isArray(raw) && raw.length > 0 && raw.every(v => typeof v === 'boolean')
    ? { kind: 'recorded', spelled: raw }
    : { kind: 'malformed' }
}

/** The kernel input's route. A malformed one never reaches hydrate, and one of another length clears nothing. */
export function hydrateKisDeclaredProbeRoute(
  claims: object,
  probePath: string,
): DeclaredProbeRoute {
  const read = decodeKisDeclaredProbeRoute(claims)
  const sent = probeSegmentsOf(probePath)
  if (read.kind !== 'recorded' || read.spelled.length !== sent.length) return UNATTESTED
  return { kind: 'attested', segments: sent.map((word, i) => (read.spelled[i] ? word : null)) }
}

/** What a capsule's probe sent in the parameters of its declared route (empty: no route is recorded). */
export function declaredParametersOf({
  claims,
  facts,
}: Pick<KernelInputSnapshotV1, 'claims' | 'facts'>): ReadonlySet<string> {
  const path = facts.find(f => f.exchangeId === claims.probe)?.path
  if (path === undefined) return new Set()
  const route = hydrateKisDeclaredProbeRoute(claims, path)
  if (route.kind === 'unattested') return new Set()
  return new Set(
    probeSegmentsOf(path).flatMap((sent, i) =>
      sent !== null && route.segments[i] === null ? [sent] : [],
    ),
  )
}

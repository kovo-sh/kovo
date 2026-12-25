/** The routes the wire answered live (raw host facts): each with its live statuses and one concrete path that answered `2xx`. */
import type { LiveRoute } from './swarm-route-ledger-types.ts'

/**
 * The concrete path a tapped hop proves live (`null`: not a `2xx`, answered by a lab fork, or a host-owned value was
 * scrubbed out of it, so the path is no longer sendable).
 */
export function liveExemplarOf(
  hop: {
    readonly origin: string
    readonly wireRoute: string
    readonly status: number
    readonly fork: { readonly kind: 'canonical' | 'fork' }
  },
  targetOrigin: string,
): string | null {
  if (hop.status < 200 || hop.status >= 300 || hop.fork.kind !== 'canonical') return null
  if (hop.wireRoute.split('/').includes(':id')) return null
  return hop.origin === targetOrigin ? hop.wireRoute : `${hop.origin}${hop.wireRoute}`
}

/** Every route the wire answered `2xx` / `3xx`, ledger order: its live statuses and first concrete `2xx` path. */
export const liveRoutesOf = (
  routes: ReadonlyMap<
    string,
    {
      readonly liveExemplar: string | null
      readonly sightings: ReadonlyMap<string, { readonly status: number }>
    }
  >,
): LiveRoute[] =>
  [...routes].flatMap(([op, { liveExemplar, sightings }]) => {
    const live = [...sightings.values()].map(s => s.status).filter(s => s >= 200 && s < 400)
    return live.length === 0 ? [] : [{ op, statuses: [...new Set(live)], liveExemplar }]
  })

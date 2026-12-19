/**
 * `kovo-db-plant --auto --adopt-markers` owner readback port (`OwnerReadbackPort`): for a marker the operator declared
 * an `ownerReadback` route for, GET that route with the candidate row's primary key in its `{pk}` slot, on the owner
 * persona's own origin with ONLY its own static credential frame (`staticPersonaFrame`, redirects never followed). A
 * `2xx` body holding the marker is `shown`, any other `2xx` body `not_shown`, a non-`2xx` / redirect `denied`; no
 * declared route, a login persona (no static frame) or a transport error is `unverifiable` (the set stays ambiguous).
 * The marker, the credential and the response body are never echoed.
 */
import { staticPersonaFrame } from '../../src/server/boundary/custody/persona-extra-headers.ts'
import type {
  OwnerReadbackPort,
  OwnerReadbackVerdict,
} from '../../src/server/runtime/lab/lab-db-seed-adoption-owner-readback.ts'
import type { PersonaBundleEntry } from '../../src/server/runtime/lab/persona-bundle.ts'
import type { AdoptMarker } from './db-plant-adopt.mts'

/** The owner readback port of `markers` (`undeclared` when no marker names a route). */
export function ownerReadbackPortOf(
  entries: readonly PersonaBundleEntry[],
  markers: readonly AdoptMarker[],
): OwnerReadbackPort {
  const routes = new Map(
    markers.flatMap(m =>
      m.ownerReadback === null
        ? []
        : [[JSON.stringify([m.persona, m.plaintext]), m.ownerReadback] as const],
    ),
  )
  if (routes.size === 0) return { kind: 'undeclared' }
  const byHandle = new Map(entries.map(e => [e.handle, e] as const))
  return {
    kind: 'declared',
    read: async (req, row, signal): Promise<OwnerReadbackVerdict> => {
      const route = routes.get(JSON.stringify([req.persona, req.plaintext]))
      const entry = byHandle.get(req.persona)
      if (route === undefined || entry === undefined || entry.authKind === 'login')
        return { kind: 'unverifiable' }
      const origin = new URL(entry.originAllowlist[0]!).origin
      const url = new URL(route.replace('{pk}', encodeURIComponent(row.pk)), origin)
      if (url.origin !== origin) return { kind: 'unverifiable' }
      const frame = staticPersonaFrame({ ...entry, id: entry.handle }, entry.secret)
      try {
        const res = await fetch(url, { headers: frame.headers, redirect: 'manual', signal })
        const body = await res.text()
        if (res.status < 200 || res.status > 299) return { kind: 'denied', status: res.status }
        return body.includes(req.plaintext) ? { kind: 'shown' } : { kind: 'not_shown' }
      } catch {
        signal.throwIfAborted()
        return { kind: 'unverifiable' }
      }
    },
  }
}

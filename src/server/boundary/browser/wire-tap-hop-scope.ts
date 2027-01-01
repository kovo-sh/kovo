/** Which broker scope (run, session jar, fork dial) one wire-tap hop rides. */
import { assertNever } from '../../../shared/run-status.ts'
import { classifyHostLiteral } from '../egress/gateway-address.ts'
import { jarlessScope } from './cors-fulfill-parity.ts'
import type { DefinedBrokerScope, WireTapSite } from './wire-tap.ts'

/**
 * The broker scope of one hop. A `guarded` visit (the render sweep's fence) binds NO broker session jar, so a response's
 * `Set-Cookie` never rotates the persona's run-scoped jar and the sweep renders on. `jarIsolation: 'isolated'` with no session label
 * and no CSRF bind resolves to the broker's `unbound` jar policy (`resolveJarPolicy`): the hop carries the persona's
 * vault custody only. Fields are picked explicitly so a
 * future jar-binding scope field never silently rides a guarded hop.
 */
function brokerScopeOf(site: WireTapSite): DefinedBrokerScope {
  const defined = Object.fromEntries(
    Object.entries(site.brokerScope).filter(([, v]) => v !== undefined),
  ) as DefinedBrokerScope
  const guard = site.requestGuard
  switch (guard.kind) {
    case 'unguarded':
    case 'admitted':
      return defined
    case 'guarded':
      return jarlessScope(defined)
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

/**
 * The broker scope of one hop. A fork's page loads a public passive asset (a CDN script or font) from the host that
 * serves it: no fork has a copy, and the hop carries no jar. A loopback or private host may be the live lab under
 * another name, so its hop keeps the fork dial and the broker refuses it.
 */
export function hopScopeOf(
  site: WireTapSite,
  url: URL,
  assetHydration: boolean,
): DefinedBrokerScope {
  const scope = brokerScopeOf(site)
  const { forkDial, ...live } = scope
  const elsewhere = forkDial !== undefined && url.origin !== forkDial.canonicalOrigin
  const publicHost =
    url.protocol === 'https:' && (classifyHostLiteral(url.hostname) ?? 'public') === 'public'
  return assetHydration && elsewhere && publicHost ? live : scope
}

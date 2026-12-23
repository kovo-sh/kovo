/**
 * `kovo.crossSite` in a forked round (`layer: verify`): its virtual attacker origin drives pages at the canonical target,
 * which no fork dial reroutes, so an origin never opens in a round whose hops run on a fork universe.
 */
import { assertCanonicalUniverse } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveCrossSitePort } from './prove-host-port-seams.ts'
import type { RoundState } from './prove-round-state.ts'

/** The run browser's cross-site opener, refusing `fork_scope_unsupported` while the round is on a fork universe. */
export function canonicalCrossSitePortOf(
  core: Pick<ProveHostCore, 'browser'>,
  state: Pick<RoundState, 'fork'>,
): ProveCrossSitePort {
  if (core.browser.kind === 'unavailable') return core.browser
  const port = core.browser.crossSite
  if (port.kind === 'unavailable') return port
  return {
    kind: 'bound',
    open: async req => {
      assertCanonicalUniverse(state, 'kovo.crossSite')
      return port.open(req)
    },
  }
}

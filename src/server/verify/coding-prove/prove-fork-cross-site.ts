/**
 * `kovo.crossSite` on the live target (`layer: verify`): its virtual attacker origin drives pages at the canonical
 * target, which no fork dial reroutes, so an origin never opens in a round whose hops run on a fork universe, and every
 * request its pages send there passes the round's one live-write guard at the origin's proxy, its only egress.
 *
 * A refused hop never reaches the target and gets no answer. It also voids the round's cross-site evidence: a write the
 * host withheld would otherwise read as "the target changed nothing", which is what a negative control must prove.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { LoopbackForwardHop } from '../../boundary/egress/gateway-types.ts'
import { assertCanonicalUniverse, livePageDialOf } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { GuardedCrossSitePort } from './prove-host-port-seams.ts'
import {
  assertNoLivePrincipalWrite,
  assertNoOpaqueLiveTunnel,
  assertNoUnprovenLiveMessage,
} from './prove-live-principal-seal.ts'
import type { RoundState } from './prove-round-state.ts'

/** The first refused cross-site hop of each round (an entry dies with its round's state). */
const refusedHops = new WeakMap<Pick<RoundState, 'fork'>, Error>()

/** Why the live-write guard refused a cross-site hop of the round (`null`: it refused none). */
export const refusedCrossSiteHopOf = (state: Pick<RoundState, 'fork'>): Error | null =>
  refusedHops.get(state) ?? null

/** Throw the round's refused cross-site hop, if any, before its pages are read as evidence. */
export function assertNoRefusedCrossSiteHop(state: Pick<RoundState, 'fork'>): void {
  const refused = refusedCrossSiteHopOf(state)
  if (refused !== null) throw refused
}

/** The live-write guard of one hop a cross-site page sends to the target. */
async function assertLiveHopAdmitted(
  core: ProveHostCore,
  state: RoundState,
  hop: LoopbackForwardHop,
): Promise<void> {
  const dial = livePageDialOf(state)
  switch (hop.kind) {
    case 'request':
      return assertNoLivePrincipalWrite(
        core,
        state,
        { dial, method: hop.method, url: hop.url },
        'cross_site',
      )
    case 'tunnel':
      return assertNoOpaqueLiveTunnel(core, state, hop.url, 'cross_site')
    case 'ws_upgrade':
      // The handshake alone is a read; the proxy judges every message the page then sends.
      return
    case 'ws_c2s_frame':
      return assertNoUnprovenLiveMessage(core, state, hop, 'cross_site')
    default:
      return assertNever(hop, 'LoopbackForwardHop')
  }
}

/**
 * The round's cross-site opener: refuses `fork_scope_unsupported` while the round is on a fork universe, and guards every
 * hop of the origins it opens. Closing an origin after a refusal throws it, so a host replay on that origin fails too.
 */
export function canonicalCrossSitePortOf(
  core: ProveHostCore,
  state: RoundState,
): GuardedCrossSitePort {
  if (core.browser.kind === 'unavailable') return core.browser
  const port = core.browser.crossSite
  if (port.kind === 'unavailable') return port
  const admit = async (hop: LoopbackForwardHop): Promise<void> => {
    try {
      await assertLiveHopAdmitted(core, state, hop)
    } catch (err) {
      if (!refusedHops.has(state))
        refusedHops.set(state, err instanceof Error ? err : new Error(String(err)))
      throw err
    }
  }
  return {
    kind: 'bound',
    open: async req => {
      assertCanonicalUniverse(state, 'kovo.crossSite')
      const opened = await port.open({ ...req, custody: { kind: 'guarded', admit } })
      if (opened.kind === 'unavailable') return opened
      const close = async (): Promise<void> => {
        await opened.close()
        assertNoRefusedCrossSiteHop(state)
      }
      return { ...opened, close }
    },
  }
}

/**
 * `kovo.crossSite` in a round (`layer: verify`): its virtual attacker origin drives pages at the round's own copy of the
 * target, its fork on a forkable lab. On the live target every request those pages send passes the round's one
 * live-write guard at the origin's proxy, its only egress; a fork is discarded with its round, so it takes any write.
 *
 * A refused hop never reaches the target and gets no answer. It also voids the round's cross-site evidence: a write the
 * host withheld would otherwise read as "the target changed nothing", which is what a negative control must prove.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { admitVisitHop } from '../../boundary/browser/wire-tap-request-guard.ts'
import { WsConnectPermits } from '../../boundary/browser/ws-connect-permits.ts'
import type { LoopbackForwardHop } from '../../boundary/egress/gateway-types.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { roundCookieSourceOf } from './prove-cors-browser-witness.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import { hopLoginUniverseOf, pageHopDialOf, scriptPageDialOf } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundCrossSitePort } from './prove-host-port-seams.ts'
import { admitPageHop, assertNoWithheldPageHop } from './prove-live-page-write-seal.ts'
import {
  assertNoLivePrincipalWrite,
  assertNoOpaqueLiveTunnel,
  assertNoUnprovenLiveMessage,
} from './prove-live-principal-seal.ts'
import { assertPagePersona, forkPageGuard } from './prove-round-browser.ts'
import type { RoundState } from './prove-round-state.ts'

/** A Mode 2 page's sockets are never relayed by the host, so none of its tunnels holds a permit. */
const NO_WS_PERMITS = new WsConnectPermits()

/** The live-write guard of one hop a cross-site page sends to the live target. */
async function assertLiveHopAdmitted(
  core: ProveHostCore,
  state: RoundState,
  dial: HopDial,
  hop: LoopbackForwardHop,
): Promise<void> {
  await pageHopDialOf(core, state, dial, new URL(core.targetOrigin).origin)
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
 * The round's cross-site opener: every origin it opens reaches the target on the round's one dial, behind the guard of
 * that universe. Closing an origin after a refusal throws it, so a host replay on that origin fails too.
 */
export function roundCrossSitePortOf(core: ProveHostCore, state: RoundState): RoundCrossSitePort {
  if (core.browser.kind === 'unavailable') return core.browser
  const port = core.browser.crossSite
  if (port.kind === 'unavailable') return port
  return {
    kind: 'bound',
    dial: () => scriptPageDialOf(core, state),
    open: async req => {
      const dial = await scriptPageDialOf(core, state)
      const admission =
        dial.kind === 'fork'
          ? (hop: LoopbackForwardHop) =>
              admitVisitHop(forkPageGuard(core, state, dial), NO_WS_PERMITS, hop)
          : (hop: LoopbackForwardHop) => assertLiveHopAdmitted(core, state, dial, hop)
      const admit = (hop: LoopbackForwardHop): Promise<void> =>
        admitPageHop(state, () => admission(hop))
      const universe = hopLoginUniverseOf(dial)
      const opened = await port.open({
        ...{ ...req, universe, custody: { kind: 'guarded', admit } },
        cookieSource: roundCookieSourceOf(core, state),
      })
      if (opened.kind === 'unavailable') return opened
      const close = async (): Promise<void> => {
        await opened.close()
        assertNoWithheldPageHop(state)
      }
      const newPage: typeof opened.newPage = async (persona, signal, arming) => {
        assertPagePersona(core, state, dial, persona ?? ANONYMOUS_PERSONA)
        return opened.newPage(persona, signal, arming)
      }
      return { ...opened, dial, newPage, close }
    },
  }
}

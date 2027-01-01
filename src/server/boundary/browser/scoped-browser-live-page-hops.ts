/**
 * The pre-send point of a live page's hops and what its proof round is told of the ones that got no answer. A hop reaches
 * that point only once its CORS preflight is answered, so a request the app refuses there never claims the round's probe
 * or brokers its pre-probe arms.
 */
import type { AsyncLocalStorage } from 'node:async_hooks'
import { assertNever } from '../../../shared/run-status.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import type { LiveRoundPendingHop, LiveRoundTap } from './scoped-browser-live-page-types.ts'
import type { WireTapUndelivered } from './wire-tap-delivery.ts'
import {
  browserForwardedHeaders,
  carriesOperation,
  requestSurfaceOf,
  tappedBodyOf,
} from './wire-tap-resource-types.ts'
import type { BrowserHopQuiesce, WireTapHopFacts, WireTapRoute } from './wire-tap.ts'

type InterceptedRequest = ReturnType<WireTapRoute['request']>

/**
 * The pre-send view of a hop (`null`: a body Chromium does not expose losslessly, which the WireTap refuses before the
 * broker). Headers are credential-less, except on a static resource: it is only read for what it may carry.
 */
function pendingRoundHopOf(
  request: InterceptedRequest,
  persona: string | null,
  isStatic: boolean,
): LiveRoundPendingHop | null {
  const url = URL.parse(request.url())
  if (url === null) return null
  const method = request.method().toUpperCase()
  const raw = asRawCallerHeaders(request.headers())
  const body = tappedBodyOf(method, raw, request)
  if (body.kind === 'unavailable') return null
  const headers = browserForwardedHeaders(raw, {
    assetHydration: false,
    principal: isStatic ? 'credentialed' : 'credentialless',
  })
  return { url, persona, method, headers, body }
}

/** What the round's pre-send point made of a hop: refused there (its phase was told), or let through at this instant. */
type PreSend =
  | { readonly kind: 'refused' }
  | { readonly kind: 'sent'; readonly order: number; readonly atMs: number }

interface LiveRoundHops {
  /** The WireTap's `beforeWireSend`. */
  readonly beforeWireSend: (admitted: BrowserHopQuiesce) => Promise<void>
  /** The round tick a hop left at; `null` outside a round, or when it never left. */
  readonly sentOrderOf: (hop: WireTapHopFacts) => number | null
  /** Tells the round of a hop that got no answer. */
  readonly noteUndelivered: (url: URL, hop: WireTapHopFacts, delivery: WireTapUndelivered) => void
}

export function openLiveRoundHops(lease: {
  readonly round: LiveRoundTap | null
  readonly persona: string | null
  /** Runs in the async context that opened the lease (its `kovo.diff` phase). */
  readonly inOpener: ReturnType<typeof AsyncLocalStorage.snapshot>
  /** The Chromium request being intercepted. */
  readonly intercepted: () => InterceptedRequest | undefined
}): LiveRoundHops {
  const { round, persona, inOpener } = lease
  // Keyed by the hop's own admission object (one fresh object per hop).
  const preSends = new WeakMap<BrowserHopQuiesce, PreSend>()
  const preSendOf = ({ admission }: WireTapHopFacts): PreSend | undefined =>
    admission === null ? undefined : preSends.get(admission)
  return {
    beforeWireSend: async admitted => {
      if (round === null) return
      // Hook 1: the round's pre-probe arms land strictly before this hop's send tick.
      const request = lease.intercepted()
      // Media is only judged by its answer, so until then it is read as a passive hop: it arms nothing.
      const isStatic =
        request !== undefined && !carriesOperation(requestSurfaceOf(request.resourceType()))
      const pending = request && pendingRoundHopOf(request, persona, isStatic)
      preSends.set(admitted, { kind: 'refused' })
      if (pending && isStatic) inOpener(() => round.onStaticHop(pending))
      else if (pending) await inOpener(() => round.beforeSend(pending))
      preSends.set(admitted, { kind: 'sent', order: round.tick(), atMs: Date.now() })
    },
    sentOrderOf: hop => {
      const preSend = preSendOf(hop)
      return preSend?.kind === 'sent' ? preSend.order : null
    },
    noteUndelivered: (url, hop, delivery) => {
      if (round === null || hop.admission === null) return
      if (!carriesOperation(requestSurfaceOf(hop.resourceType))) return
      const { method, resourceType, headers, body, preflightSentAtMs } = hop
      const request = { url, persona, method, resourceType, headers, body }
      const preSend = preSendOf(hop)
      switch (delivery.kind) {
        case 'preflight_refused':
          return inOpener(() =>
            round.onUnsent({ ...request, preflightSentAtMs, cause: 'preflight_refused' }),
          )
        case 'host_refused': {
          const cause = preSend?.kind === 'refused' ? 'before_send_refused' : 'host_refused'
          return inOpener(() => round.onUnsent({ ...request, preflightSentAtMs, cause }))
        }
        case 'broker_unanswered': {
          // It may have reached the wire; its preflight showed the URL there first.
          const sentAtMs = preflightSentAtMs ?? (preSend?.kind === 'sent' ? preSend.atMs : 0)
          return inOpener(() => round.onUnrecorded({ ...request, sentAtMs }))
        }
        default:
          return assertNever(delivery, 'WireTapUndelivered')
      }
    },
  }
}

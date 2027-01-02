/**
 * When a stored `browser_exec` round renders its viewers' clean twins (`layer: verify`): before each persona's first state
 * change after its nonce was minted, and again right before the write that plants the nonce. The early captures still see a
 * page the round deletes and uploads anew (one per persona: an anonymous sign-in sent first must not stand for the later
 * change that deletes it); the last sees every page as it stood when the plant left. All are kept, by viewer and URL (`PrewriteTwinSet.over`), and settled by `prove-browser-exec-settlement.ts`.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import type { BrowserExecRenderSweep } from './prove-browser-exec-settlement.ts'
import type {
  RoundPrewriteTwins,
  SettlementPrewriteTwins,
} from './prove-browser-exec-twin-controls.ts'
import { siblingTwinsOf } from './prove-browser-exec-sibling-pass.ts'
import {
  capturePrewriteTwins,
  type PrewriteTwinSet,
  type RenderSweepBudget,
  type RenderSweepHost,
} from './prove-browser-render-sweep.ts'
import type { TwinCaptureKind } from './prove-browser-twin-capture-room.ts'
import type { BrowserExecNonceMintRecord, RoundState } from './prove-round-state.ts'

export const sweepHostOf = (
  state: RoundState,
  sweep: Extract<BrowserExecRenderSweep, { kind: 'bound' }>,
  mint: BrowserExecNonceMintRecord,
): RenderSweepHost => ({
  ...sweep,
  exchanges: state.exchanges,
  attestationNonce: mint.nonce,
})

interface CapturedTwins {
  readonly kind: 'captured'
  /** The planting write's own capture ran: the round's last one. */
  readonly planted: boolean
  /** Who sent the state changes a capture ran before (none yet over the renders of a sibling replay's harmless pass). */
  readonly changedBy: ReadonlySet<string>
  readonly prewrite: RoundPrewriteTwins
  /** What the captures rendered on the round's own state; `null`: only a harmless pass rendered, on another fork. */
  readonly own: PrewriteTwinSet | null
}

/** A round's pre-write capture: still rendering (`done` never rejects), or its twins. */
type PrewriteCapture = { readonly kind: 'capturing'; readonly done: Promise<void> } | CapturedTwins

/** Pre-write clean twins of a round, under the nonce they were armed with (live and die with the round). */
const prewriteTwinsByRound = new WeakMap<RoundState, PrewriteCapture>()

export const prewriteTwinsOf = (state: RoundState): SettlementPrewriteTwins | null => {
  const capture = prewriteTwinsByRound.get(state)
  if (capture?.kind !== 'captured') return null
  const { prewrite } = capture
  const sibling = siblingTwinsOf(state)
  const harmlessSibling = sibling?.nonce === prewrite.nonce ? sibling.twins : null
  return { ...prewrite, harmlessSibling }
}

/** The resolved hop `prepareExchange` is about to send (handles substituted), plus the round handles it carried. */
type RenderSweepWriteHop = Pick<
  PreProbeHop,
  | 'persona'
  | 'method'
  | 'resolvedUrl'
  | 'query'
  | 'resolvedHeaders'
  | 'resolvedBody'
  | 'usedHandles'
>

/**
 * `budget` as it stands now, spent by elapsed time alone. The round clock stops while another hop of the script is on the
 * wire (`holdForHttpWait`), so on that clock each hung twin page could take the whole budget again before the write leaves.
 */
function wallBoundedBudget(budget: RenderSweepBudget, runtime: HostRuntime): RenderSweepBudget {
  const startedAt = runtime.monotonicNow()
  const startedWithMs = budget.remainingMs()
  return {
    remainingMs: () => {
      const left = budget.remainingMs()
      if (left === null || startedWithMs === null) return null
      return Math.min(left, startedWithMs - (runtime.monotonicNow() - startedAt))
    },
  }
}

/**
 * Before each persona's first non-read hop after the round's `browserExecNonce` mint reaches the wire, and again before the
 * first one that carries the nonce, capture the clean twins of every viewer distinct from the hop's actor (armed with that nonce),
 * so the settlement can pair its post-write renders. A no-op on explore rounds, read hops, rounds with no sink nonce, and
 * once the planting write's own capture ran. A non-read hop sent while a capture still renders waits for it, so nothing
 * the round changes reaches the wire under a twin.
 */
export function captureRenderSweepTwinsBeforeWrite(
  state: RoundState,
  hop: RenderSweepWriteHop,
  sweepOf: () => BrowserExecRenderSweep,
): Promise<void> {
  return captureTwinsBeforeWrite(state, hop, sweepOf, 'script_hop')
}

/** {@link captureRenderSweepTwinsBeforeWrite} for a page's own write, held under a `sweepOf` budget of the capture's own. */
export function captureTwinsBeforePausedPageWrite(
  state: RoundState,
  hop: RenderSweepWriteHop,
  sweepOf: () => BrowserExecRenderSweep,
): Promise<void> {
  return captureTwinsBeforeWrite(state, hop, sweepOf, 'paused_page_write')
}

async function captureTwinsBeforeWrite(
  state: RoundState,
  hop: RenderSweepWriteHop,
  sweepOf: () => BrowserExecRenderSweep,
  kind: TwinCaptureKind,
): Promise<void> {
  if (state.explore) return
  const planted = state.browserExecNonces.find(m => hop.usedHandles.has(m.handle))
  const mint = planted ?? state.browserExecNonces.at(-1)
  if (mint === undefined) return
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody,
  })
  if (decoded.isReadOperation) return
  let held = prewriteTwinsByRound.get(state)
  while (held?.kind === 'capturing') {
    await held.done
    held = prewriteTwinsByRound.get(state)
  }
  const sibling = held === undefined ? siblingTwinsOf(state) : null
  if (sibling !== null)
    held = {
      ...{ kind: 'captured', planted: false, changedBy: new Set() },
      ...{ prewrite: sibling, own: null },
    }
  if (held?.planted || (planted === undefined && held?.changedBy.has(hop.persona))) return
  const sweep = sweepOf()
  // No browser: no twin to capture (the settlement sweep is unavailable too and settles the manual path).
  if (sweep.kind === 'unavailable') return
  const settled = Promise.withResolvers<void>()
  prewriteTwinsByRound.set(state, { kind: 'capturing', done: settled.promise })
  let twins: PrewriteTwinSet | null = null
  try {
    const budget = wallBoundedBudget(sweep.budget, state.clock.runtime)
    const host = sweepHostOf(state, { ...sweep, budget }, mint)
    const earlier = held?.prewrite.nonce === mint.nonce ? held.own : null
    twins = await capturePrewriteTwins(host, hop.persona, decoded.operationKey, kind, earlier)
  } finally {
    const sent = { planted: planted !== undefined, persona: hop.persona }
    const next = twins === null ? held : capturedOver(held, sent, { nonce: mint.nonce, twins })
    if (next === undefined) prewriteTwinsByRound.delete(state)
    else prewriteTwinsByRound.set(state, next)
    settled.resolve()
  }
}

/** `prewrite` over the round's earlier captures, whose renders count only under the same armed nonce. */
function capturedOver(
  earlier: CapturedTwins | undefined,
  sent: { readonly planted: boolean; readonly persona: string },
  { nonce, twins }: RoundPrewriteTwins,
): CapturedTwins {
  const same = earlier?.prewrite.nonce === nonce ? earlier : null
  return {
    kind: 'captured',
    planted: sent.planted,
    changedBy: new Set([...(earlier?.changedBy ?? []), sent.persona]),
    prewrite: { nonce, twins: same === null ? twins : twins.over(same.prewrite.twins) },
    own: same === null || same.own === null ? twins : twins.over(same.own),
  }
}

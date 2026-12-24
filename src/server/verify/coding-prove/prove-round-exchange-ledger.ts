/**
 * The round exchange ledger (`layer: verify`): the one commit every channel that records into a round goes through
 * (`kovo.http` hops and round-bound live page hops), and its jar-rotation listeners. Nothing here sends.
 */
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { recordHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { hostMintedExchangeId, type RoundState } from './prove-round-state.ts'
import { attributeCanaryMints } from './support/prove-exchange-custody-leaves.ts'

/** One answered hop as {@link commitRoundExchange} commits it (`kovo.http` hop or a round-bound live page hop). */
export interface RoundExchangeCommit {
  /** The run recorder's id of the exchange (host fact log), else the round mints one from its `seq`. */
  readonly recorderExchangeId: string | null
  readonly persona: string
  readonly usedHandles: ReadonlySet<string>
  readonly status: number
  readonly roleTag: string | null
  /** BH83 host order: handed to the transport / response landed (ticks of the round's one host order ledger). */
  readonly sentOrder: number
  readonly doneOrder: number
  readonly build: (stamp: {
    readonly exchangeId: string
    readonly seq: number
  }) => RecordedRoundExchange
}

/** Listeners of a round's jar rotations (round-scoped: they die with their `RoundState`). */
const JAR_ROTATION_LISTENERS = new WeakMap<RoundState, Set<(origin: string) => void>>()

/** Subscribe to every committed round exchange whose response rotated a jar (`Set-Cookie`); returns unsubscribe. */
export function onRoundJarRotated(
  state: RoundState,
  listener: (origin: string) => void,
): () => void {
  let listeners = JAR_ROTATION_LISTENERS.get(state)
  if (listeners === undefined) JAR_ROTATION_LISTENERS.set(state, (listeners = new Set()))
  listeners.add(listener)
  return () => void listeners.delete(listener)
}

/**
 * THE round exchange ledger commit shared by every channel that records into a round (`kovo.http` hops and round-bound
 * live page hops): one `seq`, one exchange id, canary attribution, host order, the ledger append, then jar-rotation
 * listeners (a round-bound page re-mirrors the round jar the hop rotated).
 */
export function commitRoundExchange(
  core: ProveHostCore,
  state: RoundState,
  c: RoundExchangeCommit,
): RecordedRoundExchange {
  const seq = ++state.seq
  const exchangeId = c.recorderExchangeId ?? hostMintedExchangeId(core.runId, state, `x${seq}`)
  attributeCanaryMints(state.canaries, c.usedHandles, {
    ...personaInfoOf(core, c.persona),
    persona: c.persona,
    exchangeId,
    seq,
    status: c.status,
    ...(c.roleTag !== null ? { roleTag: c.roleTag } : {}),
  })
  const recorded = c.build({ exchangeId, seq })
  recordHostOrder(state, exchangeId, c.sentOrder, c.doneOrder)
  state.exchanges.push(recorded)
  const rotated = Object.keys(recorded.responseHeaders).some(k => k.toLowerCase() === 'set-cookie')
  if (rotated)
    for (const listener of [...(JAR_ROTATION_LISTENERS.get(state) ?? [])]) listener(recorded.origin)
  return recorded
}

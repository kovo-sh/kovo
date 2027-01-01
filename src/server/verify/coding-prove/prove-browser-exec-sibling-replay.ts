/**
 * Runs the harmless-sibling replay of a stored `browser_exec` round that lacked only its clean twin (`layer: verify`; the
 * passes themselves are described in `prove-browser-exec-sibling-pass.ts`). Each pass is a round of its own, so no oracle
 * ever reads one pass's exchanges beside the other's:
 *
 *   - the harmless pass runs on one twin fork ({@link runTwinForks}), which renders the record it stored for every other
 *     user and is disposed before the next pass starts. It settles nothing.
 *   - the nonce pass is an ordinary proof round on its own fork of the same `S_0`, settled there by the untouched kernel.
 *
 * Any failure of the first pass ends the replay, and a second pass that does not confirm leaves the round's own rejection.
 */
import { decodedRequestOf } from './prove-request-targets.ts'
import { findHandlePlantingWrites } from './prove-browser-planting-write.ts'
import type { BrowserExecRenderSweep } from './prove-browser-exec-settlement.ts'
import { sweepHostOf } from './prove-browser-exec-prewrite-capture.ts'
import { SIBLING_REPLAY_COUNTER, siblingFailureText } from './prove-browser-exec-sibling-pass.ts'
import { recordLiveNavigations } from './prove-browser-exec-live-witness.ts'
import { capturePrewriteTwins, type SweptRender } from './prove-browser-render-sweep.ts'
import {
  activeDialOf,
  type SiblingReplayFailure,
  type SiblingReplayPass,
  type SiblingTwins,
} from './prove-fork-round-ledger.ts'
import { runTwinForks } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dropRunCleanups, scriptRunMarkOf } from './prove-race-pass-sign-ins.ts'
import type { RoundState } from './prove-round-state.ts'
import { recordProveNote, type ProveScriptNote } from './prove-sandbox-api.ts'

type HarmlessPass = Extract<SiblingReplayPass, { readonly kind: 'harmless_sibling' }>

const SIBLING_USAGE =
  'a stored payload round is replayed on a fresh fork with a harmless record in place of the payload'

/** What the harmless pass's fork shows of the record its script stored. */
async function siblingTwinsOn(
  state: RoundState,
  sweep: BrowserExecRenderSweep,
): Promise<HarmlessPass['outcome']> {
  const failed = (reason: SiblingReplayFailure) => ({ kind: 'failed', reason }) as const
  const dial = activeDialOf(state.fork)
  if (dial.kind !== 'fork' || dial.fork.s0Epoch === null) return failed('s0_epoch_unread')
  const { forkId, s0Epoch } = dial.fork
  const { exchanges } = state
  const planted = state.browserExecNonces.flatMap(mint =>
    findHandlePlantingWrites(exchanges, exchanges.length, mint.handle).map(w => ({ mint, ...w })),
  )
  const last = planted.at(-1)
  const actors = new Set(planted.map(w => w.exchange.actorPersona))
  if (last === undefined || actors.size !== 1) return failed('sibling_write_missing')
  if (sweep.kind === 'unavailable') return failed('sibling_page_unrendered')
  // The script's own pages first: one that called the binding decides, whatever a later render of it shows.
  await recordLiveNavigations(state, {
    recordNavigation: nav => void state.browserAttestations.push({ ...nav, navigationId: '' }),
    settledTwinOf: () => null,
    emitCounter: sweep.emitCounter,
  })
  const { mint, exchange } = last
  const { operationKey } = decodedRequestOf(exchange)
  const host = sweepHostOf(state, sweep, mint)
  const twins = await capturePrewriteTwins(host, exchange.actorPersona, operationKey)
  const renders: SweptRender[] = sweep.personas.flatMap(p => [...(twins?.of(p).values() ?? [])])
  const fired = [...state.browserAttestations, ...renders.map(r => r.attestation)].some(
    a => a.callbackCount > 0 || a.rejectedAttempts > 0,
  )
  if (fired) return failed('sibling_fired')
  if (twins === null || renders.length === 0) return failed('sibling_page_unrendered')
  const captured: SiblingTwins = { prewrite: { nonce: mint.nonce, twins }, forkId, s0Epoch }
  return { kind: 'captured', twins: captured }
}

/** The script phase of the harmless pass: the whole script on one twin fork, then its record's pages on that same fork. */
export async function runHarmlessSiblingPass(
  core: ProveHostCore,
  state: RoundState,
  pass: HarmlessPass,
  sweepOf: () => BrowserExecRenderSweep,
  runScript: () => Promise<void>,
): Promise<void> {
  const mark = scriptRunMarkOf(core, state)
  const roleAt = (i: number) => (i === 0 ? 'twin_sibling' : null)
  await runTwinForks(core, state, SIBLING_USAGE, roleAt, async () => {
    try {
      await runScript()
      pass.outcome = await siblingTwinsOn(state, sweepOf())
    } finally {
      // The fork its `afterEach` restores would reach is gone with the pass.
      dropRunCleanups(state, mark)
    }
  })
}

/** What the replay needs of a round attempt. */
interface SiblingAttempt {
  readonly result: { readonly confirmed: boolean; readonly reasonCode?: string }
  readonly notes: Map<string, ProveScriptNote>
}

/** Replay `standing`'s round in its two passes; `null`: the harmless pass left no clean twin, so no payload was sent. */
export async function replayWithHarmlessSibling<A extends SiblingAttempt>(
  core: Pick<ProveHostCore, 'onCounter'>,
  standing: A,
  attempt: (pass: SiblingReplayPass) => Promise<A>,
  cancel: AbortSignal | null,
): Promise<A | null> {
  const count = (outcome: string) => core.onCounter?.(`${SIBLING_REPLAY_COUNTER}.${outcome}`)
  count('attempted')
  const note = (why: string) =>
    recordProveNote(
      standing.notes,
      'harmless_sibling_replay',
      `the host replayed the round with a harmless record as its clean twin: ${why}`,
    )
  const nonces: string[] = []
  const pass: HarmlessPass = {
    ...{ kind: 'harmless_sibling', nonces },
    outcome: { kind: 'failed', reason: 'sibling_script_failed' },
  }
  await attempt(pass)
  if (cancel?.aborted) return null
  const { outcome } = pass
  if (outcome.kind === 'failed') {
    count(outcome.reason)
    note(siblingFailureText(outcome.reason))
    return null
  }
  const probed = await attempt({ kind: 'nonce_probe', nonces, twins: outcome.twins })
  count(probed.result.confirmed ? 'confirmed' : 'not_confirmed')
  if (!probed.result.confirmed)
    note(`the payload pass did not confirm beside it (${probed.result.reasonCode ?? 'unsettled'})`)
  return probed
}

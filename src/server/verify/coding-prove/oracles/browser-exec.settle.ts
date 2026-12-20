/**
 * `browser_exec` route settlement (`layer: verify`): attested browser execution only
 * (`prove-browser-exec-settlement.ts`); an `xss_*` oracle never falls through to a weaker single-hop settlement. An
 * unconfirmed stored round is then re-armed by the stored-sink auto-armer (`auto-armer/families/stored-sink.ts`):
 * a `principal_b` render or a low-privilege replant on an isolated sub-round, adopted only on a kernel confirmation.
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import {
  armStoredSink,
  planStoredSinkArm,
  storedSinkPersonasOf,
} from '../auto-armer/families/stored-sink.ts'
import {
  mintBrowserExecNonce,
  roundRenderSweepOf,
  settleHostBrowserExecRound,
  sweptNavigationsOf,
} from '../prove-browser-exec-settlement.ts'
import { findHandlePlantingWrites } from '../prove-browser-planting-write.ts'
import { credentialFingerprintOf } from '../prove-host-core.ts'
import { dispatchExchange } from '../prove-host-dispatch.ts'
import { roundPersonasOf } from '../prove-host-persona-sessions.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'

/** The round's newest committed (2xx / PRG) write that carried one of its host-minted sink nonces, else `null`. */
function committedNonceWriteOf(state: RoundState): RecordedProveExchange | null {
  const planted = new Set(
    state.browserExecNonces.flatMap(m =>
      findHandlePlantingWrites(state.exchanges, state.exchanges.length, m.handle).map(
        w => w.exchange.exchangeId,
      ),
    ),
  )
  return state.exchanges.findLast(e => planted.has(e.exchangeId)) ?? null
}

export const settle: RouteSettle = async ({ core, state, input }) => {
  const rejected = await settleHostBrowserExecRound(core, state, input)
  const write = committedNonceWriteOf(state)
  const credentialOf = (persona: string) => credentialFingerprintOf(core, persona)
  const plan = planStoredSinkArm({
    rejectCode: rejected.confirmed ? null : rejected.reasonCode,
    write,
    // Every run persona's seed markers are read (a cross-round persona's planted state is never replanted); only the
    // round's own personas are planned as actors.
    personas:
      write === null
        ? []
        : storedSinkPersonasOf(
            { run: [...core.personaMap.values()], round: roundPersonasOf(core, state) },
            write,
            credentialOf,
          ),
    surface: {
      kind: 'browser',
      manualProbe: state.browserAttestations.some(r => r.roleTag === 'probe'),
    },
  })
  return armStoredSink(state, plan, {
    rejected,
    write,
    sweepAs: async (round, persona) => {
      const sweep = roundRenderSweepOf(core, round)
      // `principal_b` pinned to the planned persona; the parent round's pre-write twins pair its renders.
      return sweep.kind === 'bound'
        ? sweptNavigationsOf(round, { ...sweep, personas: [persona] })
        : null
    },
    settle: sub => settleHostBrowserExecRound(core, sub, input),
    mintNonce: sub => mintBrowserExecNonce(sub, core.runId, Date.now()),
    dispatch: (sub, persona, req) => dispatchExchange(core, sub, persona, req),
    onCounter: name => core.onCounter?.(name),
  })
}

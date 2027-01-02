/**
 * Host preparation of `browser_exec` (`layer: verify`): the render sweep, live-witness and twin replays that seal the
 * round's judged navigations (`prove-browser-exec-settlement.ts`); an `xss_*` oracle never falls through to a weaker
 * single-hop settlement. A stored round the kernel would refuse is then re-armed by the stored-sink auto-armer
 * (`choreography/stored-sink.ts`): a `principal_b` render, a low-privilege replant or the credential-free visitor's own
 * view, on an isolated sub-round whose kernel verdict the builder adopts (`adoptStoredSink`).
 */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import {
  armStoredSink,
  planStoredSinkArm,
  storedSinkPersonasOf,
} from '../choreography/stored-sink.ts'
import { judgeBrowserExec, type BrowserExecEvidence } from '../projector/builders/browser-exec.ts'
import { openJudgeBuffer } from '../projector/judge-buffer.ts'
import {
  mintBrowserExecNonce,
  roundRenderSweepOf,
  sealHostBrowserExecRound,
  sweptNavigationsOf,
} from '../prove-browser-exec-settlement.ts'
import type { SealedBrowserExecRound } from '../prove-causal-browser-exec-producer.ts'
import { revisitedPairOf, storedSinkViewOf } from '../prove-browser-exec-visitor-replay.ts'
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

export const prepare: ArmPrepare<BrowserExecEvidence> = async ({ core, state, input }) => {
  const buffer = openJudgeBuffer(core)
  const hold = (sealed: SealedBrowserExecRound) =>
    buffer.hold(port => judgeBrowserExec(port, sealed))
  const round = await sealHostBrowserExecRound(core, state, input, hold)
  // The one evaluation the round stands on: its reason plans the re-arm, and the builder commits it.
  const judged = buffer.adopt(round.held, round.held.value)
  const write = committedNonceWriteOf(state)
  const credentialOf = (persona: string) => credentialFingerprintOf(core, persona)
  const view = storedSinkViewOf(round)
  // A rejected round's reason (the pair `rejectRank` picked) only plans the re-arm; it never confirms.
  const plan = planStoredSinkArm({
    rejectCode: judged.confirmed ? null : judged.reasonCode,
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
    surface: { kind: 'browser', probeSource: round.probeSource, view },
  })
  const rearmed = await armStoredSink(state, plan, {
    write,
    view,
    sweepAs: async (parent, persona) => {
      const sweep = roundRenderSweepOf(core, parent)
      // `principal_b` pinned to the planned persona; the parent round's pre-write twins pair its renders.
      return sweep.kind === 'bound'
        ? sweptNavigationsOf(parent, { ...sweep, personas: [persona] })
        : null
    },
    revisitAs: (parent, persona, view) =>
      revisitedPairOf(parent, roundRenderSweepOf(core, parent), persona, view),
    seal: sub => sealHostBrowserExecRound(core, sub, input, hold),
    judge: sealed => hold(sealed).value,
    mintNonce: sub => mintBrowserExecNonce(sub, core.runId, Date.now()),
    dispatch: (sub, persona, req) => dispatchExchange(core, sub, persona, req),
    onCounter: name => core.onCounter?.(name),
  })
  return { kind: 'ready', evidence: { round: buffer.seal(judged), rearmed } }
}

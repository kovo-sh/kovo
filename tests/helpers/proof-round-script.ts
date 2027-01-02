/**
 * Runs one script in a REAL proof-round sandbox (`openRoundSandbox`, round 1) without settling it, and returns the same
 * outcome an explore round does (return value, script error, cleanup warnings). For tests of what the phase blocks do
 * inside a round: an explore round refuses `kovo.probe`, and a settled proof outcome carries no return value.
 */
import type { ExploreScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  PROOF_ROUND_IO,
  runExploreRound,
} from '../../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { releaseRoundFork } from '../../src/server/verify/coding-prove/prove-fork-universe.ts'
import { exploreSensorsOf } from '../../src/server/verify/coding-prove/prove-host-sensor-digest.ts'
import { openRoundSandbox } from '../../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { logsOfRound } from '../../src/server/verify/coding-prove/prove-logs.ts'
import { releaseRoundQuiesce } from '../../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import {
  hostReasonCodeOf,
  type RoundState,
  scrubMintedSecretsFromBody,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'

export function proofRoundScriptRunner(options: CodingProveHostOptions) {
  const core = buildProveHostCore(options)
  return async (script: string): Promise<ExploreScriptOutcome> => {
    const timeoutMs = 4_000
    let opened: RoundState | undefined
    const round = runExploreRound(
      { script, timeoutMs },
      () => {
        const notes: Parameters<typeof openRoundSandbox>[5] = new Map()
        const exchanges: Parameters<typeof openRoundSandbox>[6] = []
        const seq = core.runLedger.nextSessionSeq()
        const { state, ...sandbox } = openRoundSandbox(
          ...([core, seq, 1, { args: {} }, new Set<string>(), notes, exchanges] as const),
          PROOF_ROUND_IO,
          null,
        )
        opened = state
        return {
          ...sandbox,
          clock: state.clock,
          deferred: state.deferred,
          notes,
          exchanges,
          consoleSnapshot: () => state.console.snapshot(),
          redirectCanaryOrigins: () => new Set<string>(),
          universeOf: () => ({ kind: 'canonical' as const }),
          personaCanaries: () => [],
          sensors: () => exploreSensorsOf(core, state),
          logsOf: () => logsOfRound(state.fork, core.targetLogs),
          scrub: t => scrubMintedSecretsFromBody(t, state),
        }
      },
      {
        timeoutMs,
        cancel: null,
        onCounter: undefined,
        reasonCodeOf: hostReasonCodeOf,
        errorClassOf: () => 'script_error',
      },
    )
    try {
      return await round
    } finally {
      // As the proof-round runner ends a round: a kept origin hold would stall this core's next round until it expires.
      if (opened !== undefined) {
        await releaseRoundFork(opened, core)
        releaseRoundQuiesce(core, opened.session)
        core.wire.endSession(opened.session)
      }
    }
  }
}

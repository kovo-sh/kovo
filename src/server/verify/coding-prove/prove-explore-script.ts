/**
 * The explore path behind `CodingProveHost.runExploreScript` (`layer: verify`): preflight, one zero-custody sandbox
 * round, then its jar key and explore fork released. It never settles: no kernel, no finding.
 */
import { egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import { preflightExploreScript } from './prove-script-preflight.ts'
import { ownedPersonaCanariesOf, ownedPlantedCanariesOf } from './prove-explore-foreign-canary.ts'
import { mintedRedirectCanaryOrigins } from './prove-explore-redirect-canary.ts'
import { refusedExploreOutcome } from './prove-explore-refused.ts'
import {
  runExploreRound,
  type ProveExploreInput,
  type ProveExploreOutcome,
} from './prove-explore.ts'
import { releaseRoundFork } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { exploreSensorsOf } from './prove-host-sensor-digest.ts'
import { openRoundSandbox } from './prove-host-sandbox.ts'
import { logsOfRound } from './prove-logs.ts'
import {
  HOST_PROMISE_HOOKS_ACTIVE,
  HOST_PROMISE_HOOKS_ACTIVE_HINT,
  promiseHooksActive,
} from './prove-realm-microtasks.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { ProveRoundCancelledError } from './prove-round-lifecycle.ts'
import {
  hostReasonCodeOf,
  scrubMintedSecretsFromBody,
  type RoundState,
} from './prove-round-state.ts'
import type { ProveScriptNote } from './prove-sandbox-api.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import type { KovoPersonaBinding } from './sdk-persona-ids.ts'

/** What an explore round reads of its host beside the run core. */
interface ExploreScriptHost {
  readonly personaBinding: () => KovoPersonaBinding
  readonly roundTimeoutOf: (requested: number | undefined) => number
}

/** Run ONE explore round over the host's run core (contract: `CodingProveHost.runExploreScript`). */
export async function runHostExploreScript(
  core: ProveHostCore,
  host: ExploreScriptHost,
  input: ProveExploreInput,
  cancel: AbortSignal | null,
): Promise<ProveExploreOutcome> {
  if (await promiseHooksActive()) {
    core.onCounter?.(`coding_prove.explore.failed.${HOST_PROMISE_HOOKS_ACTIVE}`)
    return refusedExploreOutcome({
      name: 'Error',
      message: HOST_PROMISE_HOOKS_ACTIVE_HINT,
      errorClass: 'sandbox_timeout',
      reasonCode: HOST_PROMISE_HOOKS_ACTIVE,
    })
  }
  const { onCounter } = core
  const refused = await preflightExploreScript(input?.script, host.personaBinding(), onCounter)
  if (refused !== null) {
    core.onCounter?.('coding_prove.explore.preflight_refused')
    return refusedExploreOutcome(refused)
  }
  const timeoutMs = host.roundTimeoutOf(input?.timeoutMs)
  // The round reads only its args and host-stamped caller (C93 M1: its hops ride the caller's broker assignment).
  const roundInput = {
    ...(input?.args ? { args: input.args } : {}),
    ...(input?.caller ? { caller: input.caller } : {}),
  }
  let opened: RoundState | undefined
  // One plaintext ledger for the round's script mints (window-disjoint draws).
  const usedPlaintexts = new Set<string>()
  // The round's jar key is released once the round has fully drained (cleanups included).
  const out = runExploreRound(
    input,
    io => {
      const [notes, exchanges] = [new Map<string, ProveScriptNote>(), [] as RecordedRoundExchange[]]
      const sandbox = openRoundSandbox(
        core,
        core.runLedger.nextSessionSeq(),
        0,
        roundInput,
        usedPlaintexts,
        notes,
        exchanges,
        io,
        cancel,
      )
      const { state, roundAbort, vmContext, scope, cleanupWarnings, readOpenPages } = sandbox
      opened = state
      return {
        vmContext,
        clock: state.clock,
        scope,
        roundAbort,
        readOpenPages,
        deferred: state.deferred,
        cleanupWarnings,
        notes,
        exchanges,
        universeOf: id => egressUniverseOf(state.fork.scopes.find(s => s.exchangeId === id)),
        consoleSnapshot: () => state.console.snapshot(),
        redirectCanaryOrigins: () => mintedRedirectCanaryOrigins(state.mints.values()),
        personaCanaries: () => [
          ...ownedPersonaCanariesOf(state.canaries, core.personaMap.values()),
          ...ownedPlantedCanariesOf(core.personaMap.values()),
        ],
        sensors: () => exploreSensorsOf(core, state),
        logsOf: () => logsOfRound(state.fork, core.targetLogs),
        scrub: t => scrubMintedSecretsFromBody(t, state),
      }
    },
    {
      timeoutMs,
      cancel,
      onCounter: core.onCounter,
      reasonCodeOf: err =>
        err instanceof ProveRoundCancelledError ? 'run_aborted' : hostReasonCodeOf(err),
      errorClassOf: err => (err instanceof ProveHttpTransportError ? 'http_error' : 'script_error'),
    },
  )
  try {
    return await out
  } finally {
    if (opened !== undefined) {
      core.wire.endSession(opened.session)
      // DJBLH S1: the round drained (cleanups included): give up its explore fork.
      await releaseRoundFork(opened, core)
    }
  }
}

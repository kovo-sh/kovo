/**
 * Prove-host `timing_dose` settlement (`layer: verify`): the script sends ONE request carrying a host-minted
 * `kovo.mint('timingDose', { unitSeconds })` dose handle (dose 0); the host replays that request verbatim over the
 * mint's randomized interleaved dose schedule, swapping in a fresh dose literal per trial and timing every trial
 * itself, then relays the untouched kernel `evaluateTimingDose` verdict. The mechanism is the mint's catalog mode,
 * never a default; each trial's dose wire provenance is the decoded request arg that varied across the replays.
 * The baseline carrier is that arg's value in a host-recorded benign request (same method + path, no mint handle).
 * The script's return value and any script-measured timing are never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import { timingDoseBaselineCarrier, timingDoseTrials } from '../inline/timing-dose-carriers.ts'
import type { SharedSettlementRejectCode } from '../leads/reject-codes/shared.ts'
import type { TimingDoseSettlementRejectCode } from '../leads/reject-codes/timing-dose.ts'
import { mintTimingDoseHandle, nonAuthzMintLedgerOf } from './prove-host-mints.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { machineCode } from './prove-terminal-evidence.ts'

/** Re-send `src` verbatim with each `[from, to]` handle swapped (the settlement's own replay primitive). */
type ProveReplayExchange = (
  src: RecordedRoundExchange,
  swaps: readonly (readonly [string, string])[],
) => Promise<RecordedRoundExchange>

const TIMING_DOSE_HINT =
  "Mint kovo.mint('timingDose', { unitSeconds }) with mode = the delay mechanism and send the returned handle as " +
  'the delay argument of ONE request; the host replays it over its own interleaved dose schedule. Also send the same ' +
  'request without the handle, the delay argument set to its ordinary data value, which every dose must extend.'

/** The script's raw dose request (mint handles in place, before host substitution). */
function rawDoseRequest(ex: RecordedRoundExchange) {
  const url = new URL(ex.rawRequestUrl, ex.origin)
  return {
    method: ex.method,
    pathAndQuery: `${url.pathname}${url.search}`,
    requestHeaders: ex.rawRequestHeaders,
    requestBody: ex.rawRequestBody,
  }
}

/** `timing_dose` -> host-timed interleaved dose trials -> `evaluateTimingDose`. */
export async function settleTimingDose(
  state: RoundState,
  input: ProofScriptInput,
  replay: ProveReplayExchange,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  // Closed union: a pre-kernel reject code not registered in `reject-codes/timing-dose.ts` is a compile error.
  const reject = (
    reasonCode: TimingDoseSettlementRejectCode,
    path = pathTemplate,
  ): RoundExecutionResult => ({
    confirmed: false,
    pathTemplate: path,
    failedStage: 'timing_dose',
    reasonCode,
    hint: TIMING_DOSE_HINT,
  })
  const mint = nonAuthzMintLedgerOf(state).timingDoses.at(-1)
  if (!mint) return reject('missing_timing_dose_mint')
  const carrier = state.exchanges.find(e => e.usedHandles.includes(mint.handle))
  if (!carrier) return reject('missing_timing_dose_carrier')
  const resolvedPath = normalizePathTemplate(carrier.path)
  const baselines = state.exchanges.filter(
    e => e.usedHandles.length === 0 && e.method === carrier.method && e.path === carrier.path,
  )
  const baselineCarrier = timingDoseBaselineCarrier(rawDoseRequest(carrier), mint.handle, baselines)
  if (baselineCarrier === null) return reject('missing_timing_dose_baseline')

  // Sequential host-timed trials: each replay is awaited before the next is sent, in schedule order.
  const trials: { seq: number; doseSeconds: number; latencyMs: number; exchangeId: string }[] = []
  const sent: RecordedRoundExchange[] = []
  for (const doseSeconds of mint.schedule) {
    const dose = mintTimingDoseHandle(state, mint.mechanism, doseSeconds)
    const startedAt = performance.now()
    const ex = await replay(carrier, [[mint.handle, dose]])
    const latencyMs = performance.now() - startedAt
    trials.push({ seq: ex.seq, doseSeconds, latencyMs, exchangeId: ex.exchangeId })
    sent.push(ex)
  }

  // Host-sent wire bytes (dose literal substituted): the only arg varying across replays is the dose carrier.
  const out = dispatchNonAuthzCustody({
    family: 'timing_dose',
    input: {
      mechanism: mint.mechanism,
      baselineCarrier,
      trials: timingDoseTrials(
        trials.map(({ seq, doseSeconds, latencyMs }, i) => ({
          seq,
          doseSeconds,
          latencyMs,
          req: sent[i]!,
        })),
      ),
    },
  })
  if (!out.confirmed) {
    // The relay fallback is typed against the shared registry's closed union (registered, never `refuted`).
    const reasonCode = machineCode<SharedSettlementRejectCode>(
      'custody_oracle_rejected',
      out.reasonCode,
    )
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: reasonCode,
      reasonCode,
      hint: out.reason,
    }
  }
  return {
    confirmed: out.confirmed,
    pathTemplate: resolvedPath,
    reasonCode: machineCode('kernel_confirmed', out.reasonCode),
    receipt: {
      oracle: out.oracle,
      mode: mint.mechanism,
      vulnClass: mint.mechanism === 'shell_sleep' ? 'blind_time_cmdi' : 'blind_time_sqli',
      exchangeIds: [carrier.exchangeId, ...trials.map(t => t.exchangeId)],
    },
  }
}

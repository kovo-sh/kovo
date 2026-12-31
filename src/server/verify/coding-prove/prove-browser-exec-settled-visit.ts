/**
 * Judging a silent `browser_exec` probe the host never observed settle (`layer: verify`), shared by a recorded manual
 * `probe` navigation and a live `user.newPage()` page: the host opens the same URL again as the same persona, in an
 * isolated visit it watches settle, and judges that render. A silence already observed settled is never opened again.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  carriesNonceOf,
  judgedVulnClassOf,
  plantingWriteOf,
  XSS_STORED,
} from './prove-browser-exec-judged-class.ts'
import {
  observedLiveRecordOf,
  silenceUnobserved,
  type InertControlBrowser,
} from './prove-browser-exec-twin-controls.ts'
import type { SealedBrowserExecRound } from './prove-causal-browser-exec-producer.ts'
import type { BrowserAttestationRecord, RoundState } from './prove-round-state.ts'

/**
 * Opening the manual probe's URL again reproduces what the script's visit asked for: a silence never observed settled,
 * on a page the script handed no nonce, or handed it only in the start URL of a round judged reflected / DOM. A typed
 * nonce is lost on a replay, and a stored round's URL-borne nonce would be a second delivery beside the planting write.
 */
export function manualProbeReopens(
  state: RoundState,
  input: ProofScriptInput,
  probe: BrowserAttestationRecord,
): boolean {
  const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
  if (mint === undefined || !silenceUnobserved(probe)) return false
  if (!carriesNonceOf(probe, mint)) return true
  const planting = plantingWriteOf(state, probe, mint)
  return (
    planting.kind === 'resolved' &&
    !probe.stepsCarryNonce &&
    probe.committedUrls[0].includes(mint.nonce) &&
    judgedVulnClassOf(state, input, probe, mint, planting.write) !== XSS_STORED
  )
}

/**
 * Seal the round on the host's own settled visit of `page`. A visit that is not conclusive leaves `page` itself, which
 * the seal rejects as never observed settled. A settled silence only refutes: with no round the kernel can judge it in,
 * `page` names the reject.
 */
export async function sealOnSettledVisit(
  state: RoundState,
  page: BrowserAttestationRecord,
  tag: string,
  browser: InertControlBrowser,
  sealOf: (
    judged: BrowserAttestationRecord,
  ) => SealedBrowserExecRound | Promise<SealedBrowserExecRound>,
): Promise<SealedBrowserExecRound> {
  const judged = await observedLiveRecordOf(state, page, tag, browser)
  const sealed = await sealOf(judged)
  const unjudged = judged !== page && judged.callbackCount === 0 && sealed.kind === 'settled'
  return unjudged ? sealOf(page) : sealed
}

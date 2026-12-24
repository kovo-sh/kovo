/**
 * `header_contract` / `open_redirect` pure round reading (`layer: verify`, synchronous, zero sends): the script-page arms,
 * the KIS tap and the submit-navigation cue the custody builder (`projector/builders/header-contract.ts`) uses.
 *
 * Script pages (Gap 2B Track 5A): a round whose `open_redirect` arms are plain Playwright script pages instead of
 * role-tagged `kovo.http` exchanges is paired by `pairScriptPageArms` (`prove-live-nav-arms.ts`: the canary-carrying
 * entry first, a canary-free same-path entry after it) and judged once, with its minted `live_submit_nav` witness.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type {
  HeaderContractInput,
  HeaderContractVerdict,
  OpenRedirectInput,
} from '../../kernel/oracles/header-contract.ts'
import type { WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import { rendersAsBrowserDocument } from './prove-explore-redirect-canary.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { pairScriptPageArms, type ScriptArmGap } from './prove-live-nav-arms.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { roundWireAuthCustodyOf } from './support/seal-round-exchange.ts'

/**
 * Kernel-Input Snapshot tap of every `header_contract` kernel evaluation (confirmed AND rejected): the exact evaluated
 * input + verdict into the run's KIS port; an unavailable port is counted, the same way the tenancy tap counts it.
 */
export function tapHeaderContract(
  core: ProveHostCore,
  input: HeaderContractInput,
  verdict: HeaderContractVerdict,
): void {
  const snapshots = core.kernelSnapshots
  if (snapshots.kind === 'bound') snapshots.onHeaderContractEvaluated(input, verdict)
  else core.onCounter?.(`coding_prove.kis_unavailable.${snapshots.reason}`)
}

/**
 * The round's script-page `open_redirect` arms: `sealed` (the exact kernel input), `unpaired` (no entered script page
 * carries the round's canary: the round has no script-page arms), or `gap` (arms the host could not pair, by code).
 */
export type ScriptPageRedirectRound =
  | {
      readonly kind: 'sealed'
      readonly input: OpenRedirectInput
      /** Request path + query of the variant entry (the settlement's path template source). */
      readonly variantPath: string
      /** Control then variant entry exchange ids (run-recorded). */
      readonly exchangeIds: readonly [string, string]
    }
  | { readonly kind: 'unpaired' }
  | { readonly kind: 'gap'; readonly code: ScriptArmGap; readonly detail: string }

/**
 * Seals the round's script pages as `open_redirect` arms: the paired entries, the whole round transcript (`seal` = the
 * round's exchange seal) and the minted `live_submit_nav` witness.
 */
export function openRedirectScriptPageRound(
  core: ProveHostCore,
  state: RoundState,
  canaryOrigin: string,
  seal: (e: RoundState['exchanges'][number]) => WitnessedWireExchange,
): ScriptPageRedirectRound {
  const paired = pairScriptPageArms(state, canaryOrigin, id => roundWireAuthCustodyOf(core, id))
  if (paired.kind === 'none') return { kind: 'unpaired' }
  if (paired.kind === 'gap') {
    core.onCounter?.(`coding_prove.live_submit_nav.${paired.code}`)
    return { kind: 'gap', code: paired.code, detail: paired.detail }
  }
  const { variant, control, witness } = paired
  // The two entries' round-ledger commits are the sealed arms themselves (one record per id); every other exchange stays.
  const entryIds = new Set([variant, control].map(e => e.hostWitness.signedExchangeId))
  const input: OpenRedirectInput = {
    mode: 'open_redirect',
    canaryOrigin,
    variantProbe: variant,
    benignControl: control,
    transcript: [
      ...state.exchanges.filter(e => !entryIds.has(e.exchangeId)).map(seal),
      variant,
      control,
    ],
    browserNavWitness: witness,
  }
  core.onCounter?.('coding_prove.live_submit_nav.minted')
  return {
    kind: 'sealed',
    input,
    variantPath: variant.path,
    exchangeIds: [control.hostWitness.signedExchangeId, variant.hostWitness.signedExchangeId],
  }
}

/**
 * A rejected HTTP-arm `open_redirect` round whose typed wire facts say the redirect may only follow a form submit, so the
 * worker can resend it as plain script pages (`/kovo-sdk/examples/a01-open-redirect-submit.ts`). A hint only, never
 * a verdict input:
 *   - `render_no_input_navigation`: the live render of a sealed 2xx HTML variant never navigated (no input ran);
 *   - `answer_echoes_canary`: a non-3xx, non-document answer to an unsafe-method variant echoes the canary host.
 */
export type SubmitNavCue = 'render_no_input_navigation' | 'answer_echoes_canary'

export interface SubmitNavCueInput {
  /** The kernel's rejection code of the round (`null` when it confirmed). */
  readonly rejectedBy: string | null
  readonly variant: Pick<
    RecordedProveExchange,
    'method' | 'status' | 'responseHeaders' | 'responseBody'
  >
  readonly canaryOrigin: string
}

export function submitNavCueOf(input: SubmitNavCueInput): SubmitNavCue | null {
  const { rejectedBy, variant } = input
  if (rejectedBy === null) return null
  const document = rendersAsBrowserDocument(variant)
  if (rejectedBy === 'redirect_browser_variant_no_navigation' && document)
    return 'render_no_input_navigation'
  const host = URL.parse(input.canaryOrigin)?.host
  const redirected = variant.status >= 300 && variant.status <= 399
  if (
    host &&
    !redirected &&
    !document &&
    !isReplaySafeReadMethod(variant.method) &&
    variant.responseBody.toLowerCase().includes(host.toLowerCase())
  )
    return 'answer_echoes_canary'
  return null
}

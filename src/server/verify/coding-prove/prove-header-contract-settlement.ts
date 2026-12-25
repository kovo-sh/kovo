/**
 * `header_contract` / `open_redirect` pure round reading (`layer: verify`, synchronous, zero sends): the script-page arms
 * the custody builder (`projector/builders/header-contract.ts`) uses.
 *
 * Script pages (Gap 2B Track 5A): a round whose `open_redirect` arms are plain Playwright script pages instead of
 * role-tagged `kovo.http` exchanges is paired by `pairScriptPageArms` (`prove-live-nav-arms.ts`: the canary-carrying
 * entry first, a canary-free same-path entry after it) and judged once, with its minted `live_submit_nav` witness.
 */
import type { OpenRedirectInput } from '../../kernel/oracles/header-contract.ts'
import type { WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { pairScriptPageArms, type ScriptArmGap } from './prove-live-nav-arms.ts'
import type { RoundState } from './prove-round-state.ts'
import { roundWireAuthCustodyOf } from './support/seal-round-exchange.ts'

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

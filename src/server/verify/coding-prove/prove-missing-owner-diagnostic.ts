/**
 * The no-anchor tenancy settlement diagnostic (`layer: verify`, pure): when settlement bound no owner anchor it names
 * the ONE hop that broke as a reason code plus the recorded steps it was read from. Facts only, no advice.
 */
import {
  deferredSetupLine,
  redirectCreatedSetupOf,
  redirectedSetupLine,
} from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  isAuthenticatedActor,
  isHttp2xx,
  isTenantAttributedActor,
  stepOf,
} from './prove-request-targets.ts'
import { isSeedVictimMint } from './prove-mint-formats.ts'
import { findHandleSpans } from './prove-sandbox-api.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'

/** Distinct no-anchor settlement codes: each names the one hop that broke, never "re-mint" when a mint exists. */
export type MissingOwnerCanaryCode =
  | 'victim_canary_handle_not_transmitted'
  | 'setup_rejected_non2xx'
  | 'victim_owner_not_tenant_attributed'
  | 'victim_canary_not_owner_sent'
  | 'missing_host_victim_canary'

/** Case-folded stem of the host's opaque `__KOVO_MINT_<hex>__` handle (the host's own token, never target vocabulary). */
const MINT_HANDLE_STEM = 'kovo_mint_'

const countStem = (text: string): number => text.toLowerCase().split(MINT_HANDLE_STEM).length - 1

/** True when the script-authored request carries a handle stem that is no longer a verbatim handle (case / slice). */
function carriesMangledHandle(ex: RecordedProveExchange): boolean {
  const texts = [ex.rawRequestUrl, ex.rawRequestBody ?? '', ...Object.values(ex.rawRequestHeaders)]
  return texts.some(t => countStem(t) > findHandleSpans(t).length)
}

/**
 * Settlement found no owner anchor. Inspects the transmitted canaries and names the broken hop:
 *   - no minted seed handle reached the wire verbatim (an unused extra mint beside a sent one is no cause), or a
 *     `victimSetup` send carried a mangled (case-changed / sliced) handle instead of a seed handle
 *     (`victim_canary_handle_not_transmitted`);
 *   - every owner setup send carrying the seed got a non-2xx (`setup_rejected_non2xx`): only `victimSetup` steps are
 *     named when any exist, so an unrelated 500 never masks the setup's own status; a 302 / 303 PRG create a later
 *     owner readback proves is an accepted send, never a rejected one;
 *   - the seed was sent only by an authenticated persona with no configured tenant
 *     (`victim_owner_not_tenant_attributed`);
 *   - the seed was sent, but only anonymously or under the `probe` tag (`victim_canary_not_owner_sent`);
 *   - no seed mint at all, with no bound `adoptRecordedValue` value (`missing_host_victim_canary`).
 */
export function missingOwnerCanaryDiagnostic(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
): { readonly reasonCode: MissingOwnerCanaryCode; readonly hint: string } {
  const broken = (reasonCode: MissingOwnerCanaryCode, at: readonly RecordedProveExchange[]) => ({
    reasonCode,
    hint: [reasonCode, at.map(e => stepOf(exchanges, e)).join(', ')].filter(Boolean).join(': '),
  })
  const seeds = canaries.filter(isSeedVictimMint)
  const carriesSeed = (e: RecordedProveExchange) =>
    seeds.some(c => e.usedHandles.includes(c.handle))
  const mangledSetups = exchanges.filter(
    e => e.roleTag === 'victimSetup' && !carriesSeed(e) && carriesMangledHandle(e),
  )
  // Any one transmitted seed mint moves the break past this hop: an unused extra mint is never the cause.
  const seedSends = exchanges.filter(carriesSeed)
  if (seeds.length > 0 && (mangledSetups.length > 0 || seedSends.length === 0))
    return broken('victim_canary_handle_not_transmitted', mangledSetups)
  const ownerSends = seedSends.filter(e => isTenantAttributedActor(e) && e.roleTag !== 'probe')
  // A PRG create a later owner readback proves (`redirectCreatedSetupOf`) was accepted: never a rejected non-2xx setup.
  const provenPrg = new Set(seeds.map(m => redirectCreatedSetupOf(exchanges, m)))
  if (ownerSends.length > 0 && ownerSends.every(e => !isHttp2xx(e.status) && !provenPrg.has(e))) {
    const tagged = ownerSends.filter(e => e.roleTag === 'victimSetup')
    const setups = tagged.length > 0 ? tagged : ownerSends
    const rejected = broken('setup_rejected_non2xx', setups)
    return { ...rejected, hint: redirectedSetupLine(exchanges, setups, seeds) ?? rejected.hint }
  }
  if (seedSends.length > 0 && ownerSends.length === 0) {
    const untenanted = seedSends.filter(e => isAuthenticatedActor(e) && !isTenantAttributedActor(e))
    return untenanted.length > 0
      ? broken('victim_owner_not_tenant_attributed', untenanted)
      : broken('victim_canary_not_owner_sent', seedSends)
  }
  const missing = broken('missing_host_victim_canary', [])
  return { ...missing, hint: `${deferredSetupLine(exchanges, seeds) ?? ''}${missing.hint}` }
}

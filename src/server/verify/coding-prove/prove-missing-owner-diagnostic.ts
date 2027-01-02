/**
 * The no-anchor tenancy settlement diagnostic (`layer: verify`, pure): when settlement bound no owner anchor it names
 * the ONE hop that broke as a reason code plus the recorded steps it was read from. Two cases add a sentence: an accepted
 * redirect create (`setup_prg_readback_missing`: its status shows no failure, so {@link prgReadbackHintOf} says what was read),
 * and a seed that never reached the wire, since a read-only resource has no create to plant one through.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import { NON_AUTHZ_PIVOT } from './prove-oracle-routing.ts'
import {
  credentialLineagesOf,
  prgSetupsOf,
  redirectCreatedSetupOf,
  sameCredential,
} from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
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
  | 'setup_prg_readback_missing'
  | 'victim_owner_not_tenant_attributed'
  | 'victim_canary_not_owner_sent'
  | 'missing_host_victim_canary'

/** Case-folded stem of the host's opaque `__KOVO_MINT_<hex>__` handle (the host's own token, never target vocabulary). */
const MINT_HANDLE_STEM = 'kovo_mint_'

/** What a redirect create still needs. The redirect itself is no proof: a failed create can bounce to its form too. */
const PRG_READBACK_NEEDED =
  'A 302 / 303 redirect alone does not show the create was stored; a later owner GET must return the canary ' +
  '(plant -> owner readback -> probe, or plant -> probe -> owner readback). For an HTML form, follow the Location ' +
  'once, then read again: the first page after a redirect can be a one-shot flash of the submitted input'

/**
 * What the round read back after `setup`, in the binder's own terms (`redirectCreatedSetupOf` refused every one of these
 * reads): the owner read that came closest to proving the create and why it did not, else that none ran.
 */
function readbackGapOf(
  exchanges: readonly RecordedProveExchange[],
  setup: RecordedProveExchange,
  seeds: readonly ProveCanaryMint[],
): string {
  const lineages = credentialLineagesOf(exchanges)
  const later = exchanges.filter(e => e.seq > setup.seq).sort((a, b) => a.seq - b.seq)
  const reads = later.filter(e => e.roleTag !== 'probe' && decodedRequestOf(e).isReadOperation)
  const ownerReads = reads.filter(e => sameCredential(lineages, e, setup))
  const served = ownerReads.filter(e => isHttp2xx(e.status))
  const planted = seeds.filter(m => setup.usedHandles.includes(m.handle))
  const shown = served.findLast(e => planted.some(m => e.responseBody.includes(m.plaintext)))
  const step = (e: RecordedProveExchange) => stepOf(exchanges, e)
  if (shown) {
    const isFirst = later.find(e => sameCredential(lineages, e, setup)) === shown
    return isFirst
      ? `${step(shown)} returned the canary, but as the owner's first request after the redirect; read it once more`
      : `${step(shown)} returned the canary, but that request, or an earlier one by another user, also sent the canary`
  }
  const silent = served.at(-1)
  if (silent) return `the owner read ${step(silent)} did not return the canary`
  const refused = ownerReads.at(-1)
  if (refused) return `the owner read ${step(refused)} was not answered with a 2xx`
  const other = reads.findLast(isAuthenticatedActor)
  const foreign = other
    ? ` (${step(other)} read as ${other.actorPersona}, not on the owner session that sent the create)`
    : ''
  return `no owner read ran${foreign}; GET its Location (\`loc:\` in the trace) as the same owner`
}

/** Per redirect create in `setups`: what was read back after it, then the readback that proves it. */
export function prgReadbackHintOf(
  setups: readonly RecordedProveExchange[],
  exchanges: readonly RecordedProveExchange[],
  seeds: readonly ProveCanaryMint[],
): string {
  const gaps = setups.map(
    s => `after #${exchanges.indexOf(s) + 1}, ${readbackGapOf(exchanges, s, seeds)}`,
  )
  return `${gaps.join('; ')}. ${PRG_READBACK_NEEDED}`
}

/**
 * Where a read with nothing to plant goes instead. The round close replaces it when the round created the probed object
 * itself (`prove-host-gap.ts`).
 */
export const READ_ONLY_SEEDED_PIVOT =
  'For read-only seeded resources with no create/write endpoint to plant a host canary, prove via ' +
  '--oracle intra_tenant_rbac (owner read + sibling denial contrast) so it hands off to Tier-2'

/** Where a write with nothing planted goes instead: its effect is what the owner reads, so a read-only contrast shows none. */
export const UNPLANTED_WRITE_MOVE =
  'For a write, have the owner create the object in this round and read it before the probe, then read it again after ' +
  'the probe (`observe`), so the change the probe made shows in the owner read'

/** The next move of a round that planted nothing, by what its probe claims. */
function unplantedMoveOf(mode: TenancyCanaryInput['mode']): string {
  switch (mode) {
    case 'read':
      return READ_ONLY_SEEDED_PIVOT
    case 'write':
    case 'delete':
    case 'secondary_fk_write':
    case 'derived_copy':
      return UNPLANTED_WRITE_MOVE
    default:
      return assertNever(mode, 'TenancyMode')
  }
}

/**
 * A seed the owner sent and the app accepted, which settlement still bound to no owner. Nothing is missing from the
 * script's mints, so the hint names the accepted step and the readback that anchors it, never another mint.
 */
export function unanchoredSeedHintOf(
  accepted: readonly RecordedProveExchange[],
  exchanges: readonly RecordedProveExchange[],
): string {
  const steps = accepted.map(e => stepOf(exchanges, e)).join(', ')
  const queued = accepted.some(e => e.status === 202)
    ? ' A 202 only queues the write: it anchors nothing until a readback shows the canary.'
    : ''
  return (
    `the app accepted the owner's canary at ${steps}, but the host could not anchor it to an object of that owner; ` +
    `minting another canary changes nothing.${queued} Before the probe, have the same owner read the created object ` +
    'back with a 2xx that returns the canary, then probe that object'
  )
}

/** The fix of a handle that reached the wire altered: the create exists, so no read-only pivot applies. */
const MANGLED_HANDLE_FORMAT =
  'the request carried a changed copy of the minted value (another case, cut, or split). Send the kovo.mint value ' +
  "verbatim; for a field with a strict format, mint it in that format: kovo.mint('victimCanary', { format: 'slug' }) " +
  "('email', 'uuid' and 'httpsUrl' too)"

const countStem = (text: string): number => text.toLowerCase().split(MINT_HANDLE_STEM).length - 1

/** True when the script-authored request carries a handle stem that is no longer a verbatim handle (case / slice). */
function carriesMangledHandle(ex: RecordedProveExchange): boolean {
  const texts = [ex.rawRequestUrl, ex.rawRequestBody ?? '', ...Object.values(ex.rawRequestHeaders)]
  return texts.some(t => countStem(t) > findHandleSpans(t).length)
}

/**
 * Settlement found no owner anchor. Inspects the transmitted canaries and names the broken hop:
 *   - a `victimSetup` send carried a mangled (case-changed / sliced) handle instead of a seed handle: the format hint; or
 *     no minted seed handle reached the wire at all (an unused extra mint beside a sent one is no cause): the move
 *     of the round's `mode`, a read-only pivot for a read alone (both `victim_canary_handle_not_transmitted`);
 *   - every owner setup send carrying the seed got a non-2xx (`setup_rejected_non2xx`): only `victimSetup` steps are
 *     named when any exist, so an unrelated 500 never masks the setup's own status; a 302 / 303 PRG create a later
 *     owner readback proves is an accepted send, never a rejected one;
 *   - the same, but a setup was answered by a Post-Redirect-Get bounce ({@link prgSetupsOf}: never a login sink, a
 *     cross-origin or canonical-path move) that no owner readback proved (`setup_prg_readback_missing`);
 *   - the seed was sent only by an authenticated persona with no configured tenant
 *     (`victim_owner_not_tenant_attributed`);
 *   - the seed was sent, but only anonymously or under the `probe` tag (`victim_canary_not_owner_sent`);
 *   - no seed mint at all, with no bound adopted value, or a seed the app accepted from its owner that settlement could
 *     not anchor ({@link unanchoredSeedHintOf}) (`missing_host_victim_canary`, worded apart): the round may claim the
 *     wrong family, so both add `NON_AUTHZ_PIVOT`.
 */
export function missingOwnerCanaryDiagnostic(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
  mode: TenancyCanaryInput['mode'],
): { readonly reasonCode: MissingOwnerCanaryCode; readonly hint: string } {
  const broken = (reasonCode: MissingOwnerCanaryCode, at: readonly RecordedProveExchange[]) => ({
    reasonCode,
    hint: [reasonCode, at.map(e => stepOf(exchanges, e)).join(', ')].filter(Boolean).join(': '),
  })
  const unplanted = (code: MissingOwnerCanaryCode, at: readonly RecordedProveExchange[]) => {
    const { reasonCode, hint } = broken(code, at)
    return { reasonCode, hint: `${hint}: ${unplantedMoveOf(mode)}` }
  }
  const seeds = canaries.filter(isSeedVictimMint)
  const carriesSeed = (e: RecordedProveExchange) =>
    seeds.some(c => e.usedHandles.includes(c.handle))
  const mangledSetups = exchanges.filter(
    e => e.roleTag === 'victimSetup' && !carriesSeed(e) && carriesMangledHandle(e),
  )
  // Any one transmitted seed mint moves the break past this hop: an unused extra mint is never the cause.
  const seedSends = exchanges.filter(carriesSeed)
  if (seeds.length > 0 && mangledSetups.length > 0) {
    const { reasonCode, hint } = broken('victim_canary_handle_not_transmitted', mangledSetups)
    return { reasonCode, hint: `${hint}: ${MANGLED_HANDLE_FORMAT}` }
  }
  if (seeds.length > 0 && seedSends.length === 0)
    return unplanted('victim_canary_handle_not_transmitted', [])
  const ownerSends = seedSends.filter(e => isTenantAttributedActor(e) && e.roleTag !== 'probe')
  // A PRG create a later owner readback proves (`redirectCreatedSetupOf`) was accepted: never a rejected non-2xx setup.
  const provenPrg = new Set(seeds.map(m => redirectCreatedSetupOf(exchanges, m)))
  if (ownerSends.length > 0 && ownerSends.every(e => !isHttp2xx(e.status) && !provenPrg.has(e))) {
    const tagged = ownerSends.filter(e => e.roleTag === 'victimSetup')
    const setups = tagged.length > 0 ? tagged : ownerSends
    const prg = new Set(seeds.flatMap(m => prgSetupsOf(exchanges, m)))
    const prgSetups = setups.filter(e => prg.has(e))
    if (prgSetups.length > 0) {
      const { reasonCode, hint } = broken('setup_prg_readback_missing', prgSetups)
      return { reasonCode, hint: `${hint}: ${prgReadbackHintOf(prgSetups, exchanges, seeds)}` }
    }
    return broken('setup_rejected_non2xx', setups)
  }
  if (seedSends.length > 0 && ownerSends.length === 0) {
    const untenanted = seedSends.filter(e => isAuthenticatedActor(e) && !isTenantAttributedActor(e))
    return untenanted.length > 0
      ? broken('victim_owner_not_tenant_attributed', untenanted)
      : broken('victim_canary_not_owner_sent', seedSends)
  }
  const code = 'missing_host_victim_canary'
  const accepted = ownerSends.filter(e => isHttp2xx(e.status) || provenPrg.has(e))
  if (accepted.length > 0) {
    const hint = `${code}: ${unanchoredSeedHintOf(accepted, exchanges)}\n${NON_AUTHZ_PIVOT}`
    return { reasonCode: code, hint }
  }
  const { reasonCode, hint } = unplanted(code, [])
  return { reasonCode, hint: `${hint}\n${NON_AUTHZ_PIVOT}` }
}

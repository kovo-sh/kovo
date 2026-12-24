/**
 * The no-anchor tenancy settlement diagnostic (`layer: verify`, pure): when settlement bound no owner anchor it names
 * the ONE hop that broke (facts over the recorded round, never a re-mint when a mint exists). Write mode needs no
 * canary: a canary-less write settles on the causal kernel (`prove-canaryless-write-settlement.ts`) before this hint
 * is ever rendered, so write hints never claim a canary is required. A `mutationCanary` the probe never carried does not
 * hold that settlement back in either mode; one it carried, or a refused owner setup, still lands here.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../run-status.ts'
import {
  deferredSetupLine,
  redirectCreatedSetupOf,
  redirectedSetupLine,
} from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  ineligibleTargetedIdNote,
  isAuthenticatedActor,
  isHttp2xx,
  isTenantAttributedActor,
  stepOf,
} from './prove-request-targets.ts'
import { isSeedVictimMint } from './prove-mint-formats.ts'
import { findHandleSpans } from './prove-sandbox-api.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import type { TenancyHintMode } from './support/settlement-probe.ts'

/** Distinct no-anchor settlement codes: each names the one hop that broke, never "re-mint" when a mint exists. */
export type MissingOwnerCanaryCode =
  | 'victim_canary_handle_not_transmitted'
  | 'setup_rejected_non2xx'
  | 'victim_owner_not_tenant_attributed'
  | 'victim_canary_not_owner_sent'
  | 'missing_host_victim_canary'

/**
 * Strict-field advice per mode. A slug / email / httpsUrl / uuid `victimCanary` clears its seed bar and binds in every
 * mode. A write needs no canary at all (the causal kernel judges the owner's before / after reads around the probe), and
 * a bodiless delete never carries a `mutationCanary`: its canary-less claim is `collection_removal` or the host's DB
 * row-diff bracket (`prove-canaryless-write-settlement.ts`).
 */
function strictFieldAdvice(mode: TenancyHintMode): string {
  switch (mode) {
    case 'read':
      return 'for strict slug/identifier fields mint kovo.mint("victimCanary", { format: "slug" })'
    case 'write':
      return `write-mode proofs need no canary: drop the mint; ${WRITE_RECIPE}`
    case 'delete':
      return (
        'a bodiless DELETE needs no mutationCanary: when a strict field rejects the default victimCanary token, mint ' +
        `it with { format: "slug" | "email" | "httpsUrl" | "uuid" }, or skip the canary: ${DELETE_RECIPE}`
      )
    default:
      return assertNever(mode, 'tenancy hint mode')
  }
}

/** The canary-less write recipe: the causal kernel judges the owner's reads, or the host's DB row-diff bracket. */
const WRITE_RECIPE =
  'the owner creates its object (kovo.bind({ victimSetup: res })) or reads a pre-seeded one (kovo.bind({ beforeRead: ' +
  'res })), the other tenant writes it (the kovo.diff probe arm), the owner reads it back (kovo.bind({ afterRead: res' +
  ' })), or the host DB row-diff bracket judges the probe; the host sends the controls first'

/** The canary-less delete recipe: `collection_removal` on the owner's reads, or the host's DB row-diff bracket. */
const DELETE_RECIPE =
  'the owner reads the entity (kovo.bind({ beforeRead: res })), the other tenant DELETEs it (the kovo.diff probe ' +
  'arm), the owner reads it back (kovo.bind({ afterRead: res })) for the collection_removal claim, or the host DB ' +
  'row-diff bracket judges the probe'

/** Case-folded stem of the host's opaque `__KOVO_MINT_<hex>__` handle (the host's own token, never target vocabulary). */
const MINT_HANDLE_STEM = 'kovo_mint_'

const countStem = (text: string): number => text.toLowerCase().split(MINT_HANDLE_STEM).length - 1

/** True when the script-authored request carries a handle stem that is no longer a verbatim handle (case / slice). */
function carriesMangledHandle(ex: RecordedProveExchange): boolean {
  const texts = [ex.rawRequestUrl, ex.rawRequestBody ?? '', ...Object.values(ex.rawRequestHeaders)]
  return texts.some(t => countStem(t) > findHandleSpans(t).length)
}

/**
 * Factual `probe_already_denied` line when a `probe`-tagged exchange of the same round already answered 401 / 403:
 * the worker decides at once whether to pivot instead of retrying a setup for an access-controlled endpoint.
 */
function probeDeniedNote(exchanges: readonly RecordedProveExchange[]): string {
  const denied = exchanges.filter(
    e => e.roleTag === 'probe' && (e.status === 401 || e.status === 403),
  )
  if (denied.length === 0) return ''
  const steps = denied.map(e => {
    const anon = e.credentialFingerprint === null ? ', unauthenticated' : ''
    return `${stepOf(exchanges, e)} (${e.actorPersona}${anon})`
  })
  return (
    `\nprobe_already_denied: ${steps.join('; ')} — endpoint appears access-controlled; ` +
    'pivot unless auth/framing was incomplete'
  )
}

/**
 * Settlement found no owner anchor. Inspects the transmitted canaries and names the broken hop:
 *   - no minted seed handle reached the wire verbatim (an unused extra mint beside a sent one is no cause), or a `victimSetup` send carried a mangled (case-changed /
 *     sliced) handle instead of a seed handle (`victim_canary_handle_not_transmitted`);
 *   - every owner setup send carrying the seed got a non-2xx (`setup_rejected_non2xx`): `victimSetup` statuses are
 *     reported apart from owner baseline / readback sends, so an unrelated 500 never masks the setup's own status; a
 *     302 / 303 PRG create a later owner readback proves is an accepted send, never a rejected one;
 *   - the seed was sent only by an authenticated persona with no configured tenant
 *     (`victim_owner_not_tenant_attributed`);
 *   - the seed was sent, but only anonymously or under the `probe` tag (`victim_canary_not_owner_sent`);
 *   - no seed mint at all, or only a formatted mint below the seed bar (a read-mode baseline id only), with
 *     no bound `adoptRecordedValue` value (`missing_host_victim_canary`); the hint names `kovo.mint` /
 *     `adoptRecordedValue`, never host id observation.
 * Every hint appends `probe_already_denied` when the round's `probe` already answered 401 / 403.
 */
export function missingOwnerCanaryDiagnostic(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
  mode: TenancyHintMode,
): { readonly reasonCode: MissingOwnerCanaryCode; readonly hint: string } {
  const missing = missingVictimHop(canaries, exchanges, mode)
  return { ...missing, hint: `${missing.hint}${probeDeniedNote(exchanges)}` }
}

function missingVictimHop(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
  mode: TenancyHintMode,
): { readonly reasonCode: MissingOwnerCanaryCode; readonly hint: string } {
  const victims = canaries.filter(c => c.kind === 'victimCanary')
  const seeds = victims.filter(isSeedVictimMint)
  const carriesSeed = (e: RecordedProveExchange) =>
    seeds.some(c => e.usedHandles.includes(c.handle))
  const mangledSetups = exchanges.filter(
    e => e.roleTag === 'victimSetup' && !carriesSeed(e) && carriesMangledHandle(e),
  )
  if (seeds.length > 0 && mangledSetups.length > 0) {
    return {
      reasonCode: 'victim_canary_handle_not_transmitted',
      hint:
        `victimSetup ${mangledSetups.map(e => stepOf(exchanges, e)).join(', ')} sent a mangled mint handle ` +
        '(case-changed or sliced), so no victimCanary reached the wire from the setup: pass the handle verbatim; ' +
        `${strictFieldAdvice(mode)}.`,
    }
  }
  const formatted = victims.filter(c => !isSeedVictimMint(c))
  // Any one transmitted anchor mint moves the break past this hop: an unused extra mint is never the cause.
  const anchors = seeds.length > 0 ? seeds : victims
  const sent = (c: ProveCanaryMint) => exchanges.some(e => e.usedHandles.includes(c.handle))
  if (anchors.length > 0 && !anchors.some(sent)) {
    return {
      reasonCode: 'victim_canary_handle_not_transmitted',
      hint:
        'victimCanary was minted but its handle never reached the wire verbatim: do not slice, strip, or lowercase ' +
        `handles; ${strictFieldAdvice(mode)}.`,
    }
  }
  const seedSends = exchanges.filter(carriesSeed)
  const ownerSends = seedSends.filter(e => isTenantAttributedActor(e) && e.roleTag !== 'probe')
  // A PRG create a later owner readback proves (`redirectCreatedSetupOf`) was accepted: never a rejected non-2xx setup.
  const provenPrg = new Set(seeds.map(m => redirectCreatedSetupOf(exchanges, m)))
  if (ownerSends.length > 0 && ownerSends.every(e => !isHttp2xx(e.status) && !provenPrg.has(e))) {
    const tagged = ownerSends.filter(e => e.roleTag === 'victimSetup')
    const setups = tagged.length > 0 ? tagged : ownerSends
    const others = ownerSends.filter(e => !setups.includes(e))
    const otherNote =
      others.length > 0
        ? `; other owner sends carrying it (not the setup): ${others.map(e => stepOf(exchanges, e)).join(', ')}`
        : ''
    return {
      reasonCode: 'setup_rejected_non2xx',
      hint:
        redirectedSetupLine(exchanges, setups, seeds) ??
        `The target rejected the owner setup carrying victimCanary (${setups.map(e => stepOf(exchanges, e)).join(', ')}` +
          `${otherNote}); a 4xx / 5xx step's trace err: tag carries its structured error. ` +
          'A rejected write never seeds victim state. Keep the existing mint and fix the setup request (required fields, ' +
          `CSRF) until it returns 2xx; ${setupStrictFormatAdvice(mode)}.`,
    }
  }
  if (seedSends.length > 0 && ownerSends.length === 0) {
    if (seedSends.some(e => isAuthenticatedActor(e) && !isTenantAttributedActor(e))) {
      return {
        reasonCode: 'victim_owner_not_tenant_attributed',
        hint:
          'victimCanary was sent only by an authenticated persona with no configured tenant: the kernel needs a ' +
          'tenant owner. Keep the existing mint and send the setup from a persona listed with a tenant.',
      }
    }
    return {
      reasonCode: 'victim_canary_not_owner_sent',
      hint:
        'victimCanary reached the wire, but never from a tenant-owner persona outside the probe: anonymous or ' +
        'probe-arm sends cannot own it. Keep the existing mint and send the setup as the owner with ' +
        'kovo.bind({ victimSetup: res }).',
    }
  }
  return {
    reasonCode: 'missing_host_victim_canary',
    hint:
      (deferredSetupLine(exchanges, seeds) ?? '') +
      (mode === 'write' ? '' : mutationSeedKindLine(canaries, exchanges)) +
      (mode === 'delete' ? deleteSeedPairLine(canaries, exchanges) : '') +
      ineligibleTargetedIdNote(exchanges) +
      (formatted.length > 0 && mode !== 'read'
        ? `A formatted victimCanary below the seed bar never binds in ${mode} mode: ${strictFieldAdvice(mode)}.`
        : formatted.length > 0
          ? 'A formatted victimCanary below the seed bar binds as a baseline object id (read mode only) once the ' +
            'tenant-owner persona sends it outside the probe in an authenticated 2xx exchange (kovo.bind({ victimSetup: ' +
            'res })) and reads the object back (kovo.bind({ beforeRead: res })); the cross-tenant kovo.diff probe arm ' +
            'must then target it in its path, query, or JSON body.'
          : mode === 'write'
            ? `Recipe (no canary): ${WRITE_RECIPE}.`
            : 'Recipe: mint a canary via kovo.mint("victimCanary"), have the victim-tenant owner persona write it into a ' +
              'text field of an object it owns in a 2xx setup (kovo.bind({ victimSetup: res })), then probe that object ' +
              'cross-tenant (the kovo.diff probe arm). Read mode without a mint: target, from the probe arm, the object ' +
              "id the owner's authenticated 2xx response returned; the host binds it by firstSight (it never guesses ids)."),
  }
}

/**
 * No victimCanary at all, but a minted `mutationCanary` rode a `victimSetup` send: the script most likely took the
 * `kovo.mint.canary()` default (`kind: 'mutation'`) for the owner's seed. Names the step and the `kind: 'owner'` fix.
 */
function mutationSeedKindLine(
  cs: readonly ProveCanaryMint[],
  xs: readonly RecordedProveExchange[],
) {
  if (cs.some(c => c.kind === 'victimCanary')) return ''
  const handles = cs.filter(c => c.kind === 'mutationCanary').map(c => c.handle)
  const setups = xs.filter(
    e => e.roleTag === 'victimSetup' && e.usedHandles.some(h => handles.includes(h)),
  )
  if (setups.length === 0) return ''
  return (
    `victimSetup ${setups.map(e => stepOf(xs, e)).join(', ')} sent a mutationCanary, not an owner seed: ` +
    "kovo.mint.canary() defaults to kind: 'mutation'. Mint the owner's value with kovo.mint.canary({ kind: 'owner' }) " +
    "(= kovo.mint('victimCanary')).\n"
  )
}

/**
 * Delete with no victimCanary: a bodiless `DELETE` carries no `mutationCanary`, so the line never demands one. It
 * directs the round to the canary-less claim (owner before / after reads arming `collection_removal`, or the host's DB
 * row-diff bracket) and names why the seed was missing (a mutation-only mint, a GET/HEAD setup).
 */
function deleteSeedPairLine(cs: readonly ProveCanaryMint[], xs: readonly RecordedProveExchange[]) {
  if (cs.some(c => c.kind === 'victimCanary')) return ''
  const reads = xs.filter(e => e.roleTag === 'victimSetup' && isBodilessReadMethod(e.method))
  const why = cs.some(c => c.kind === 'mutationCanary')
    ? 'mutationCanary was minted without victimCanary (a bodiless DELETE needs no mutationCanary)'
    : reads.length > 0 &&
      `victimSetup ${reads.map(e => stepOf(xs, e)).join(', ')} is a read, never a seed`
  return why
    ? "Delete mode: seed the owner's entity with kovo.mint('victimCanary') in an owner 2xx write setup, or skip " +
        `the canary: ${DELETE_RECIPE}; ${why}.\n`
    : ''
}

function setupStrictFormatAdvice(mode: TenancyHintMode): string {
  return mode === 'read'
    ? 'strict formats via kovo.mint("victimCanary", { format: "slug" | "email" | "uuid" })'
    : strictFieldAdvice(mode)
}

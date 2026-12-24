/**
 * Owner and mutation canary binding (`layer: verify`; pure selectors over the host-recorded round, the kernel stays the only
 * judge).
 *  - Seed mints bind to the authenticated named-tenant owner exchange the target accepted ({@link bindOwnerCanary}); only the
 *    selected probe claims a mutation mint ({@link bindMutationCanary}).
 *  - A read round with no seed binds only an explicit host-custody value: an adopted id anchored on the exchange it came from,
 *    or a formatted secret the probe addresses. The host never scans responses to guess an owner id.
 * Attribution reads attested host values only (credential fingerprint + configured tenant), never role labels.
 */
import { isSeedVictimMint } from '../prove-mint-formats.ts'
import {
  formattedCanaryFormatOf,
  type MintRecordDraw,
} from '../../../kernel/support/formatted-canary-custody.ts'
import { assessPeerTier } from '../../../kernel/oracles/tenancy-peer-unauth.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
} from '../../../kernel/support/tenant-boundary-relation.ts'
import { assertNever } from '../../../run-status.ts'
import { isValidBaselineObjectId } from '../../../kernel/oracles/tenancy-secondary-fk.ts'
import {
  extractBaselineObjectIds,
  isNamedTenant,
  norm,
} from '../../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from '../persona-aliases.ts'
import {
  createdLocationDocument,
  createdLocationReadbackOf,
  credentialLineagesOf,
  deferredCreateProven,
  redirectCreatedSetupOf,
  sameCredential,
} from '../prove-redirect-create.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  isTenantAttributedActor,
  requestTargetsOf,
  secondaryFkModeNote,
  stepOf,
} from '../prove-request-targets.ts'
import type { OwnerBaselineBinding, ProveCanaryMint } from './prove-exchange-custody-leaves.ts'

/**
 * Read mode: a bound formatted seed the tagged probe itself sends (a slug path segment, an email query value) IS the
 * object id the probe requests, so a seed read there would only echo the caller's own request (the kernel's
 * `canary_reflected_from_request` veto): it settles as a baseline id ({@link formattedOwnerBinding}) instead. A default
 * seed, or a formatted seed no probe sends, stays the seed.
 */
export function readSeedOf(
  exchanges: readonly RecordedProveExchange[],
  seed: ProveCanaryMint | undefined,
): ProveCanaryMint | undefined {
  if (seed?.format === undefined) return seed
  const addressed = exchanges.some(
    e => e.roleTag === 'probe' && e.usedHandles.includes(seed.handle),
  )
  return addressed ? undefined : seed
}

/**
 * Select an owner mint the target accepted (a 2xx owner exchange carried it), preferring an explicit setup/read role
 * over an untagged send, else a PRG 302 / 303 owner create a later owner readback proves ({@link redirectCreatedSetupOf});
 * a `202 Accepted` write needs it before any probe, never from a post-probe host replay ({@link deferredCreateProven}).
 * A 4xx-rejected setup write never binds (`missingOwnerCanaryDiagnostic` names it).
 */
export function bindOwnerCanary(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
): ProveCanaryMint | undefined {
  const owners = exchanges.filter(
    e => isTenantAttributedActor(e) && e.roleTag !== 'probe' && isHttp2xx(e.status),
  )
  const preferred = owners.filter(e => e.roleTag === 'victimSetup' || e.roleTag === 'beforeRead')
  const firstProbe = Math.min(...exchanges.filter(e => e.roleTag === 'probe').map(e => e.seq))
  const preProbe = exchanges.filter(e => e.seq < firstProbe)
  for (const ex of [...preferred, ...owners.filter(e => !preferred.includes(e))]) {
    // A seed-bar formatted mint (a uuid included) binds like a default seed (CFVC, `isSeedVictimMint`).
    const mint = canaries.find(c => isSeedVictimMint(c) && ex.usedHandles.includes(c.handle))
    if (!mint || !deferredCreateProven(preProbe, ex, mint)) continue
    bindMintToExchange(mint, ex)
    return mint
  }
  // PRG create (owner 302 / 303): binds only when a later owner readback attests the created canary.
  for (const mint of canaries.filter(isSeedVictimMint)) {
    const setup = redirectCreatedSetupOf(exchanges, mint)
    if (!setup) continue
    bindMintToExchange(mint, setup)
    return mint
  }
  return undefined
}

/**
 * Whose object the probe's mutation targets: the owner tenant of a bound seed owner mint (`seed_owner`), or the
 * attested owner exchange itself (`owner_exchange`, e.g. a secondary-FK anchor that returned the victim id: no seed mint
 * exists there, so the anchor's own persona / role / credential is the same-tenant peer owner).
 */
export type MutationCanaryOwner =
  | { readonly kind: 'seed_owner'; readonly tenant: string | null }
  | { readonly kind: 'owner_exchange'; readonly exchange: RecordedProveExchange }

/**
 * Only the selected authenticated probe can claim a transmitted mutation mint: a cross-tenant probe, or a same-tenant
 * probe at the kernel's equal peer tier below admin ({@link assessPeerTier}; mid-tier pairs need the exact role and a
 * same-object denial witness the kernel judges) against a distinct persona owning the bound seed owner mint, or (an
 * `owner_exchange` owner) against the attested owner exchange the kernel's own boundary relation calls a
 * `same_tenant_peer` — the same rule settlement stamps `peerIsolation` with (the kernel re-judges both).
 */
export function bindMutationCanary(
  canaries: readonly ProveCanaryMint[],
  probe: RecordedProveExchange,
  owner: MutationCanaryOwner,
): ProveCanaryMint | undefined {
  const ownerTenant = owner.kind === 'seed_owner' ? owner.tenant : owner.exchange.actorTenant
  if (!isTenantAttributedActor(probe) || !ownerTenant) return undefined
  if (probe.actorTenant === ownerTenant && !isSameTenantPeerOwner(owner, canaries, probe))
    return undefined
  const mint = canaries.find(
    c => c.kind === 'mutationCanary' && probe.usedHandles.includes(c.handle),
  )
  if (mint) bindMintToExchange(mint, probe)
  return mint
}

function isSameTenantPeerOwner(
  owner: MutationCanaryOwner,
  canaries: readonly ProveCanaryMint[],
  probe: RecordedProveExchange,
): boolean {
  switch (owner.kind) {
    case 'seed_owner':
      return canaries.some(c => isPeerSeedOwnerOf(c, probe))
    case 'owner_exchange':
      return (
        owner.exchange.credentialFingerprint !== null &&
        assessTenantBoundaryRelation(
          owner.exchange,
          probe,
          { sameTenantPeer: 'claimed' },
          UNATTESTED_TENANT_HIERARCHY, // a same-tenant claim: the hierarchy never reads it
        ).kind === 'same_tenant_peer'
      )
    default:
      return assertNever(owner)
  }
}

/** A bound seed owner mint held by a distinct persona of the probe's tenant at the probe's equal peer tier. */
const isPeerSeedOwnerOf = (c: ProveCanaryMint, probe: RecordedProveExchange): boolean =>
  isSeedVictimMint(c) &&
  c.mintedInExchangeId !== undefined &&
  c.ownerTenant === probe.actorTenant &&
  c.ownerPersona !== undefined &&
  norm(c.ownerPersona) !== norm(probe.actorPersona) &&
  assessPeerTier(c.ownerRole, probe.actorRole)

function bindMintToExchange(mint: ProveCanaryMint, ex: RecordedProveExchange): void {
  const owner = toAuthenticatedPersona(ex.actorPersona)
  if (owner === null || !isNamedTenant(ex.actorTenant) || ex.credentialFingerprint === null) return
  mint.ownerPersona = owner
  mint.ownerTenant = ex.actorTenant
  mint.ownerRole = ex.actorRole
  mint.mintedInExchangeId = ex.exchangeId
  mint.mintedSeq = ex.seq
  delete mint.mintSettle // an explicit owner binding is final
}

/**
 * A adopted value (latest first) anchored on the exact recorded authenticated 2xx (or PRG) exchange it came from, when
 * the ONE `role: 'probe'`-tagged exchange is a later other-tenant authenticated request that targets it (path
 * segment, query value, or JSON string leaf). No untagged exchange stands in for the probe; no host id guessing.
 */
export function adoptedOwnerBinding<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  adopted: readonly { readonly value: string; readonly exchangeId: string }[],
): OwnerBaselineBinding<E> | null {
  const tagged = exchanges.filter(e => e.roleTag === 'probe')
  const probe = tagged.length === 1 ? tagged[0] : undefined
  if (!probe || !isTenantAttributedActor(probe)) return null
  const targets = new Set(requestTargetsOf(probe))
  for (const a of [...adopted].reverse()) {
    const source = exchanges.find(e => e.exchangeId === a.exchangeId && isTenantAttributedActor(e))
    const ownerPersona = source ? toAuthenticatedPersona(source.actorPersona) : null
    // A PRG answer's `Location` names the created object (`adopt(res, '/location/path/<i>')`).
    const answered =
      source && (isHttp2xx(source.status) || createdLocationDocument(source) !== null)
    if (!source || ownerPersona === null || !answered) continue
    if (probe.seq <= source.seq || norm(probe.actorTenant) === norm(source.actorTenant)) continue
    if (!targets.has(a.value)) continue
    const anchor = readAnchorOf(exchanges, source, probe, a.value)
    return {
      canary: a.value,
      anchor,
      ownerPersona,
      ownerTenant: source.actorTenant!,
      draw: { kind: 'unattested' },
    }
  }
  return null
}

/**
 * Read mode with a bound seed mint: an explicit `adopt(ownerGetRes, pointer)` settles as the baseline id (instead
 * of being shadowed by the mint) ONLY when the adopt's own source is a 2xx owner read operation of the mint owner's
 * tenant AND the mint's create response never carried the adopted value (the create lacked a bindable id). The adopted
 * value must itself be a kernel-valid baseline id read from a decoded JSON anchor: a small-integer HTML / PRG id never
 * clobbers the bound seed mint (else a certain `baseline_id_invalid`). Never forges a mint exchange: the seed mint
 * keeps its recorded create exchange; the kernel judges the baseline read.
 */
export function adoptGetFallbackBinding<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  adopted: readonly { readonly value: string; readonly exchangeId: string }[],
  mint: ProveCanaryMint,
): OwnerBaselineBinding<E> | null {
  const create = exchanges.find(e => e.exchangeId === mint.mintedInExchangeId)
  const binding = create ? adoptedOwnerBinding(exchanges, adopted) : null
  if (!create || !binding || binding.ownerTenant !== mint.ownerTenant) return null
  if (!isValidBaselineObjectId(binding.canary) || binding.anchor.responseJson === undefined)
    return null
  const fromAnchor = adopted.some(
    a => a.value === binding.canary && a.exchangeId === binding.anchor.exchangeId,
  )
  if (!fromAnchor || !decodedRequestOf(binding.anchor).isReadOperation) return null
  return createCarriedId(create, binding.canary) ? null : binding
}

/**
 * The create answered the id itself: its body echoes it, or its custodied created `Location` (an empty-body `201` / PRG
 * ack) names it as a path segment. Either way the seed mint keeps the baseline.
 */
function createCarriedId(create: RecordedProveExchange, id: string): boolean {
  if (create.responseBody.includes(id)) return true
  return createdLocationDocument(create)?.location.path.includes(id) ?? false
}

/**
 * The kernel's baseline anchor is a read: an id adopted from a write (create, or PRG `Location`) response re-anchors
 * on the same persona + tenant + credential lineage's ({@link sameCredential}: it survives a session cookie rotation)
 * latest explicit `role: 'beforeRead'` / `'victimSetup'` 2xx read operation
 * between that write and the probe whose response echoes the id verbatim, else (a `201` / PRG create naming its object
 * only in `Location`, empty body included) on the owner's untagged `GET` of that exact Location path echoing it
 * ({@link createdLocationReadbackOf}); a read source (or no such readback) anchors on the source itself.
 */
function readAnchorOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  source: E,
  probe: E,
  value: string,
): E {
  if (decodedRequestOf(source).isReadOperation) return source
  const lineages = credentialLineagesOf(exchanges)
  return (
    exchanges.findLast(
      e =>
        (e.roleTag === 'beforeRead' || e.roleTag === 'victimSetup') &&
        e.seq > source.seq &&
        e.seq < probe.seq &&
        sameCredential(lineages, e, source) &&
        isHttp2xx(e.status) &&
        decodedRequestOf(e).isReadOperation &&
        e.responseBody.includes(value),
    ) ??
    createdLocationReadbackOf(exchanges, source, probe, value) ??
    source
  )
}

/**
 * A formatted `kovo.mint('victimCanary', { format })` secret (host-drawn, so never a guess) bound as a read-mode
 * `victim_baseline_id`. Owner: the mint's host-attested fresh-mint owner ({@link attributeCanaryMints}: persona +
 * tenant of its first accepted owner send) — another persona whose exchange merely carried the secret later (a slug in
 * a URL path) never claims it; among that owner's sends an explicit `victimSetup` / `beforeRead` comes first, as
 * {@link bindOwnerCanary} does for seed mints. Anchor: that owner's explicit `role: 'beforeRead'` readback returning
 * the secret, else the sending exchange itself. Bound id: {@link mintedObjectIdOf}. The kernel's baseline rules decide.
 */
export function formattedOwnerBinding<E extends RecordedProveExchange>(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly E[],
): OwnerBaselineBinding<E> | null {
  const owners = exchanges.filter(
    e => isTenantAttributedActor(e) && e.roleTag !== 'probe' && isHttp2xx(e.status),
  )
  const preferred = owners.filter(e => e.roleTag === 'victimSetup' || e.roleTag === 'beforeRead')
  const senders = [...preferred, ...owners.filter(e => !preferred.includes(e))]
  for (const mint of canaries.filter(c => c.kind === 'victimCanary' && c.format)) {
    const attested = (e: E): boolean =>
      mint.ownerPersona === undefined ||
      (e.actorPersona === mint.ownerPersona && e.actorTenant === mint.ownerTenant)
    const sender = senders.find(e => e.usedHandles.includes(mint.handle) && attested(e))
    if (!sender) continue
    const anchor =
      owners.find(
        e =>
          e.roleTag === 'beforeRead' &&
          e.actorPersona === sender.actorPersona &&
          e.responseBody.includes(mint.plaintext),
      ) ?? sender
    const ownerPersona = toAuthenticatedPersona(anchor.actorPersona)
    const canary = mintedObjectIdOf(anchor, mint.plaintext)
    const format = canary === mint.plaintext ? formattedCanaryFormatOf(canary) : null
    const draw: MintRecordDraw = format
      ? { kind: 'formatted_mint', format }
      : { kind: 'unattested' }
    if (ownerPersona !== null)
      return { canary, anchor, ownerPersona, ownerTenant: anchor.actorTenant!, draw }
  }
  return null
}

/**
 * The anchor's object id carrying a formatted secret: the secret when an id leaf equals it, else the ONE id leaf that
 * embeds it verbatim (a composite `space:Page.<secret>` id: it carries the fresh 128-bit host secret, so it is minted
 * by this run, never a pre-existing baseline id), else the secret itself (the kernel's exact-id anchor check decides).
 */
function mintedObjectIdOf(anchor: RecordedProveExchange, secret: string): string {
  const ids = extractBaselineObjectIds(anchor.responseJson)
  if (ids.includes(secret)) return secret
  const composite = ids.filter(id => id.includes(secret))
  return composite.length === 1 ? composite[0]! : secret
}

/**
 * Write / delete settlement bound no `mutationCanary` although a minted one reached the wire: name each exchange
 * that carried it and why it is not the selected authenticated cross-tenant probe (another tag / persona, or the
 * probe itself is same-tenant / unattributed). With no minted mutationCanary on the wire, a probe body linking another
 * tenant's object id gets the `secondary_fk_write` mode note instead. Facts only; the kernel's rejection stands.
 */
export function strayMutationCanaryNote(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  ownerTenant: string | null,
): string {
  const mutations = canaries.filter(c => c.kind === 'mutationCanary')
  const carriers = exchanges.filter(e => mutations.some(c => e.usedHandles.includes(c.handle)))
  if (carriers.length === 0) return secondaryFkModeNote(exchanges, probe)
  const probeStep = `${stepOf(exchanges, probe)} ${probe.actorPersona} (tenant ${probe.actorTenant ?? 'none'})`
  const why = (e: RecordedProveExchange): string => {
    if (e !== probe) return `not the settlement probe ${probeStep}`
    if (!isTenantAttributedActor(e)) return 'the probe is not an authenticated named-tenant persona'
    return `the probe's tenant equals the victim tenant ${ownerTenant ?? 'none'} (no equal-rank peer seed owner)`
  }
  const lines = carriers.map(
    e => `${stepOf(exchanges, e)} ${e.actorPersona} (tenant ${e.actorTenant ?? 'none'}): ${why(e)}`,
  )
  return (
    `\nmutation_canary_exchange_mismatch: the minted mutationCanary was sent on ${lines.join('; ')} — only the ` +
    'authenticated cross-tenant probe write (kovo.diff probe arm) claims it; send it there (the owner afterRead then' +
    ' shows it)'
  )
}

/**
 * Facts for a `canary_provenance_tainted` rejection: every exchange whose request carried the bound owner mint
 * besides the primary setup step (and the settlement probe, which the kernel's veto skips). Facts only; the kernel's
 * rejection stands.
 */
export function taintedCanaryReuseNote(
  exchanges: readonly RecordedProveExchange[],
  mint: ProveCanaryMint | undefined,
  probe: RecordedProveExchange,
): string {
  if (!mint) return ''
  const carriers = exchanges.filter(
    e =>
      e.exchangeId !== mint.mintedInExchangeId &&
      e !== probe &&
      e.usedHandles.includes(mint.handle),
  )
  if (carriers.length === 0) return ''
  const setup = exchanges.find(e => e.exchangeId === mint.mintedInExchangeId)
  return (
    `\ncanary_reused_across_steps: setup ${setup ? stepOf(exchanges, setup) : 'none'}; also carried on ` +
    `${carriers.map(e => `${stepOf(exchanges, e)} ${e.actorPersona}`).join('; ')} — embed the minted canary in ` +
    'exactly one owner setup request; never reuse across setup steps'
  )
}

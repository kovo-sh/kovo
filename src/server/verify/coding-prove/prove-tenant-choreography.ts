/**
 * Host-brokered cross-tenant persona choreography for `CodingProveHost` settlement (`layer: verify`).
 *
 * Pure selectors over the host-recorded round exchanges; the confirmation kernel stays the only judge:
 *   - mint attribution: only an authenticated, named-tenant persona can claim a `victimCanary` / `mutationCanary`
 *     mint, so an anonymous exchange that sends the handle first never blanks the owner tenant (the kernel's own
 *     provenance-taint veto still judges that earlier anonymous send);
 *   - probe selection: the settlement probe is exactly the ONE exchange the script tagged `role: 'probe'` (or bound
 *     via `kovo.bind({ probe })`), judged verbatim whatever its persona. The host never picks, substitutes, or
 *     retags a probe: with no tag it rejects and lists the candidate steps; two or more tags reject as ambiguous;
 *   - seed binding: a default `kovo_tc_` seed and a seed-bar formatted `kovo.mint('victimCanary', { format })` secret
 *     (128-bit slug / email / httpsUrl or 122-bit uuid; host draw stamped on its ledger record) bind alike in read /
 *     write / delete ({@link isSeedVictimMint});
 *   - baseline owner binding (read mode, no seed mint): only explicit host-custody values bind as a
 *     `victim_baseline_id` — a script-declared `adoptRecordedValue` value anchored on the exact exchange it came from, or a
 *     formatted secret the probe itself addresses anchored on the owner exchange that sent it. The host never scans responses to guess an owner id.
 *
 * Attribution reads attested host values only (credential fingerprint + configured tenant), never role labels.
 * Owner / cross-tenant probe slots are typed {@link AuthenticatedPersona}: an unauthenticated persona id can only
 * reach them through the fail-closed `toAuthenticatedPersona` boundary, which refuses it.
 */
import type { PlantedRowRef } from './prove-db-plant-binding.ts'
import type { AuthenticatedPersona } from '../../core/ports/surface-types.ts'
import { formattedDrawOf, isSeedVictimMint, type ProveCanaryFormat } from './prove-mint-formats.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import {
  formattedCanaryFormatOf,
  type MintRecordDraw,
} from '../../kernel/support/formatted-canary-custody.ts'
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
} from '../../kernel/support/tenant-boundary-relation.ts'
import { assertNever } from '../../run-status.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import {
  baselineIdIneligibility,
  baselineIdKeyKind,
  extractBaselineObjectIds,
  isNamedTenant,
  norm,
  walkJsonBfs,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { ambiguousProbeTagOf, type AmbiguousProbeTag } from './prove-probe-tag.ts'
import {
  createdLocationDocument,
  createdLocationReadbackOf,
  deferredCreateProven,
  redirectCreatedSetupOf,
} from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isAuthenticatedActor,
  isHttp2xx,
  isTenantAttributedActor,
  requestTargetsOf,
  secondaryFkModeNote,
  stepOf,
} from './prove-request-targets.ts'

/** Role tags the host settlements consume for a non-probe slot: never listed as a probe-tag candidate. */
const HOST_SLOT_ROLE_TAGS: Readonly<Record<string, true>> = {
  victimSetup: true,
  control: true,
  privilegedControl: true,
  attackerBaseline: true,
  beforeRead: true,
  afterRead: true,
  baseline: true,
  anon: true,
}

/**
 * The canonical protocol operation identity of a recorded exchange (`POST /graphql#gql:query:<op>`,
 * `POST /x#next-action:<id>`, `METHOD /path` for REST): multiplexed endpoints never collapse distinct operations.
 */
export const proveOperationKeyOf = (ex: RecordedProveExchange): string =>
  decodedRequestOf(ex).operationKey

/**
 * An owner readback candidate: an explicit `beforeRead` / `afterRead` tag, a decoded read operation, or a Server Action
 * POST (`Next-Action` reads are opaque to the decoder); the kernel still judges the before/after state it carries.
 */
function isOwnerReadback(ex: RecordedProveExchange): boolean {
  if (ex.roleTag === 'beforeRead' || ex.roleTag === 'afterRead') return true
  const decoded = decodedRequestOf(ex)
  return decoded.isReadOperation || decoded.transport === 'next-action'
}

/** A host canary mint (`kovo.mint('victimCanary' | 'mutationCanary')`) and its host-attributed owner. */
export interface ProveCanaryMint {
  readonly handle: string
  readonly kind: 'victimCanary' | 'mutationCanary'
  readonly plaintext: string
  /** `kovo.mint('victimCanary', { format })`: self-substituting strict-field secret (no kernel seed prefix). */
  readonly format?: ProveCanaryFormat
  ownerPersona?: AuthenticatedPersona
  ownerTenant?: string
  /** The bound owner exchange's configured role (peer-tier input of `bindMutationCanary`). */
  ownerRole?: string | null
  mintedInExchangeId?: string
  mintedSeq?: number
  /** A grant seed's host-attested DB-plant row (`PlantedSeedMarker.origin` custody); the kernel's last-resort object id. */
  plantedRow?: PlantedRowRef
}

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
 * Provisionally bind owner canaries to authenticated non-probe senders whose exchange the target accepted (2xx): a
 * rejected setup write never owns a mint. Mutation mints wait for settlement's selected cross-tenant probe, so an
 * earlier setup send cannot claim them.
 */
export function attributeCanaryMints(
  canaries: readonly ProveCanaryMint[],
  usedHandles: Iterable<string>,
  sender: {
    readonly persona: string
    readonly authenticated: boolean
    readonly tenant: string | null
    readonly exchangeId: string
    readonly seq: number
    readonly roleTag?: string
    /** The exchange's response status (the host transport always records it). */
    readonly status?: number
  },
): void {
  const owner = toAuthenticatedPersona(sender.persona)
  if (!sender.authenticated || owner === null || !isNamedTenant(sender.tenant)) return
  if (sender.status !== undefined && !isHttp2xx(sender.status)) return
  const used = new Set(usedHandles)
  for (const canary of canaries) {
    if (!used.has(canary.handle) || canary.mintedInExchangeId) continue
    if (canary.kind === 'mutationCanary' || sender.roleTag === 'probe') continue
    canary.ownerPersona = owner
    canary.ownerTenant = sender.tenant
    canary.mintedInExchangeId = sender.exchangeId
    canary.mintedSeq = sender.seq
  }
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
}

/**
 * Which rule picked the owner `beforeRead` (`canary` => counted `coding_prove.before_read.canary_matched`;
 * `create_reanchored` => `coding_prove.tenancy.before_read_anchored`).
 */
export type BeforeReadBasis =
  | 'create_reanchored'
  | 'tagged'
  | 'canary'
  | 'probe_path'
  | 'latest'
  | 'none'

/**
 * The owner persona whose readbacks settle a round: the explicit `ownerPersona` (the bound mint / baseline owner),
 * else the persona of the owner tenant's latest pre-probe 2xx `role: 'victimSetup'` exchange; `null` (tenant-wide)
 * when neither exists. Attested host values only (persona id + credential + configured tenant).
 */
function readbackOwnerOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  ownerTenant: string | null,
  ownerPersona: AuthenticatedPersona | undefined,
): string | null {
  if (ownerPersona !== undefined) return ownerPersona
  const setup = exchanges.findLast(
    e =>
      e.roleTag === 'victimSetup' &&
      e.seq < probe.seq &&
      isTenantAttributedActor(e) &&
      e.actorTenant === ownerTenant &&
      isHttp2xx(e.status),
  )
  return setup?.actorPersona ?? null
}

/** The tenancy settlement modes these hints serve (`secondary_fk_write` settles through its own planner). */
export type TenancyHintMode = 'read' | 'write' | 'delete'

/**
 * Chronological owner readbacks of ONE owner persona (a second persona of the same tenant never stands in, so the
 * kernel never sees a `victim_anchor_persona_mismatch` the host introduced), with matching paths preferred and no
 * invented exchanges. A tagged `beforeRead` is the LATEST tagged pre-probe read (the state right before the probe).
 * An untagged write / delete `beforeRead` first prefers the latest earlier owner 2xx readback whose response carries
 * the bound owner canary (the object's pre-mutation state, by host custody value), before the probe-path /
 * latest-read fallbacks.
 */
export function selectOwnerReadbacks<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  probe: E,
  ownerTenant: string | null,
  victim: { readonly mode: TenancyHintMode; readonly canary: string | null },
  ownerPersona?: AuthenticatedPersona,
): { beforeRead?: E; afterRead?: E; readonly beforeReadBasis: BeforeReadBasis } {
  const owner = readbackOwnerOf(exchanges, probe, ownerTenant, ownerPersona)
  const ownerReads = exchanges.filter(
    e =>
      isTenantAttributedActor(e) &&
      e.actorTenant === ownerTenant &&
      (owner === null || e.actorPersona === owner) &&
      isOwnerReadback(e),
  )
  const before = ownerReads.filter(e => e.seq < probe.seq)
  const after = ownerReads.filter(e => e.seq > probe.seq)
  const canary = victim.mode === 'read' ? null : victim.canary
  const tagged = before.findLast(e => e.roleTag === 'beforeRead')
  const echoing = canary
    ? before.findLast(e => isHttp2xx(e.status) && e.responseBody.includes(canary))
    : undefined
  // The write / delete kernel anchor IS the `beforeRead`: a tagged non-read (create) whose response never echoed the
  // owner canary cannot carry its object id, so the owner's latest readback echoing the canary anchors instead.
  const nonEchoingCreate =
    canary !== null &&
    tagged !== undefined &&
    !decodedRequestOf(tagged).isReadOperation &&
    !tagged.responseBody.includes(canary)
  const picks: readonly [Exclude<BeforeReadBasis, 'none'>, E | undefined][] = [
    ['create_reanchored', nonEchoingCreate ? echoing : undefined],
    ['tagged', tagged],
    ['canary', echoing],
    [
      'probe_path',
      [...before].reverse().find(e => e.origin === probe.origin && e.path === probe.path),
    ],
    ['latest', before.at(-1)],
  ]
  const picked = picks.find(([, e]) => e !== undefined)
  const beforeRead = picked?.[1]
  const afterRead =
    after.find(e => e.roleTag === 'afterRead') ??
    after.find(e => e.origin === beforeRead?.origin && e.path === beforeRead.path) ??
    after.find(e => e.origin === probe.origin && e.path === probe.path) ??
    after[0]
  return {
    ...(beforeRead ? { beforeRead } : {}),
    ...(afterRead ? { afterRead } : {}),
    beforeReadBasis: picked?.[0] ?? 'none',
  }
}

const isHostSlot = (ex: RecordedProveExchange): boolean =>
  ex.roleTag !== undefined && Object.hasOwn(HOST_SLOT_ROLE_TAGS, ex.roleTag)

/**
 * The settlement probe: exactly the ONE exchange the script tagged `role: 'probe'` (`kovo.bind({ probe })` retags its
 * exchange), returned verbatim whatever its persona — the kernel judges it. The host never picks an untagged
 * exchange, never substitutes another exchange for the tagged one, and never retags. With no `probe` tag the result
 * is `missing_probe_tag` carrying the `candidate` exchanges (authenticated, never a host slot tag) the settlement can
 * list for the author; two or more `probe` tags reject with `ambiguous_probe_tag` naming the conflicting steps.
 */
export function selectSettlementProbe<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  candidate: (ex: E) => boolean,
): SettlementProbeSelection<E> {
  // Several `probe` tags fail fast (never a silent first pick): the worker re-tags exactly one decisive step.
  const ambiguous = ambiguousProbeTagOf(exchanges)
  if (ambiguous) return ambiguous
  const probe = exchanges.find(e => e.roleTag === 'probe')
  if (probe) return { kind: 'probe', probe }
  const candidates = exchanges.filter(
    e => !isHostSlot(e) && isAuthenticatedActor(e) && candidate(e),
  )
  return { kind: 'missing_probe_tag', candidates }
}

/** Settlement probe selection: the one tagged probe, a missing tag (with candidates), or {@link AmbiguousProbeTag}. */
export type SettlementProbeSelection<E> =
  | { readonly kind: 'probe'; readonly probe: E }
  | { readonly kind: 'missing_probe_tag'; readonly candidates: readonly E[] }
  | AmbiguousProbeTag

/**
 * Hint for a round with no `role: 'probe'` tag: lists each candidate step (`#n`, numbered like the rejection `trace`)
 * so the author tags exactly one; the host never picks it. `scope` names the candidates (e.g. `authenticated
 * cross-tenant`).
 */
export function missingProbeTagHint(
  exchanges: readonly RecordedProveExchange[],
  candidates: readonly RecordedProveExchange[],
  scope: string,
): string {
  const intro = 'No exchange fills the probe slot (the host never picks a settlement probe)'
  if (candidates.length === 0)
    return `${intro} and no ${scope} exchange was recorded: send one as the kovo.diff probe arm (or kovo.bind({ probe: res })).`
  const steps = candidates.map(
    e => `${stepOf(exchanges, e)} ${e.actorPersona} ${e.method} ${e.path}`,
  )
  return (
    `${intro}. ${scope} candidate steps: ${steps.join('; ')} — bind exactly ONE decisive exchange ` +
    'as the probe: the kovo.diff probe arm (or kovo.bind({ probe: res })).'
  )
}

/**
 * An explicit host-custody owner object id bound as a `victim_baseline_id` (read mode, no seed mint): a
 * adopted value or a formatted `victimCanary` secret. Never a host-guessed id.
 */
export interface OwnerBaselineBinding<E> {
  readonly canary: string
  readonly anchor: E
  readonly ownerPersona: AuthenticatedPersona
  readonly ownerTenant: string
  /** CFVC: the host draw, exactly when the bound id IS a formatted mint's secret (an adopted id attests none). */
  readonly draw: MintRecordDraw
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
 * on the same persona + credential's latest explicit `role: 'beforeRead'` / `'victimSetup'` 2xx read operation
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
  return (
    exchanges.findLast(
      e =>
        (e.roleTag === 'beforeRead' || e.roleTag === 'victimSetup') &&
        e.seq > source.seq &&
        e.seq < probe.seq &&
        e.actorPersona === source.actorPersona &&
        e.credentialFingerprint === source.credentialFingerprint &&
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
 * The kernel mint ledger: attributed host seed mints (a formatted one stamped with its host draw, which the kernel's seed
 * bar and pre-birth custody read) plus an explicit baseline-id binding. A mint whose secret IS the bound baseline id is
 * the baseline, never also a seed (the kernel prefers a seed record of the same value).
 */
export function hostMintLedgerOf<E extends RecordedProveExchange>(
  canaries: readonly ProveCanaryMint[],
  baseline: OwnerBaselineBinding<E> | null,
): HostCanaryMintRecord[] {
  const minted: HostCanaryMintRecord[] = canaries
    .filter(c => Boolean(c.ownerPersona && c.ownerTenant) && c.plaintext !== baseline?.canary)
    .map(c => {
      const draw = formattedDrawOf(c)
      return {
        canary: c.plaintext,
        ownerPersona: c.ownerPersona!,
        ownerTenant: c.ownerTenant!,
        purpose: c.kind === 'victimCanary' ? 'victim_seed' : 'attacker_mutation',
        ...(c.mintedInExchangeId ? { mintedInExchangeId: c.mintedInExchangeId } : {}),
        ...(c.mintedSeq !== undefined ? { mintedSeq: c.mintedSeq } : {}),
        ...(c.plantedRow ? { plantedRow: c.plantedRow } : {}),
        ...(draw ? { draw } : {}),
      }
    })
  if (!baseline) return minted
  return [
    ...minted,
    {
      canary: baseline.canary,
      ownerPersona: baseline.ownerPersona,
      ownerTenant: baseline.ownerTenant,
      purpose: 'victim_baseline_id',
      mintedInExchangeId: baseline.anchor.exchangeId,
      mintedSeq: baseline.anchor.seq,
      ...(baseline.draw.kind === 'unattested' ? {} : { draw: baseline.draw }),
    },
  ]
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

/** The no-anchor diagnostic lives in its own module (`prove-missing-owner-diagnostic.ts`). */
export {
  missingOwnerCanaryDiagnostic,
  type MissingOwnerCanaryCode,
} from './prove-missing-owner-diagnostic.ts'

/** Targeted-id anchor facts live beside the request-target reads they compare (`prove-request-targets.ts`). */
export { TENANCY_ANCHOR_DIAG_COUNTERS, tenancyAnchorFactsNote } from './prove-request-targets.ts'

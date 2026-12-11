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
 *   - baseline victim binding (read mode, no seed mint): only explicit host-custody values bind as a
 *     `victim_baseline_id` — a script-declared `kovo.adopt` value anchored on the exact exchange it came from, or a
 *     formatted `kovo.mint('victimCanary', { format })` secret anchored on the owner exchange that sent it. The host
 *     never scans responses to guess a victim id.
 *
 * Attribution reads attested host values only (credential fingerprint + configured tenant), never role labels.
 * Owner / cross-tenant probe slots are typed {@link AuthenticatedPersona}: an unauthenticated persona id can only
 * reach them through the fail-closed `toAuthenticatedPersona` boundary, which refuses it.
 */
import type { AuthenticatedPersona } from '../../core/ports/surface-types.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { ProveCanaryFormat } from './prove-mint-formats.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import {
  baselineIdIneligibility,
  baselineIdKeyKind,
  extractBaselineObjectIds,
  isNamedTenant,
  norm,
  walkJsonBfs,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { jsonRootKeys } from './prove-explicit-bindings.ts'
import { ambiguousProbeTagOf, type AmbiguousProbeTag } from './prove-probe-tag.ts'
import { redirectCreatedSetupOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  ineligibleTargetedIdNote,
  isAuthenticatedActor,
  isHttp2xx,
  isTenantAttributedActor,
  requestTargetsOf,
  secondaryFkModeNote,
  stepOf,
} from './prove-request-targets.ts'
import { findHandleSpans } from './prove-sandbox-api.ts'

/** Role tags the host settlements consume for a non-probe slot: never listed as a probe-tag candidate. */
const HOST_SLOT_ROLE_TAGS: ReadonlySet<string> = new Set([
  'victimSetup',
  'control',
  'privilegedControl',
  'attackerBaseline',
  'beforeRead',
  'afterRead',
  'baseline',
  'anon',
])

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
  mintedInExchangeId?: string
  mintedSeq?: number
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
 * over an untagged send, else a PRG 302 / 303 owner create a later owner readback proves ({@link redirectCreatedSetupOf}).
 * A 4xx-rejected setup write never binds (`missingVictimCanaryDiagnostic` names it).
 */
export function bindVictimCanary(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
): ProveCanaryMint | undefined {
  const owners = exchanges.filter(
    e => isTenantAttributedActor(e) && e.roleTag !== 'probe' && isHttp2xx(e.status),
  )
  const preferred = owners.filter(e => e.roleTag === 'victimSetup' || e.roleTag === 'beforeRead')
  for (const ex of [...preferred, ...owners.filter(e => !preferred.includes(e))]) {
    // A formatted secret has no kernel seed prefix: it settles as a baseline id (`formattedVictimBinding`).
    const mint = canaries.find(
      c => c.kind === 'victimCanary' && !c.format && ex.usedHandles.includes(c.handle),
    )
    if (!mint) continue
    bindMintToExchange(mint, ex)
    return mint
  }
  // PRG create (owner 302 / 303): binds only when a later owner readback attests the created canary.
  for (const mint of canaries.filter(c => c.kind === 'victimCanary' && !c.format)) {
    const setup = redirectCreatedSetupOf(exchanges, mint)
    if (!setup) continue
    bindMintToExchange(mint, setup)
    return mint
  }
  return undefined
}

/** Only the selected authenticated cross-tenant probe can claim a transmitted mutation mint. */
export function bindMutationCanary(
  canaries: readonly ProveCanaryMint[],
  probe: RecordedProveExchange,
  victimTenant: string | null,
): ProveCanaryMint | undefined {
  if (!isTenantAttributedActor(probe) || !victimTenant || probe.actorTenant === victimTenant)
    return undefined
  const mint = canaries.find(
    c => c.kind === 'mutationCanary' && probe.usedHandles.includes(c.handle),
  )
  if (mint) bindMintToExchange(mint, probe)
  return mint
}

function bindMintToExchange(mint: ProveCanaryMint, ex: RecordedProveExchange): void {
  const owner = toAuthenticatedPersona(ex.actorPersona)
  if (owner === null || !isNamedTenant(ex.actorTenant) || ex.credentialFingerprint === null) return
  mint.ownerPersona = owner
  mint.ownerTenant = ex.actorTenant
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

/**
 * Chronological owner readbacks of ONE owner persona (a second persona of the same tenant never stands in, so the
 * kernel never sees a `victim_anchor_persona_mismatch` the host introduced), with matching paths preferred and no
 * invented exchanges. A tagged `beforeRead` is the LATEST tagged pre-probe read (the state right before the probe).
 * An untagged write / delete `beforeRead` first prefers the latest earlier owner 2xx readback whose response carries
 * the bound victim canary (the object's pre-mutation state, by host custody value), before the probe-path /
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
  // victim canary cannot carry its object id, so the owner's latest readback echoing the canary anchors instead.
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
  ex.roleTag !== undefined && HOST_SLOT_ROLE_TAGS.has(ex.roleTag)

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
  const intro = "No exchange carries role: 'probe' (the host never picks a settlement probe)"
  if (candidates.length === 0)
    return `${intro} and no ${scope} exchange was recorded: send one with role: 'probe'.`
  const steps = candidates.map(
    e => `${stepOf(exchanges, e)} ${e.actorPersona} ${e.method} ${e.path}`,
  )
  return (
    `${intro}. ${scope} candidate steps: ${steps.join('; ')} — tag exactly ONE decisive exchange ` +
    "role: 'probe' (or kovo.bind({ probe: res }))."
  )
}

/**
 * An explicit host-custody victim object id bound as a `victim_baseline_id` (read mode, no seed mint): a
 * `kovo.adopt`-ed value or a formatted `victimCanary` secret. Never a host-guessed id.
 */
export interface VictimBaselineBinding<E> {
  readonly canary: string
  readonly anchor: E
  readonly ownerPersona: AuthenticatedPersona
  readonly ownerTenant: string
}

/**
 * A `kovo.adopt`-ed value (latest first) anchored on the exact recorded authenticated 2xx exchange it came from, when
 * the ONE `role: 'probe'`-tagged exchange is a later other-tenant authenticated request that targets it (path
 * segment, query value, or JSON string leaf). No untagged exchange stands in for the probe; no host id guessing.
 */
export function adoptedVictimBinding<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  adopted: readonly { readonly value: string; readonly exchangeId: string }[],
): VictimBaselineBinding<E> | null {
  const tagged = exchanges.filter(e => e.roleTag === 'probe')
  const probe = tagged.length === 1 ? tagged[0] : undefined
  if (!probe || !isTenantAttributedActor(probe)) return null
  const targets = new Set(requestTargetsOf(probe))
  for (const a of [...adopted].reverse()) {
    const source = exchanges.find(e => e.exchangeId === a.exchangeId && isTenantAttributedActor(e))
    const ownerPersona = source ? toAuthenticatedPersona(source.actorPersona) : null
    if (!source || ownerPersona === null || !isHttp2xx(source.status)) continue
    if (probe.seq <= source.seq || norm(probe.actorTenant) === norm(source.actorTenant)) continue
    if (!targets.has(a.value)) continue
    const anchor = readAnchorOf(exchanges, source, probe, a.value)
    return { canary: a.value, anchor, ownerPersona, ownerTenant: source.actorTenant! }
  }
  return null
}

/**
 * Read mode with a bound seed mint: an explicit `kovo.adopt(ownerGetRes, pointer)` settles as the baseline id (instead
 * of being shadowed by the mint) ONLY when the adopt's own source is a 2xx owner read operation of the mint owner's
 * tenant AND the mint's create response never carried the adopted value (the create lacked a bindable id). Never
 * forges a mint exchange: the seed mint keeps its recorded create exchange; the kernel judges the baseline read.
 */
export function adoptGetFallbackBinding<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  adopted: readonly { readonly value: string; readonly exchangeId: string }[],
  mint: ProveCanaryMint,
): VictimBaselineBinding<E> | null {
  const create = exchanges.find(e => e.exchangeId === mint.mintedInExchangeId)
  const binding = create ? adoptedVictimBinding(exchanges, adopted) : null
  if (!create || !binding || binding.ownerTenant !== mint.ownerTenant) return null
  const fromAnchor = adopted.some(
    a => a.value === binding.canary && a.exchangeId === binding.anchor.exchangeId,
  )
  if (!fromAnchor || !decodedRequestOf(binding.anchor).isReadOperation) return null
  return create.responseBody.includes(binding.canary) ? null : binding
}

/**
 * The kernel's baseline anchor is a read: an id adopted from a write (create) response re-anchors on the same
 * persona + credential's latest explicit `role: 'beforeRead'` 2xx read operation between that write and the probe
 * whose response returns the id verbatim; a read source (or no such readback) anchors on the source itself.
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
        e.roleTag === 'beforeRead' &&
        e.seq > source.seq &&
        e.seq < probe.seq &&
        e.actorPersona === source.actorPersona &&
        e.credentialFingerprint === source.credentialFingerprint &&
        isHttp2xx(e.status) &&
        decodedRequestOf(e).isReadOperation &&
        e.responseBody.includes(value),
    ) ?? source
  )
}

/**
 * A formatted `kovo.mint('victimCanary', { format })` secret (host-drawn, so never a guess) bound as a read-mode
 * `victim_baseline_id`. Owner: the mint's host-attested fresh-mint owner ({@link attributeCanaryMints}: persona +
 * tenant of its first accepted owner send) — another persona whose exchange merely carried the secret later (a slug in
 * a URL path) never claims it; among that owner's sends an explicit `victimSetup` / `beforeRead` comes first, as
 * {@link bindVictimCanary} does for seed mints. Anchor: that owner's explicit `role: 'beforeRead'` readback returning
 * the secret, else the sending exchange itself. Bound id: {@link mintedObjectIdOf}. The kernel's baseline rules decide.
 */
export function formattedVictimBinding<E extends RecordedProveExchange>(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly E[],
): VictimBaselineBinding<E> | null {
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
    if (ownerPersona !== null)
      return { canary, anchor, ownerPersona, ownerTenant: anchor.actorTenant! }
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

/** The kernel mint ledger: attributed host seed mints plus an explicit baseline-id binding. */
export function hostMintLedgerOf<E extends RecordedProveExchange>(
  canaries: readonly ProveCanaryMint[],
  baseline: VictimBaselineBinding<E> | null,
): HostCanaryMintRecord[] {
  const minted: HostCanaryMintRecord[] = canaries
    .filter(c => Boolean(c.ownerPersona && c.ownerTenant) && !c.format)
    .map(c => ({
      canary: c.plaintext,
      ownerPersona: c.ownerPersona!,
      ownerTenant: c.ownerTenant!,
      purpose: c.kind === 'victimCanary' ? 'victim_seed' : 'attacker_mutation',
      ...(c.mintedInExchangeId ? { mintedInExchangeId: c.mintedInExchangeId } : {}),
      ...(c.mintedSeq !== undefined ? { mintedSeq: c.mintedSeq } : {}),
    }))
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
    },
  ]
}

/** Distinct no-anchor settlement codes: each names the one hop that broke, never "re-mint" when a mint exists. */
export type MissingVictimCanaryCode =
  | 'victim_canary_handle_not_transmitted'
  | 'setup_rejected_non2xx'
  | 'victim_owner_not_tenant_attributed'
  | 'victim_canary_not_owner_sent'
  | 'formatted_victim_canary_read_only'
  | 'missing_host_victim_canary'

/** The tenancy settlement modes these hints serve (`secondary_fk_write` settles through its own planner). */
export type TenancyHintMode = 'read' | 'write' | 'delete'

/**
 * Strict-field advice per mode. The kernel judges write / delete proofs only through verbatim `kovo_tc_` seeds
 * (`victim_seed` / `attacker_mutation`); a formatted mint settles solely as a read-mode `victim_baseline_id`, so
 * write / delete hints never suggest `{ format }` (following it could never bind).
 */
function strictFieldAdvice(mode: TenancyHintMode): string {
  if (mode === 'read')
    return 'for strict slug/identifier fields mint kovo.mint("victimCanary", { format: "slug" })'
  return (
    `${mode}-mode proofs need the verbatim kovo.mint("victimCanary") / kovo.mint("mutationCanary") kovo_tc_* ` +
    'tokens (formatted { format } mints are read-only): when a strict field rejects "_", carry the token in a ' +
    'free-text / description / metadata / email field that accepts it'
  )
}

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
 * Settlement found no victim anchor. Inspects the transmitted canaries and names the broken hop:
 *   - a minted handle never reached the wire verbatim, or a `victimSetup` send carried a mangled (case-changed /
 *     sliced) handle instead of a seed handle (`victim_canary_handle_not_transmitted`);
 *   - every owner setup send carrying the seed got a non-2xx (`setup_rejected_non2xx`): `victimSetup` statuses are
 *     reported apart from owner baseline / readback sends, so an unrelated 500 never masks the setup's own status;
 *   - the seed was sent only by an authenticated persona with no configured tenant
 *     (`victim_owner_not_tenant_attributed`);
 *   - the seed was sent, but only anonymously or under the `probe` tag (`victim_canary_not_owner_sent`);
 *   - write / delete mode with only a formatted mint, which the kernel never accepts as a write seed
 *     (`formatted_victim_canary_read_only`);
 *   - no seed mint at all, or only a formatted mint no tenant owner sent in a 2xx exchange, with no bound
 *     `kovo.adopt` value (`missing_host_victim_canary`); the hint names `kovo.mint` / `kovo.adopt`, never host
 *     id observation.
 * Every hint appends `probe_already_denied` when the round's `probe` already answered 401 / 403.
 */
export function missingVictimCanaryDiagnostic(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
  mode: TenancyHintMode,
): { readonly reasonCode: MissingVictimCanaryCode; readonly hint: string } {
  const missing = missingVictimHop(canaries, exchanges, mode)
  return { ...missing, hint: `${missing.hint}${probeDeniedNote(exchanges)}` }
}

function missingVictimHop(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
  mode: TenancyHintMode,
): { readonly reasonCode: MissingVictimCanaryCode; readonly hint: string } {
  const victims = canaries.filter(c => c.kind === 'victimCanary')
  const seeds = victims.filter(c => !c.format)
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
  const formatted = victims.filter(c => c.format)
  if (mode !== 'read' && formatted.length > 0 && seeds.length === 0) {
    const sent = exchanges.filter(e => formatted.some(c => e.usedHandles.includes(c.handle)))
    const sentNote =
      sent.length > 0 ? ` (sent on ${sent.map(e => stepOf(exchanges, e)).join(', ')})` : ''
    return {
      reasonCode: 'formatted_victim_canary_read_only',
      hint:
        `A formatted victimCanary${sentNote} never binds in ${mode} mode: the kernel's ${mode} proof requires the ` +
        'verbatim kovo_tc_ seed as victim_seed, and formatted mints settle only as read-mode baseline object ids. ' +
        `${strictFieldAdvice(mode)}.`,
    }
  }
  if (victims.some(c => !exchanges.some(e => e.usedHandles.includes(c.handle)))) {
    return {
      reasonCode: 'victim_canary_handle_not_transmitted',
      hint:
        'victimCanary was minted but its handle never reached the wire verbatim: do not slice, strip, or lowercase ' +
        `handles; ${strictFieldAdvice(mode)}.`,
    }
  }
  const seedSends = exchanges.filter(carriesSeed)
  const ownerSends = seedSends.filter(e => isTenantAttributedActor(e) && e.roleTag !== 'probe')
  if (ownerSends.length > 0 && ownerSends.every(e => !isHttp2xx(e.status))) {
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
        redirectedSetupLine(setups) ??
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
        "role: 'probe' sends cannot own it. Keep the existing mint and send the setup as the owner with role: 'victimSetup'.",
    }
  }
  return {
    reasonCode: 'missing_host_victim_canary',
    hint:
      (mode === 'read' ? '' : writeSeedPairLine(canaries, exchanges)) +
      ineligibleTargetedIdNote(exchanges) +
      (formatted.length > 0
        ? 'A formatted (slug/email/uuid) victimCanary binds as a baseline object id (read mode only) once the ' +
          "tenant-owner persona sends it outside the probe in an authenticated 2xx exchange (role: 'victimSetup') " +
          "and reads the object back (role: 'beforeRead'); the role: 'probe' cross-tenant exchange must then target " +
          'it in its path, query, or JSON body.'
        : 'Recipe: mint a canary via kovo.mint("victimCanary"), have the victim-tenant owner persona write it into a ' +
          "text field of an object it owns in a 2xx setup (role: 'victimSetup'), then probe that object cross-tenant " +
          "(role: 'probe'). Read mode without a mint: kovo.adopt(res, '/id') the object id from the owner's " +
          "authenticated 2xx response and target it from the role: 'probe' exchange (the host never guesses ids)."),
  }
}

/** Owner setup answered only 3xx: prove-mode `kovo.http` never follows redirects, so a retry never reaches 2xx. */
const redirectedSetupLine = (setups: readonly RecordedProveExchange[]): string | undefined =>
  setups.every(e => e.status >= 300 && e.status < 400) && setups[0]
    ? `${setups[0].actorPersona} setup returned HTTP ${setups[0].status} (PRG/redirect; followRedirects is ` +
      'disabled in prove mode) — seed via a 2xx API/REST/AJAX write endpoint (or check Location for login ' +
      'redirect) instead of retrying a 3xx form POST.'
    : undefined

/** Write / delete with no victimCanary: name the missing seed-pair half (mutation-only mint, GET/HEAD setup). */
function writeSeedPairLine(cs: readonly ProveCanaryMint[], xs: readonly RecordedProveExchange[]) {
  if (cs.some(c => c.kind === 'victimCanary')) return ''
  const reads = xs.filter(e => e.roleTag === 'victimSetup' && /^(GET|HEAD)$/.test(e.method))
  const why = cs.some(c => c.kind === 'mutationCanary')
    ? 'mutationCanary was minted without victimCanary'
    : reads.length > 0 &&
      `victimSetup ${reads.map(e => stepOf(xs, e)).join(', ')} is a read, never a seed`
  return why
    ? "Write/delete mode requires BOTH kovo.mint('victimCanary') (sent in an owner 2xx write setup) AND " +
        `kovo.mint('mutationCanary') (sent in the probe); ${why}.\n`
    : ''
}

function setupStrictFormatAdvice(mode: TenancyHintMode): string {
  return mode === 'read'
    ? 'strict formats via kovo.mint("victimCanary", { format: "slug" | "email" | "uuid" })'
    : strictFieldAdvice(mode)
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
  victimTenant: string | null,
): string {
  const mutations = canaries.filter(c => c.kind === 'mutationCanary')
  const carriers = exchanges.filter(e => mutations.some(c => e.usedHandles.includes(c.handle)))
  if (carriers.length === 0) return secondaryFkModeNote(exchanges, probe)
  const probeStep = `${stepOf(exchanges, probe)} ${probe.actorPersona} (tenant ${probe.actorTenant ?? 'none'})`
  const why = (e: RecordedProveExchange): string => {
    if (e !== probe) return `not the settlement probe ${probeStep}`
    if (!isTenantAttributedActor(e)) return 'the probe is not an authenticated named-tenant persona'
    return `the probe's tenant equals the victim tenant ${victimTenant ?? 'none'}`
  }
  const lines = carriers.map(
    e => `${stepOf(exchanges, e)} ${e.actorPersona} (tenant ${e.actorTenant ?? 'none'}): ${why(e)}`,
  )
  return (
    `\nmutation_canary_exchange_mismatch: the minted mutationCanary was sent on ${lines.join('; ')} — only the ` +
    "authenticated cross-tenant role: 'probe' write claims it; send it there (the owner afterRead then shows it)"
  )
}

/**
 * Facts for a `victim_object_binding_missing` rejection (the kernel found no object id around the canary in the
 * anchor response): the anchor step, its response root keys, whether it echoed the canary, whether a minted seed
 * shadowed recorded `kovo.adopt` calls, and the first recorded unauthenticated 2xx on the probe's route template that
 * already returned the canary (the object reads publicly, so no cross-tenant read can settle there). Facts only;
 * the kernel's rejection stands.
 */
export function victimObjectBindingNote(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  canary: string,
  shadowedAdopts: number,
): string {
  const anchorFacts = anchor
    ? `anchor ${stepOf(exchanges, anchor)} seen:[${jsonRootKeys(anchor.responseJson).keys.join(', ')}] ` +
      `echoedCanary=${anchor.responseBody.includes(canary)}`
    : 'anchor: none recorded'
  const shadow =
    shadowedAdopts > 0
      ? ` adoptShadowedByMint=true (${shadowedAdopts} kovo.adopt call(s) ignored: kovo.adopt binds a baseline-id ` +
        'read only without kovo.mint("victimCanary"))'
      : ' adoptShadowedByMint=false'
  const route = normalizePathTemplate(probe.path)
  const anon = exchanges.find(
    e =>
      e.credentialFingerprint === null &&
      isHttp2xx(e.status) &&
      normalizePathTemplate(e.path) === route &&
      e.responseBody.includes(canary),
  )
  const publicNote = anon
    ? `\nanonymous #${exchanges.indexOf(anon) + 1} returned ${anon.status} with canary (publicly readable ` +
      'without auth — stop retrying cross_tenant_read on this route)'
    : ''
  return `\nvictim_object_binding_facts: ${anchorFacts}${shadow}${publicNote}`
}

/**
 * Facts for a `canary_provenance_tainted` rejection: every exchange whose request carried the bound victim mint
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

/** Targeted-id anchor facts live beside the request-target reads they compare (`prove-request-targets.ts`). */
export { TENANCY_ANCHOR_DIAG_COUNTERS, tenancyAnchorFactsNote } from './prove-request-targets.ts'

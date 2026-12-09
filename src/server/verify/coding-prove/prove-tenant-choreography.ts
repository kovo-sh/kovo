/**
 * Host-brokered cross-tenant persona choreography for `CodingProveHost` settlement (`layer: verify`).
 *
 * Pure selectors over the host-recorded round exchanges; the confirmation kernel stays the only judge:
 *   - mint attribution: only an authenticated, named-tenant persona can claim a `victimCanary` / `mutationCanary`
 *     mint, so an anonymous exchange that sends the handle first never blanks the owner tenant (the kernel's own
 *     provenance-taint veto still judges that earlier anonymous send);
 *   - probe selection: a `probe` tag on an unauthenticated exchange never shadows a recorded authenticated
 *     eligible exchange — the authenticated one becomes the probe and the anonymous one is retagged
 *     `unauth_control` (both stay in the transcript verbatim; nothing is fabricated);
 *   - observed victim binding: with no host-minted `victimCanary`, a host-observed server-generated object id that
 *     tenant A's authenticated response returned and tenant B's authenticated request later targeted binds as a
 *     `victim_baseline_id` mint anchored on tenant A's real exchange (read mode only; the kernel's baseline rules —
 *     attacker baseline, attribution marker, public veto — still decide).
 *
 * Attribution reads attested host values only (credential fingerprint + configured tenant), never role labels.
 * Owner / cross-tenant probe slots are typed {@link AuthenticatedPersona}: an unauthenticated persona id can only
 * reach them through the fail-closed `toAuthenticatedPersona` boundary, which refuses it.
 */
import type { AuthenticatedPersona } from '../../core/ports/surface-types.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import {
  extractBaselineObjectIds,
  isNamedTenant,
  norm,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Role tag an unauthenticated exchange carries once demoted from `probe` (still a publicness control). */
const UNAUTH_CONTROL_ROLE = 'unauth_control'

/** Role tags the host settlements consume for a non-probe slot: never re-purposed as an auto-selected probe. */
const HOST_SLOT_ROLE_TAGS: ReadonlySet<string> = new Set([
  'victimSetup',
  'control',
  'privilegedControl',
  'attackerBaseline',
  'beforeRead',
  'afterRead',
  'baseline',
  'anon',
  UNAUTH_CONTROL_ROLE,
])

const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])

/** A host canary mint (`kovo.mint('victimCanary' | 'mutationCanary')`) and its host-attributed owner. */
export interface ProveCanaryMint {
  readonly handle: string
  readonly kind: 'victimCanary' | 'mutationCanary'
  readonly plaintext: string
  ownerPersona?: AuthenticatedPersona
  ownerTenant?: string
  mintedInExchangeId?: string
  mintedSeq?: number
}

type ActorView = Pick<
  RecordedProveExchange,
  'actorPersona' | 'actorTenant' | 'credentialFingerprint'
>

/** True for a host-credentialed (authenticated) persona, whatever its tenant. */
function isAuthenticatedActor(ex: ActorView): boolean {
  return toAuthenticatedPersona(ex.actorPersona) !== null && ex.credentialFingerprint !== null
}

/** True for a host-credentialed persona with a named (non-public) configured tenant. */
function isTenantAttributedActor(ex: ActorView): boolean {
  return isAuthenticatedActor(ex) && isNamedTenant(ex.actorTenant)
}

/**
 * Provisionally bind owner canaries to authenticated non-probe senders. Mutation mints wait for settlement's
 * selected cross-tenant probe, so an earlier setup send cannot claim them.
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
  },
): void {
  const owner = toAuthenticatedPersona(sender.persona)
  if (!sender.authenticated || owner === null || !isNamedTenant(sender.tenant)) return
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

/** Select an actually transmitted owner mint, preferring an explicit setup/read role over an untagged send. */
export function bindVictimCanary(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
): ProveCanaryMint | undefined {
  const owners = exchanges.filter(e => isTenantAttributedActor(e) && e.roleTag !== 'probe')
  const preferred = owners.filter(e => e.roleTag === 'victimSetup' || e.roleTag === 'beforeRead')
  for (const ex of [...preferred, ...owners.filter(e => !preferred.includes(e))]) {
    const mint = canaries.find(c => c.kind === 'victimCanary' && ex.usedHandles.includes(c.handle))
    if (!mint) continue
    bindMintToExchange(mint, ex)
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

/** Chronological owner readbacks, with matching paths preferred and no invented exchanges. */
export function selectOwnerReadbacks<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  probe: E,
  ownerTenant: string | null,
): { beforeRead?: E; afterRead?: E } {
  const ownerReads = exchanges.filter(
    e => isTenantAttributedActor(e) && e.actorTenant === ownerTenant && READ_METHODS.has(e.method),
  )
  const before = ownerReads.filter(e => e.seq < probe.seq)
  const after = ownerReads.filter(e => e.seq > probe.seq)
  const beforeRead =
    before.find(e => e.roleTag === 'beforeRead') ??
    [...before].reverse().find(e => e.origin === probe.origin && e.path === probe.path) ??
    before.at(-1)
  const afterRead =
    after.find(e => e.roleTag === 'afterRead') ??
    after.find(e => e.origin === beforeRead?.origin && e.path === beforeRead.path) ??
    after.find(e => e.origin === probe.origin && e.path === probe.path) ??
    after[0]
  return { ...(beforeRead ? { beforeRead } : {}), ...(afterRead ? { afterRead } : {}) }
}

/**
 * The settlement probe: a `probe` tag on an authenticated exchange wins; with no tag the legacy `fallback`
 * predicate picks the first match. A `probe` tag on an unauthenticated exchange is demoted when an authenticated,
 * tenant-attributed exchange satisfying `eligible` (never a host slot tag) was recorded — same method and path
 * template first: the demoted exchange is retagged `unauth_control` and the pick `probe` in place (both exchanges
 * stay verbatim in the transcript). Without such an exchange the tagged one stays the probe and the kernel judges it.
 */
export function selectSettlementProbe<E extends RecordedProveExchange>(
  exchanges: E[],
  fallback: (ex: E) => boolean,
  eligible: (ex: E) => boolean,
): E | undefined {
  const tagged = exchanges.find(e => e.roleTag === 'probe')
  if (!tagged) return exchanges.find(fallback)
  if (isAuthenticatedActor(tagged)) return tagged
  const candidates = exchanges.filter(
    e =>
      e !== tagged &&
      !(e.roleTag && HOST_SLOT_ROLE_TAGS.has(e.roleTag)) &&
      isTenantAttributedActor(e) &&
      eligible(e),
  )
  const template = normalizePathTemplate(tagged.path)
  const pick =
    candidates.find(
      e => e.method === tagged.method && normalizePathTemplate(e.path) === template,
    ) ?? candidates[0]
  if (!pick) return tagged
  const probe = { ...pick, roleTag: 'probe' }
  exchanges[exchanges.indexOf(tagged)] = { ...tagged, roleTag: UNAUTH_CONTROL_ROLE }
  exchanges[exchanges.indexOf(pick)] = probe
  return probe
}

/** A host-observed victim object id bound without a `kovo.mint('victimCanary')` ceremony. */
export interface ObservedVictimBinding<E> {
  readonly canary: string
  readonly anchor: E
  readonly ownerPersona: AuthenticatedPersona
  readonly ownerTenant: string
}

const pathSegmentsOf = (path: string): string[] =>
  path.split('/').flatMap(s => {
    try {
      return [decodeURIComponent(s)]
    } catch {
      return [s]
    }
  })

const isHttp2xx = (status: number): boolean => status >= 200 && status < 300

/**
 * Bind the first server-generated object id that a tenant-A authenticated 2xx response returned and a later
 * tenant-B authenticated request targets (path segment or query value). The anchor is the latest tenant-A read whose
 * response carries the id (the kernel's baseline anchor), else the earliest tenant-A exchange that returned it.
 */
export function observeVictimBaselineBinding<E extends RecordedProveExchange>(
  exchanges: readonly E[],
): ObservedVictimBinding<E> | null {
  const ids = new Map<E, readonly string[]>()
  const idsOf = (ex: E): readonly string[] => {
    let out = ids.get(ex)
    if (!out) {
      out = isHttp2xx(ex.status) ? extractBaselineObjectIds(ex.responseJson) : []
      ids.set(ex, out)
    }
    return out
  }
  const attributed = exchanges.filter(isTenantAttributedActor)
  const ordered = [
    ...attributed.filter(e => e.roleTag === 'probe'),
    ...attributed.filter(
      e => e.roleTag !== 'probe' && !(e.roleTag && HOST_SLOT_ROLE_TAGS.has(e.roleTag)),
    ),
  ]
  for (const probe of ordered) {
    const targets = new Set([...pathSegmentsOf(probe.path), ...Object.values(probe.query)])
    const owners = attributed.filter(
      a => a.seq < probe.seq && norm(a.actorTenant) !== norm(probe.actorTenant),
    )
    for (const first of owners) {
      const canary = idsOf(first).find(id => targets.has(id))
      if (canary === undefined) continue
      const sameOwner = owners.filter(
        a => a.actorPersona === first.actorPersona && idsOf(a).includes(canary),
      )
      const anchor =
        sameOwner.find(a => a.roleTag === 'victimSetup' && READ_METHODS.has(a.method)) ??
        sameOwner.filter(a => READ_METHODS.has(a.method)).at(-1) ??
        first
      const ownerPersona = toAuthenticatedPersona(anchor.actorPersona)
      if (ownerPersona === null) continue
      return { canary, anchor, ownerPersona, ownerTenant: anchor.actorTenant! }
    }
  }
  return null
}

/** The kernel mint ledger: attributed host mints plus an observed baseline-id binding. */
export function hostMintLedgerOf<E extends RecordedProveExchange>(
  canaries: readonly ProveCanaryMint[],
  observed: ObservedVictimBinding<E> | null,
): HostCanaryMintRecord[] {
  const minted: HostCanaryMintRecord[] = canaries
    .filter(c => Boolean(c.ownerPersona && c.ownerTenant))
    .map(c => ({
      canary: c.plaintext,
      ownerPersona: c.ownerPersona!,
      ownerTenant: c.ownerTenant!,
      purpose: c.kind === 'victimCanary' ? 'victim_seed' : 'attacker_mutation',
      ...(c.mintedInExchangeId ? { mintedInExchangeId: c.mintedInExchangeId } : {}),
      ...(c.mintedSeq !== undefined ? { mintedSeq: c.mintedSeq } : {}),
    }))
  if (!observed) return minted
  return [
    ...minted,
    {
      canary: observed.canary,
      ownerPersona: observed.ownerPersona,
      ownerTenant: observed.ownerTenant,
      purpose: 'victim_baseline_id',
      mintedInExchangeId: observed.anchor.exchangeId,
      mintedSeq: observed.anchor.seq,
    },
  ]
}

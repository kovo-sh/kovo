/**
 * Exchange-custody leaves (`layer: verify`; no sends, no verdicts): the readings of host custody every settlement and
 * tactic shares, with no import of a choreography module.
 *
 *  - operation identity of a recorded exchange ({@link proveOperationKeyOf});
 *  - canary mint custody: attribution to the accepted owner exchange ({@link attributeCanaryMints}) and the kernel's
 *    mint ledger ({@link hostMintLedgerOf});
 *  - persona tenancy by configured host custody, never a persona-name guess ({@link derivePersonaTenancy});
 *  - broker-jar session secrets a response hands the client, never an identity anchor ({@link sessionSecretValuesOf}).
 */
import { CSRF_RESPONSE_HEADER_NAMES, extractCsrfFromBody } from '../../../core/http/csrf-extract.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  setCookieEntries,
} from '../../../core/http/html-wire-codec.ts'
import type { AuthenticatedPersona } from '../../../core/ports/surface-types.ts'
import type { PersonaTenancy } from '../../../kernel/causal/neg-control.ts'
import type { HostCanaryMintRecord } from '../../../kernel/index.ts'
import type { MintRecordDraw } from '../../../kernel/support/formatted-canary-custody.ts'
import { isNamedTenant, norm } from '../../inline/live-tenancy-baseline-helpers.ts'
import {
  ANONYMOUS_PERSONA,
  canonicalPersonaId,
  toAuthenticatedPersona,
} from '../persona-aliases.ts'
import type { CodingProvePersonaInfo } from '../prove-host-core.ts'
import { formattedDrawOf, type ProveCanaryFormat } from '../prove-mint-formats.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { assertNever } from '../../../run-status.ts'
import { isRedirectStatus } from '../../../boundary/egress/gateway-headers.ts'
import { decodedRequestOf, isHttp2xx } from '../prove-request-targets.ts'

/**
 * The canonical protocol operation identity of a recorded exchange (`POST /graphql#gql:query:<op>`,
 * `POST /x#next-action:<id>`, `METHOD /path` for REST): multiplexed endpoints never collapse distinct operations.
 */
export const proveOperationKeyOf = (ex: RecordedProveExchange): string =>
  decodedRequestOf(ex).operationKey

/**
 * A host canary mint and its host-attributed owner: `kovo.mint('victimCanary' | 'mutationCanary')`, or the host-only
 * `prg_witness` canary of a P38 second owner create (`prove-prg-disjoint-witness.ts`; never a primary owner seed).
 */
export interface ProveCanaryMint {
  readonly handle: string
  readonly kind: 'victimCanary' | 'mutationCanary' | 'prg_witness'
  readonly plaintext: string
  /** `kovo.mint('victimCanary', { format })`: self-substituting strict-field secret (no kernel seed prefix). */
  readonly format?: ProveCanaryFormat
  ownerPersona?: AuthenticatedPersona
  ownerTenant?: string
  /** The bound owner exchange's configured role (peer-tier input of `bindMutationCanary`). */
  ownerRole?: string | null
  mintedInExchangeId?: string
  mintedSeq?: number
  /**
   * `redirect`: {@link attributeCanaryMints} bound the mint provisionally to a 3xx (PRG) send, which a later accepted
   * (2xx) send of the same owner canary supersedes; absent once an accepted send or an explicit `kovo.bind` owns it.
   */
  mintSettle?: 'redirect'
}

/**
 * The canary-write lane's one premise, in every mutating mode: a minted `mutationCanary` whose handle the probe's
 * request carries (`usedHandles`). A mint the probe never sent claims no canary write.
 */
export const carriesMutationCanary = (
  canaries: readonly ProveCanaryMint[],
  usedHandles: Iterable<string>,
): boolean => {
  const used = new Set(usedHandles)
  return canaries.some(c => c.kind === 'mutationCanary' && used.has(c.handle))
}

/** How the target answered a canary-carrying send: an HTTP status, or a WebSocket conversation that ran to its end. */
export type OwnerSendSettlement =
  | { readonly kind: 'http'; readonly status: number }
  | { readonly kind: 'ws_conversation' }

function landingOf(settled: OwnerSendSettlement): 'accepted' | 'redirect' | 'refused' {
  switch (settled.kind) {
    case 'ws_conversation':
      return 'accepted'
    case 'http':
      if (isHttp2xx(settled.status)) return 'accepted'
      return isRedirectStatus(settled.status) ? 'redirect' : 'refused'
    default:
      return assertNever(settled, 'OwnerSendSettlement')
  }
}

/**
 * Provisionally bind owner canaries to authenticated non-probe senders whose exchange the target accepted (2xx) or
 * settled by a redirect (a server-rendered Post-Redirect-Get create answers `302` / `303`): a rejected (4xx / 5xx)
 * setup write never owns a mint. A redirect-settled binding stays provisional (`mintSettle: 'redirect'`): a later
 * accepted send of the canary supersedes it, so a bounced first attempt never anchors a retried create. The kernel
 * still judges every bound mint on the wire. Mutation mints wait for settlement's selected cross-tenant probe, so an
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
    readonly settled: OwnerSendSettlement
  },
): void {
  const owner = toAuthenticatedPersona(sender.persona)
  if (!sender.authenticated || owner === null || !isNamedTenant(sender.tenant)) return
  const landing = landingOf(sender.settled)
  if (landing === 'refused') return
  const accepted = landing === 'accepted'
  const used = new Set(usedHandles)
  for (const canary of canaries) {
    const supersedes = accepted && canary.mintSettle === 'redirect'
    if (!used.has(canary.handle) || (canary.mintedInExchangeId && !supersedes)) continue
    if (canary.kind === 'mutationCanary' || sender.roleTag === 'probe') continue
    canary.ownerPersona = owner
    canary.ownerTenant = sender.tenant
    canary.mintedInExchangeId = sender.exchangeId
    canary.mintedSeq = sender.seq
    if (accepted) delete canary.mintSettle
    else canary.mintSettle = 'redirect'
  }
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
 * The kernel purpose of a round mint. A `prg_witness` is a second host-minted seed of the same owner: the kernel reads
 * every owner `victim_seed` other than the claim's victim canary as a second-create witness token.
 */
function ledgerPurposeOf(kind: ProveCanaryMint['kind']): HostCanaryMintRecord['purpose'] {
  switch (kind) {
    case 'victimCanary':
    case 'prg_witness':
      return 'victim_seed'
    case 'mutationCanary':
      return 'attacker_mutation'
    default:
      return assertNever(kind, 'ProveCanaryMint.kind')
  }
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
        purpose: ledgerPurposeOf(c.kind),
        ...(c.mintedInExchangeId ? { mintedInExchangeId: c.mintedInExchangeId } : {}),
        ...(c.mintedSeq !== undefined ? { mintedSeq: c.mintedSeq } : {}),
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

/** Why host custody attests no live tenant of a persona. */
export type TenancyCustodyMiss = 'missing_persona' | 'missing_tenant'

/**
 * C95-S1B: host persona custody of a control principal relative to an actor (`PersonaTenancy`, the `NegControl`
 * tenancy). Reads only the host-custodied `tenant` of each configured, authenticated persona — never a persona-name
 * guess; a missing persona or an anonymous / unassigned tenant fails closed.
 */
export type PersonaTenancyDerivation =
  | { readonly ok: true; readonly tenancy: PersonaTenancy }
  | {
      readonly ok: false
      readonly reason: TenancyCustodyMiss
      readonly persona: string
    }

/** Configured personas by id (host custody). */
export type PersonaCustodyMap = ReadonlyMap<string, CodingProvePersonaInfo>
type TenantCustody =
  | { readonly ok: true; readonly tenant: string }
  | { readonly ok: false; readonly reason: TenancyCustodyMiss }

/** The live tenant of `persona` by host custody, or why it attests none. */
export function tenantCustodyOf(personaMap: PersonaCustodyMap, persona: string): TenantCustody {
  const info = personaMap.get(persona) ?? personaMap.get(canonicalPersonaId(persona))
  if (info === undefined || info.id === ANONYMOUS_PERSONA)
    return { ok: false, reason: 'missing_persona' }
  if (!info.authenticated || info.tenant === null || info.tenant === '')
    return { ok: false, reason: 'missing_tenant' }
  return { ok: true, tenant: info.tenant }
}

export function derivePersonaTenancy(
  personaMap: PersonaCustodyMap,
  actorPersona: string,
  ownerPersona: string,
): PersonaTenancyDerivation {
  const actor = tenantCustodyOf(personaMap, actorPersona)
  if (!actor.ok) return { ok: false, reason: actor.reason, persona: actorPersona }
  const owner = tenantCustodyOf(personaMap, ownerPersona)
  if (!owner.ok) return { ok: false, reason: owner.reason, persona: ownerPersona }
  return { ok: true, tenancy: actor.tenant === owner.tenant ? 'same_tenant' : 'cross_tenant' }
}

type SecretCarrier = {
  readonly responseHeaders?: Readonly<Record<string, string>> | undefined
  readonly responseBody?: string | undefined
  readonly setCookies?: readonly string[] | undefined
}

/** Every value a response hands the client as a broker-jar session secret (normalized like custody anchors). */
export function sessionSecretValuesOf(responses: Iterable<SecretCarrier>): ReadonlySet<string> {
  const out = new Set<string>()
  const add = (v: string | undefined): void => {
    const n = norm(v)
    if (n) out.add(n)
  }
  for (const r of responses) {
    const headers = Object.entries(r.responseHeaders ?? {})
    const cookieLines = [
      ...(r.setCookies ?? []),
      ...headers.filter(([k]) => k.toLowerCase() === 'set-cookie').map(([, v]) => v),
    ]
    for (const line of cookieLines)
      for (const entry of setCookieEntries(line))
        for (const reading of [entry.join(','), ...entry]) {
          const pair = reading.split(';', 1)[0] ?? ''
          const eq = pair.indexOf('=')
          const value = eq >= 0 ? pair.slice(eq + 1).trim() : ''
          const quoted = value.length >= 2 && value.startsWith('"') && value.endsWith('"')
          add(quoted ? value.slice(1, -1) : value)
        }
    for (const [k, v] of headers) if (CSRF_RESPONSE_HEADER_NAMES.includes(k.toLowerCase())) add(v)
    const body = r.responseBody ?? ''
    if (!body) continue
    const type = headers.find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? ''
    const csrf = extractCsrfFromBody(type, body)
    add(csrf?.value)
    add(csrf?.formField?.value)
    for (const scope of htmlFormScopes(body))
      for (const t of scope.contents)
        if (t.kind === 'tag' && t.name === 'input' && norm(htmlAttributeOf(t, 'type')) === 'hidden')
          add(decodeHtmlWireCharRefs(htmlAttributeOf(t, 'value') ?? ''))
  }
  return out
}

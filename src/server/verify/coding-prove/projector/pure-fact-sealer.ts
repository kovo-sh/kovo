/**
 * Pure fact sealer (`layer: verify`): the step between a projector's placed exchanges and the untouched kernel. It turns
 * the host's custody LEDGERS (every mint, every live premise of the round) into the custody CLAIMS one kernel input
 * makes, as a pure synchronous function of recorded facts: no `send` port, no `core`, no promise, so evaluating one
 * universal candidate can never grow or reorder the transcript the next candidate reads.
 *
 *   - `sealCanaryCustody`: the canary claims the live settlement already bound, verbatim (`bound`), else owner-anchor
 *     attribution (`attribute`: the owner canary is the mint the placed anchor's own principal owns) and the probe
 *     principal's mutation canary. A same-tenant peer claim is never inferred here: it widens what
 *     the kernel may confirm, so it stays an explicit host input;
 *   - `sealPremiseCustody`: the role premise of the probe's operation, resolved from the round's live premise ledger,
 *     and the tenant it is claimed over;
 *   - `sealRequiredCustody`: a host-built fact graph / witness input, whose required fields must be present.
 *
 * A seal only SELECTS among host records and the kernel still judges every one of them. When the records do not name
 * exactly one, it refuses before any kernel call; it never picks one of several.
 */
import type {
  HostCanaryMintRecord,
  IntraTenantRbacExchange,
  IntraTenantRolePremise,
} from '../../../kernel/index.ts'
import { decodeProtocolRequest } from '../../../protocol/operation-ir.ts'

/** Why a round's custody could not be sealed (no kernel call was made). */
export type SealRefusal =
  | { readonly code: 'missing_slot'; readonly slot: string }
  | { readonly code: 'unattributed_canary'; readonly anchorExchangeId: string }
  | {
      readonly code: 'ambiguous_canary'
      readonly claim: 'victimCanary' | 'mutationCanary'
      readonly candidates: number
    }
  | {
      readonly code: 'ambiguous_premise'
      readonly operationKey: string
      readonly candidates: number
    }

export type Sealed<C> =
  | { readonly kind: 'sealed'; readonly custody: C }
  | { readonly kind: 'refused'; readonly refusal: SealRefusal }

/** The recorded request, response and attested actor fields of a placed exchange the sealer reads. */
export type SealableExchange = Pick<
  IntraTenantRbacExchange,
  | 'exchangeId'
  | 'origin'
  | 'method'
  | 'path'
  | 'query'
  | 'requestHeaders'
  | 'requestBody'
  | 'responseBody'
  | 'actorPersona'
  | 'actorTenant'
>

/** The canary values a kernel input claims custody of. */
export interface CanaryClaims {
  readonly victimCanary: string
  readonly mutationCanary?: string
}

/**
 * Where the canary claims come from: the mints the live settlement bound to their exchanges (`bound`, never re-inferred:
 * a round whose owner minted twice still names the one it bound), or the ledger alone (`attribute`).
 */
export type CanaryClaimSource =
  | ({ readonly kind: 'bound' } & CanaryClaims)
  | { readonly kind: 'attribute' }

const missingSlot = (slot: string) =>
  ({ kind: 'refused', refusal: { code: 'missing_slot', slot } }) as const

/** The mints an exchange's own attested principal owns. */
const ownedBy = (ex: SealableExchange) => (m: HostCanaryMintRecord) =>
  m.ownerPersona === (ex.actorPersona ?? '') && m.ownerTenant === (ex.actorTenant ?? '')

const requestCarries = (ex: SealableExchange, canary: string): boolean => {
  const body =
    typeof ex.requestBody === 'string' ? ex.requestBody : JSON.stringify(ex.requestBody ?? '')
  return [ex.path, ...Object.values(ex.query ?? {}), body].some(text => text.includes(canary))
}

const distinctCanaries = (mints: readonly HostCanaryMintRecord[]): ReadonlySet<string> =>
  new Set(mints.map(m => m.canary))

/**
 * The mints of the ONE canary value a principal's records name. Several values are told apart only by host-recorded
 * wire facts, each `evidence` test in turn; `null` when no test leaves exactly one value.
 */
function soleCanary(
  mints: readonly HostCanaryMintRecord[],
  evidence: readonly ((m: HostCanaryMintRecord) => boolean)[],
): readonly HostCanaryMintRecord[] | null {
  if (distinctCanaries(mints).size === 1) return mints
  for (const test of evidence) {
    const hits = mints.filter(test)
    if (distinctCanaries(hits).size === 1) return hits
  }
  return null
}

/** Seal the round's canary claims: the ones the settlement bound, else the mint ledger's attribution. */
export function sealCanaryCustody<
  H extends {
    readonly hostMintLedger: readonly HostCanaryMintRecord[]
    readonly canaryClaims: CanaryClaimSource
  },
>(
  { canaryClaims, ...host }: H,
  anchor: { readonly slot: string; readonly exchange: SealableExchange | undefined },
  probe: SealableExchange | undefined,
): Sealed<Omit<H, 'canaryClaims'> & CanaryClaims> {
  if (canaryClaims.kind === 'bound') {
    const { victimCanary, mutationCanary } = canaryClaims
    const claims = { victimCanary, ...(mutationCanary === undefined ? {} : { mutationCanary }) }
    return { kind: 'sealed', custody: { ...host, ...claims } }
  }
  if (probe === undefined) return missingSlot('probeExchange')
  const owner = anchor.exchange
  if (owner === undefined) return missingSlot(anchor.slot)
  // A `grant_seed` record is custody and handle-veto context only: the kernel never binds a claim to it.
  const owned = host.hostMintLedger.filter(
    m => m.purpose !== 'attacker_mutation' && m.purpose !== 'grant_seed' && ownedBy(owner)(m),
  )
  if (owned.length === 0)
    return {
      kind: 'refused',
      refusal: { code: 'unattributed_canary', anchorExchangeId: owner.exchangeId },
    }
  const victim = soleCanary(owned, [
    m => m.mintedInExchangeId === owner.exchangeId,
    m => m.canary !== '' && (owner.responseBody ?? '').includes(m.canary),
  ])
  if (victim === null)
    return {
      kind: 'refused',
      refusal: {
        code: 'ambiguous_canary',
        claim: 'victimCanary',
        candidates: distinctCanaries(owned).size,
      },
    }
  const mutations = host.hostMintLedger.filter(
    m => m.purpose === 'attacker_mutation' && ownedBy(probe)(m),
  )
  const mutation =
    mutations.length === 0
      ? []
      : soleCanary(mutations, [m => m.canary !== '' && requestCarries(probe, m.canary)])
  if (mutation === null)
    return {
      kind: 'refused',
      refusal: {
        code: 'ambiguous_canary',
        claim: 'mutationCanary',
        candidates: distinctCanaries(mutations).size,
      },
    }
  return {
    kind: 'sealed',
    custody: {
      ...host,
      victimCanary: victim[0]!.canary,
      ...(mutation[0] ? { mutationCanary: mutation[0].canary } : {}),
    },
  }
}

/** The premise claim the sealer derives; the host supplies every premise its live ledger verified. */
export interface PremiseClaims {
  readonly premise?: IntraTenantRolePremise
  readonly targetTenant?: string
}

/**
 * Resolve the round's live premise ledger for the probe. A ledger holding one premise hands it to the kernel as is (the
 * kernel judges its operation binding); several are resolved by the probe's decoded protocol operation. An empty ledger
 * seals no premise claim, which the kernel rejects.
 */
export function sealPremiseCustody<
  H extends { readonly premiseLedger: readonly IntraTenantRolePremise[] },
>(host: H, probe: SealableExchange | undefined): Sealed<Omit<H, 'premiseLedger'> & PremiseClaims> {
  if (probe === undefined) return missingSlot('probeExchange')
  const { premiseLedger, ...custody } = host
  if (premiseLedger.length === 0) return { kind: 'sealed', custody }
  const { operationKey } = decodeProtocolRequest({
    origin: probe.origin,
    method: probe.method,
    path: probe.path,
    ...(probe.query ? { query: probe.query } : {}),
    ...(probe.requestHeaders ? { headers: probe.requestHeaders } : {}),
    body: probe.requestBody,
  })
  const hits =
    premiseLedger.length === 1
      ? premiseLedger
      : premiseLedger.filter(p => p.operationKey === operationKey)
  const [premise] = hits
  if (premise === undefined || hits.length > 1)
    return {
      kind: 'refused',
      refusal: { code: 'ambiguous_premise', operationKey, candidates: hits.length },
    }
  return {
    kind: 'sealed',
    custody: {
      ...custody,
      premise,
      ...(probe.actorTenant !== null ? { targetTenant: probe.actorTenant } : {}),
    },
  }
}

/** Seal host-built custody whose `required` fields must all be present (the first absent one is named). */
export function sealRequiredCustody<C extends object>(
  custody: C,
  required: readonly string[],
): Sealed<C> {
  const fields = custody as Readonly<Record<string, unknown>>
  const missing = required.find(key => fields[key] === undefined || fields[key] === null)
  return missing === undefined ? { kind: 'sealed', custody } : missingSlot(missing)
}

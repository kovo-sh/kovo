/**
 * Oracle availability verdict over a typed run capability manifest (`layer: kernel`, c85 W0-CAP). Pure leaf: only
 * type imports from kernel `k0` (`oracle-spec.ts`), no I/O. Persona pairings are witnessed by an actual persona pair
 * satisfying the same predicate the route's persona preamble binds (never a tenant-count threshold), OOB carrier
 * availability is set membership in `oobCarriers` (never a parallel boolean), and the verdict is a closed union of
 * typed keys (never prose). The host-fact projection into the manifest stays in `verify/coding-prove/`.
 *
 * The closed unions below redeclare the registry's verify-layer unions (`PersonaPairing`, `ProveMintKind`,
 * `ProveSettlementKind`, `ProveOobCarrier`, `ProveBrowserBinding['kind']`) so the kernel imports no verify module: a
 * registry spec or host fact carrying a member missing here is a compile error at the caller, and an unknown member
 * reaching an exhaustive switch at runtime throws (fails closed).
 */
import type { V8OracleFamilyId } from '../../oracle-spec.ts'

/** Persona pairing a persona preamble binds (verify `PersonaPairing`). */
export type CapabilityPersonaPairing =
  | 'cross_tenant'
  | 'same_tenant'
  | 'same_tenant_principals'
  | 'distinct_principals'
  | 'any'

/** OOB canary carrier the run's broker can mint (verify `ProveOobCarrier`, `MINT_CONTRACT.oobCarriers`). */
export type CapabilityOobCarrier =
  | 'live'
  | 'json'
  | 'inert'
  | 'imds'
  | 'internal'
  | 'https'
  | 'internal_https'
  | 'internal_tcp'
  | 'redirect'

/** The run's browser binding kind (verify `ProveBrowserBinding['kind']`). */
export type CapabilityBrowserKind = 'bound' | 'unavailable'

/** Dialect premise mint kind (verify `ProveMintKind`). */
export type CapabilityMintKind =
  | 'oobCanary'
  | 'victimCanary'
  | 'mutationCanary'
  | 'mathChallenge'
  | 'booleanPair'
  | 'fsSentinel'
  | 'fsSnapshot'
  | 'blindExecChallenge'
  | 'corsCanaryOrigin'
  | 'redirectCanary'
  | 'archiveEntryCanary'
  | 'timingDose'

/** Host settlement a route is evaluated by (verify `ProveSettlementKind`). */
export type CapabilitySettlementKind =
  | 'tenancy'
  | 'intra_tenant_rbac'
  | 'query_differential'
  | 'compute_expr'
  | 'file_boundary'
  | 'auth_state_machine'
  | 'header_contract'
  | 'missing_authentication'
  | 'signed_url_upload_policy'
  | 'egress_exfil'
  | 'protocol_state'
  | 'timing_dose'
  | 'blind_exec_sentinel'
  | 'browser_exec'
  | 'field_scope_rls'
  | 'cross_account_enrollment'
  | 'terminal'

/** The registry mode fields the verdict reads (structural view of verify `OracleModeSpec`). */
export interface CapabilityModeSpec {
  readonly personas: CapabilityPersonaPairing
  readonly requiredMints: readonly CapabilityMintKind[]
}

/** The registry spec fields the verdict reads (structural view of verify `OracleSpec`). */
export type CapabilityOracleSpec =
  | {
      readonly kind: 'route'
      readonly canonicalName: string
      readonly settlement: CapabilitySettlementKind
      readonly personas: CapabilityPersonaPairing
      readonly modes: readonly CapabilityModeSpec[]
    }
  | {
      readonly kind: 'v8_family'
      readonly canonicalName: string
      readonly modes: readonly CapabilityModeSpec[]
    }

/**
 * The persona facts a pairing witness reads (ids, tenants, auth and declared privilege rank; never credentials).
 * `privilegeRank` is the persona's configured declared-role rank (higher = more privileged), a role-hierarchy fact: it
 * never orders exchanges, so it is not a host-order (completion) rank.
 */
export interface CapabilityPersonaFact {
  readonly id: string
  readonly tenant: string | null
  readonly authenticated: boolean
  readonly privilegeRank: number | null
}

/** The v8 family -> preamble pairing table `compileRegistry` binds (`V8_PERSONAS`; absent family = `any`). */
export type V8PersonaPairings = Readonly<
  Partial<Record<V8OracleFamilyId, CapabilityPersonaPairing>>
>

export interface RunCapabilityManifest {
  /** Every persona pairing some pair of this run's personas satisfies (`any` always). */
  readonly personaPairings: ReadonlySet<CapabilityPersonaPairing>
  /** Every mintable OOB carrier: `imds` / `internal` / `redirect` availability is `oobCarriers.has(carrier)`. */
  readonly oobCarriers: ReadonlySet<CapabilityOobCarrier>
  readonly browser: CapabilityBrowserKind
}

/** The missing capability a pairing names: the precondition its persona preamble throws on. */
type PersonaCapabilityKey =
  | 'distinct_tenants'
  | 'ranked_same_tenant_pair'
  | 'same_tenant_principal_pair'
  | 'distinct_principal_pair'

export type CapabilityMissingKey =
  | PersonaCapabilityKey
  | `oob_carrier_${CapabilityOobCarrier}`
  | 'browser'

export type OracleAvailability =
  | { readonly available: true }
  | { readonly available: false; readonly missing: readonly CapabilityMissingKey[] }

/** Exhaustiveness guard: reaching it at runtime is a closed-union contract violation (fails closed by throwing). */
function unreachable(value: never, union: string): never {
  throw new Error(`${union}: ${String(value)}`)
}

/** The carrier a bare `kovo.mint('oobCanary')` mints (`oobMintCarrierOf` default): an `oobCanary` premise needs it. */
const PREMISE_OOB_CARRIER: CapabilityOobCarrier = 'live'

type PersonaPair = (a: CapabilityPersonaFact, b: CapabilityPersonaFact) => boolean
/** Canonical tenant id matching kernel `entity-handle.ts` / `egress-exfil.ts` (`null` when blank). */
const canonicalTenant = (raw: string | null): string | null =>
  (raw ?? '').trim().toLowerCase() || null
/** Canonical principal id (`null` when blank, so blank or case-folded aliases never count as distinct principals). */
const canonicalId = (raw: string): string | null => raw.trim().toLowerCase() || null
const distinctId = (a: CapabilityPersonaFact, b: CapabilityPersonaFact): boolean => {
  const ia = canonicalId(a.id)
  const ib = canonicalId(b.id)
  return ia !== null && ib !== null && ia !== ib
}
const tenantBound = (p: CapabilityPersonaFact): p is CapabilityPersonaFact & { tenant: string } =>
  p.authenticated && canonicalTenant(p.tenant) !== null
const sameTenant = (a: CapabilityPersonaFact, b: CapabilityPersonaFact): boolean =>
  distinctId(a, b) && tenantBound(a) && tenantBound(b) && a.tenant === b.tenant
const declaredRank = (rank: number | null): rank is number =>
  rank !== null && Number.isInteger(rank) && rank >= 0
const hasPair = (personas: readonly CapabilityPersonaFact[], pair: PersonaPair): boolean =>
  personas.some(a => personas.some(b => pair(a, b)))

/** True iff some ordered persona pair satisfies the predicate `personaPreamble(pairing)` binds `a` / `b` with. */
function pairingWitnessed(
  pairing: CapabilityPersonaPairing,
  personas: readonly CapabilityPersonaFact[],
): boolean {
  switch (pairing) {
    case 'cross_tenant':
      return hasPair(
        personas,
        (a, b) =>
          distinctId(a, b) &&
          tenantBound(a) &&
          tenantBound(b) &&
          canonicalTenant(a.tenant) !== canonicalTenant(b.tenant),
      )
    case 'same_tenant':
      return hasPair(
        personas,
        (a, b) =>
          sameTenant(a, b) &&
          declaredRank(a.privilegeRank) &&
          declaredRank(b.privilegeRank) &&
          b.privilegeRank < a.privilegeRank,
      )
    case 'same_tenant_principals':
      return hasPair(personas, sameTenant)
    case 'distinct_principals':
      return hasPair(personas, (a, b) => distinctId(a, b) && (a.authenticated || b.authenticated))
    case 'any':
      return true
    default:
      return unreachable(pairing, 'PersonaPairing')
  }
}

const PAIRINGS: Readonly<Record<CapabilityPersonaPairing, true>> = {
  ...{ cross_tenant: true, same_tenant: true, same_tenant_principals: true },
  ...{ distinct_principals: true, any: true },
}

/** Every persona pairing some ordered pair of `personas` witnesses (`any` always), in `PAIRINGS` order. */
export function witnessedPersonaPairings(
  personas: readonly CapabilityPersonaFact[],
): readonly CapabilityPersonaPairing[] {
  return (Object.keys(PAIRINGS) as CapabilityPersonaPairing[]).filter(p =>
    pairingWitnessed(p, personas),
  )
}

function personaMissing(pairing: CapabilityPersonaPairing): PersonaCapabilityKey | null {
  switch (pairing) {
    case 'cross_tenant':
      return 'distinct_tenants'
    case 'same_tenant':
      return 'ranked_same_tenant_pair'
    case 'same_tenant_principals':
      return 'same_tenant_principal_pair'
    case 'distinct_principals':
      return 'distinct_principal_pair'
    case 'any':
      return null
    default:
      return unreachable(pairing, 'PersonaPairing')
  }
}

/** The host capability a premise mint draws on (`null`: minted host-locally on every run). */
function mintMissing(
  kind: CapabilityMintKind,
  m: RunCapabilityManifest,
): CapabilityMissingKey | null {
  switch (kind) {
    case 'oobCanary':
      return m.oobCarriers.has(PREMISE_OOB_CARRIER) ? null : `oob_carrier_${PREMISE_OOB_CARRIER}`
    case 'victimCanary':
    case 'mutationCanary':
    case 'mathChallenge':
    case 'booleanPair':
    case 'fsSentinel':
    case 'fsSnapshot':
    case 'blindExecChallenge':
    case 'corsCanaryOrigin':
    case 'redirectCanary':
    case 'archiveEntryCanary':
    case 'timingDose':
      return null
    default:
      return unreachable(kind, 'ProveMintKind')
  }
}

type SettlementCapabilityCheck = (m: RunCapabilityManifest) => CapabilityMissingKey | null
const readsRecordedOnly: SettlementCapabilityCheck = () => null
const requiresBrowser: SettlementCapabilityCheck = m => {
  switch (m.browser) {
    case 'bound':
      return null
    case 'unavailable':
      return 'browser'
    default:
      return unreachable(m.browser, 'CapabilityBrowserKind')
  }
}

/** Exhaustive capability check per route settlement kind (a new kind without an entry is a compile error). */
const SETTLEMENT_MISSING: Readonly<Record<CapabilitySettlementKind, SettlementCapabilityCheck>> = {
  tenancy: readsRecordedOnly,
  intra_tenant_rbac: readsRecordedOnly,
  query_differential: readsRecordedOnly,
  compute_expr: readsRecordedOnly,
  file_boundary: readsRecordedOnly,
  auth_state_machine: readsRecordedOnly,
  header_contract: readsRecordedOnly,
  missing_authentication: readsRecordedOnly,
  signed_url_upload_policy: readsRecordedOnly,
  egress_exfil: readsRecordedOnly,
  protocol_state: readsRecordedOnly,
  timing_dose: readsRecordedOnly,
  blind_exec_sentinel: readsRecordedOnly,
  browser_exec: requiresBrowser,
  field_scope_rls: readsRecordedOnly,
  cross_account_enrollment: readsRecordedOnly,
  terminal: readsRecordedOnly,
}

/** The host capability a route settlement drives (`null`: the settlement reads recorded exchanges only). */
function settlementMissing(
  kind: CapabilitySettlementKind,
  m: RunCapabilityManifest,
): CapabilityMissingKey | null {
  if (!Object.hasOwn(SETTLEMENT_MISSING, kind))
    throw new Error(`ProveSettlementKind: ${String(kind)}`)
  return SETTLEMENT_MISSING[kind](m)
}

/** A v8 family's preamble pairing (`compileRegistry` binds the same `V8_PERSONAS[family] ?? 'any'`). */
const v8PairingOf = (family: string, v8Personas: V8PersonaPairings): CapabilityPersonaPairing => {
  const key = family.trim().toLowerCase()
  return Object.entries(v8Personas).find(([f]) => f.trim().toLowerCase() === key)?.[1] ?? 'any'
}

const present = <T>(v: T | null): v is T => v !== null

/**
 * Whether `spec` can settle on this run: available iff its persona pairing is witnessed, its settlement's capability
 * is bound, and at least one mode's premise mints are all mintable. Otherwise `missing` lists every absent capability
 * (spec-level first, then each mode's in registry order, deduplicated), so no single unavailable mode hides another.
 * `v8Personas` is the registry's v8 pairing table (`V8_PERSONAS`), passed in as data by the non-kernel caller.
 */
export function evaluateOracleAvailability(
  spec: CapabilityOracleSpec,
  manifest: RunCapabilityManifest,
  v8Personas: V8PersonaPairings,
): OracleAvailability {
  let pairing: CapabilityPersonaPairing
  let settlement: CapabilityMissingKey | null
  switch (spec.kind) {
    case 'route':
      pairing = spec.personas
      settlement = settlementMissing(spec.settlement, manifest)
      break
    case 'v8_family':
      pairing = v8PairingOf(spec.canonicalName, v8Personas)
      settlement = null
      break
    default:
      return unreachable(spec, 'CapabilityOracleSpec')
  }
  const pairingMissing = (p: CapabilityPersonaPairing): CapabilityMissingKey | null => {
    const key = personaMissing(p)
    return key !== null && !manifest.personaPairings.has(p) ? key : null
  }
  const head = [pairingMissing(pairing), settlement].filter(present)
  const modes: readonly CapabilityModeSpec[] = spec.modes
  const modePairingMissing = (md: CapabilityModeSpec): CapabilityMissingKey | null => {
    const key = pairingMissing(md.personas)
    return md.personas === pairing ? null : key
  }
  const perMode = modes.map(md =>
    [modePairingMissing(md), ...md.requiredMints.map(k => mintMissing(k, manifest))].filter(
      present,
    ),
  )
  const modeMissing =
    perMode.length === 0 || perMode.some(ks => ks.length === 0) ? [] : perMode.flat()
  const missing = [...new Set([...head, ...modeMissing])]
  return missing.length === 0 ? { available: true } : { available: false, missing }
}

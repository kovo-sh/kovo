/**
 * Pure R3-05 restricted-field premise gate for `authority_twin_mass_assign` (`mass_assignment` class only).
 * The authority twin proves a field is writable and persisted; this gate proves it is RESTRICTED: a host-attested
 * premise bound to the exact operation + DTO path, plus host-attested writer privilege (role-dependent premises
 * need a low-privilege writer). Sync, zero-I/O, no clock/randomness/regex. Prototype pollution is exempt (its
 * proof is structural: a host-minted canary under a prototype segment).
 */
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { isObservedOperation, requestOperation } from '../support/observed-operation.ts'
import type { HostCanaryMintRecord } from './tenancy-canary.ts'
import { isValidBaselineObjectId } from './tenancy-secondary-fk.ts'
import { isNamedTenant, normStr } from './tenancy-visibility.ts'
import * as H from './protocol-state-helpers.ts'

/** Host-attested writer authority (persona vault classification), never LLM-supplied arguments. */
export interface WriterAuthority {
  readonly hostVerified: boolean
  /** Must equal the principal of both the benign control write and the probe write. */
  readonly principalId: string
  readonly privilege: 'low_priv' | 'elevated'
  readonly tenant: string | null
}

type PremiseBase = {
  readonly hostVerified: boolean
  /**
   * Operation the premise is declared for; `{x}` / `:x` template segments match exactly one plain path segment.
   * Multiplexed transports (GraphQL / JSON-RPC / Server Action / WS) also need the decoded `opId`.
   */
  readonly target: {
    readonly method: string
    readonly pathTemplate: string
    readonly opId?: string
  }
  /** DTO-relative field path; must equal the kernel's cleaned restricted write path. */
  readonly fieldPath: H.JsonPath
}
type Site = { readonly file: string; readonly line: number }

/**
 * Host-attested evidence that a field is restricted (role-independent kinds first). `capability_unlock` is RETIRED:
 * a denied-then-granted capability bracket proves the writer gained a capability, never that the written field was
 * restricted (a PIM / JIT self-activation is a legitimate grant), so the gate rejects it as a missing premise.
 */
export type RestrictedFieldPremise = PremiseBase &
  (
    | {
        readonly kind: 'schema_read_only'
        readonly declaration: 'read_only' | 'closed_input_omission'
        readonly schemaRef: string
        readonly file: string
        readonly line: number
      }
    | {
        readonly kind: 'whitebox_server_managed'
        readonly marker: 'declarative_non_editable' | 'derived_recompute'
        readonly bindSite: Site & { readonly obligationId: string }
        readonly managedSite: Site
      }
    | { readonly kind: 'cross_tenant_reference'; readonly mint: HostCanaryMintRecord }
    | {
        readonly kind: 'whitebox_declared_restriction'
        readonly file: string
        readonly line: number
        readonly restriction: string
      }
    | {
        readonly kind: 'capability_unlock'
        readonly deniedBefore: H.ProtocolExchange
        readonly grantedAfter: H.ProtocolExchange
      }
  )

export type RestrictedFieldPremiseKind = RestrictedFieldPremise['kind']

/** Optional fields merged into `AuthorityTwinMassAssignInput` (required for `mass_assignment`). */
export interface MassPremiseFields {
  readonly writerAuthority?: WriterAuthority | null
  readonly restrictedFieldPremise?: RestrictedFieldPremise | null
}

/** Premise kinds that only prove a restriction against a low-privilege writer (permit lists may branch on role). */
const ROLE_DEPENDENT: ReadonlySet<string> = new Set(['whitebox_declared_restriction'])
/** Sufficient restriction proofs; the retired `capability_unlock` kind is deliberately absent (fails closed). */
const PREMISE_KINDS: ReadonlySet<string> = new Set([
  'schema_read_only',
  'whitebox_server_managed',
  'cross_tenant_reference',
  ...ROLE_DEPENDENT,
])
const FOREIGN_MINT_PURPOSES: ReadonlySet<string> = new Set(['victim_seed', 'victim_baseline_id'])

export const MASS_PREMISE_REJECTS = {
  writer_authority_missing: [
    'host_verified_writer_authority',
    'Writer privilege is not host-attested for the writing principal.',
  ],
  restricted_premise_missing: [
    'host_verified_restricted_field_premise',
    'No host-verified premise proves the field is restricted.',
  ],
  restricted_premise_unbound: [
    'premise_bound_to_operation_and_field',
    'Restricted-field premise is for another operation or field.',
  ],
  elevated_writer_role_dependent_premise: [
    'low_priv_writer_for_role_dependent_premise',
    'Role-dependent premise needs a low-privilege writer.',
  ],
  cross_tenant_unproven: [
    'foreign_tenant_host_mint',
    'Reference value is not a host-minted foreign-tenant id.',
  ],
  twin_operation_mismatch: [
    'same_decoded_operation_twin',
    'Benign and restricted writes decode to different operations.',
  ],
} as const
export type MassPremiseCode = keyof typeof MASS_PREMISE_REJECTS

export interface MassPremiseContext {
  /** Cleaned restricted write / read paths (DTO-relative). */
  readonly wp: H.JsonPath
  readonly rp: H.JsonPath
  readonly value: H.Scalar
  /** Arms in custody order: before, benign, twin, probe, after. */
  readonly arms: readonly H.ProtocolExchange[]
}

const isParamSeg = (s: string): boolean =>
  (s.length > 2 && s.startsWith('{') && s.endsWith('}')) || (s.length > 1 && s.startsWith(':'))
/**
 * A routable value segment: never a (`%2e`-encoded) dot segment, `;` matrix suffix (`..;`), or encoded separator
 * (`%2f` / `%5c`) a proxy or router may normalize onto ANOTHER operation (R3-05 review: param-alias bypass).
 */
const plainSeg = (s: string): boolean => {
  const l = s.toLowerCase()
  if (!l || l.includes(';') || l.includes('%2f') || l.includes('%5c') || l.includes('%00'))
    return false
  const d = l.split('%2e').join('.')
  return d !== '.' && d !== '..'
}

/** Pure segment-by-segment template match (`{x}` / `:x` = one plain non-empty segment); no regex. */
export function templateMatches(template: string, path: string): boolean {
  if (typeof template !== 'string' || !template.startsWith('/') || typeof path !== 'string')
    return false
  const [ts, ps] = [H.pathSegments(template), H.pathSegments(path)]
  if (ts.length !== ps.length) return false
  return ts.every((t, i) => (isParamSeg(t) ? plainSeg(ps[i]!) : t === ps[i]))
}

type WireArm = H.ProtocolExchange & { readonly requestHeaders?: Readonly<Record<string, string>> }
/** Codec decode of an arm (route / batch parity and the settlement opId hint); identity reads `observedOp`. */
export const decodeOp = (ex: WireArm) =>
  decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.requestHeaders ?? {},
    body: ex.requestJson,
  })
/**
 * C60-S5: the observed decoded operation of an arm, shared with the readback views (multiplexed transports carry
 * `#<opId>`). `null` = unobserved, fail closed: a JSON carrier repeats a decoded key (the codec folds last-wins while a
 * first-wins server may act on the shadowed operation or field) or the codec returned a sentinel opId.
 */
export function observedOp(ex: WireArm): DecodedRequest | null {
  const d = requestOperation({
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    requestHeaders: ex.requestHeaders ?? null,
    requestBody: ex.requestJson,
  })
  return isObservedOperation(d) ? d : null
}
/** Path-addressed transports bind by template; every other transport shares a path and needs the exact `opId`. */
const PATH_BOUND: ReadonlySet<string> = new Set(['rest', 'trpc'])

const pathKey = (p: H.JsonPath): string => p.join('\u0001')

function crossTenantProven(
  p: Extract<RestrictedFieldPremise, { kind: 'cross_tenant_reference' }>,
  auth: WriterAuthority,
  ctx: MassPremiseContext,
): boolean {
  const m = p.mint
  const probe = ctx.arms[3]!
  if (!m || typeof m !== 'object' || typeof ctx.value !== 'string' || ctx.value !== m.canary)
    return false
  // Same structural id floor as the tenancy kernel: no small ints / generic words / coerced scalars.
  if (!isValidBaselineObjectId(m.canary) || !FOREIGN_MINT_PURPOSES.has(m.purpose)) return false
  const [owner, writerTenant] = [normStr(m.ownerTenant), normStr(auth.tenant)]
  if (!isNamedTenant(owner) || !isNamedTenant(writerTenant) || owner === writerTenant) return false
  const ownerPersona = normStr(m.ownerPersona)
  if (!ownerPersona || ownerPersona === normStr(auth.principalId)) return false
  const at = H.cleanStr(m.mintedInExchangeId)
  if (!at || ctx.arms.some(a => H.cleanStr(a.exchangeId) === at)) return false
  return H.finite(m.mintedSeq) && m.mintedSeq < probe.seq
}

/**
 * Restricted-field premise gate (run LAST, after the persistence twin passed): host-verified writer authority bound
 * to the writing principal, a host-verified premise bound to the probe operation and exact DTO path, writer
 * privilege compatible with the premise kind, and a self-proving check for the cross-tenant kind.
 */
export function assessMassPremise(
  input: MassPremiseFields,
  ctx: MassPremiseContext,
): MassPremiseCode | null {
  const probe = ctx.arms[3]!
  const writer = H.principal(probe)
  const auth = input.writerAuthority
  if (!auth || auth.hostVerified !== true || H.cleanStr(auth.principalId) !== writer) {
    return 'writer_authority_missing'
  }
  if (H.principal(ctx.arms[1]!) !== writer) return 'writer_authority_missing'
  if (auth.privilege !== 'low_priv' && auth.privilege !== 'elevated')
    return 'writer_authority_missing'
  const p = input.restrictedFieldPremise
  if (!p || p.hostVerified !== true || !PREMISE_KINDS.has(p.kind))
    return 'restricted_premise_missing'
  const fp = H.cleanPath(p.fieldPath)
  if (!fp || pathKey(fp) !== pathKey(ctx.wp) || fp.at(-1) !== ctx.rp.at(-1)) {
    return 'restricted_premise_unbound'
  }
  const pt = H.targetOf(probe)
  const method = H.normalizeMethod(p.target?.method)
  if (
    !pt ||
    method !== pt.method ||
    !templateMatches(H.cleanStr(p.target?.pathTemplate), pt.path)
  ) {
    return 'restricted_premise_unbound'
  }
  // The benign twin names the probe's own OBSERVED operation (shared binding primitive: codec sentinels such as
  // `gql:truncated` never bind, and transport + origin must agree), not merely an equal raw operation key.
  const req = (a: WireArm) => ({ ...a, requestBody: a.requestJson })
  if (!bindEvidence([operationRequirement(req(probe), req(ctx.arms[1]!))]).bound)
    return 'twin_operation_mismatch'
  const [op, twinOp] = [observedOp(probe), observedOp(ctx.arms[1]!)]
  if (!op || !twinOp || op.operationKey !== twinOp.operationKey) return 'twin_operation_mismatch'
  if (!PATH_BOUND.has(op.transport) && H.cleanStr(p.target?.opId) !== op.opId)
    return 'restricted_premise_unbound'
  // R3-05 review: only an explicit schema `readOnly` is role-independent; a closed-DTO omission documents the input
  // surface a role-branching permit list may widen for an elevated writer (an admin setting `role` is not an FP proof).
  const roleDependent =
    ROLE_DEPENDENT.has(p.kind) || (p.kind === 'schema_read_only' && p.declaration !== 'read_only')
  if (roleDependent && auth.privilege !== 'low_priv') {
    return 'elevated_writer_role_dependent_premise'
  }
  if (p.kind === 'cross_tenant_reference' && !crossTenantProven(p, auth, ctx))
    return 'cross_tenant_unproven'
  return null
}

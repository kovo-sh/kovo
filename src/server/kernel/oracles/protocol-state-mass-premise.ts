/**
 * Pure R3-05 restricted-field premise gate for `authority_twin_mass_assign` (`mass_assignment` class only).
 * The authority twin proves a field is writable and persisted; this gate proves it is RESTRICTED: a host-attested
 * premise bound to the exact operation + DTO path, plus host-attested writer privilege (role-dependent premises
 * need a low-privilege writer). Sync, zero-I/O, no clock/randomness/regex. Prototype pollution is exempt (its
 * proof is structural: a host-minted canary under a prototype segment).
 *
 * C60-TINY-BATCH-4: request bodies and host order are read only through sealed `EvidenceView`s
 * (`protocol_state_arms`, `legacy_host_window`): the raw wire body wins over the folded `requestJson` record, and the
 * cross-tenant mint orders before the probe only by the host-window rule (a stamped probe never orders against the
 * mint's bare completion seq: the probe may have been sent before the mint landed).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type {
  EvidenceView,
  ProtocolStateSealExchange,
  TimelineEpoch,
} from '../evidence-view/types.ts'
import type { EvidenceBindingDimension } from '../support/evidence-binding.ts'
import type { HostCanaryMintRecord } from '../support/tenancy-types.ts'
import { isValidBaselineObjectId } from './tenancy-secondary-fk.ts'
import { readOwnPrimaryId } from '../support/shared-authz-bedrock.ts'
import { isNamedTenant, normStr } from '../support/tenant-identity.ts'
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
  restricted_premise_identity_field: [
    'non_identity_field_or_foreign_tenant_host_mint',
    "The field is the record's own id; choosing it crosses no boundary without a foreign-record proof.",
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
 * (`%2f` / `%5c`) a proxy or router may normalize onto ANOTHER operation (R3-05 review: param-alias contract violation).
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

type WireArm = H.ProtocolExchange & {
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
}

const ARM_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-mass-premise' })
const OPERATION: readonly EvidenceBindingDimension[] = ['operation']

/**
 * Seals arms for their request planes only: each re-keyed `a<i>` at seq `0`, unstamped, status `0` (order and response
 * custody are irrelevant to a request decode), so every arm is admitted and only the seal reads its raw body.
 */
function sealRequests(arms: readonly WireArm[]): {
  readonly view: EvidenceView
  readonly refs: readonly (AttestedExchangeRef | null)[]
} {
  const view = sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: ARM_EPOCH,
    custody: 'legacy_host_window',
    exchanges: arms.map((a, i): ProtocolStateSealExchange => ({
      ...a,
      exchangeId: `a${i}`,
      seq: 0,
      status: 0,
      sentOrder: null,
      doneOrder: null,
    })),
  })
  const refs = arms.map((_, i) => {
    const r = view.ref(`a${i}`)
    return 'kind' in r ? null : r
  })
  return { view, refs }
}

/**
 * Codec decode of an arm's sealed raw wire request (route / batch parity and the settlement opId hint); identity reads
 * `observedOp`. Fail closed: an unobserved (lossy) body decodes the head alone and is marked a batch, so route parity
 * never credits it.
 */
export function decodeOp(ex: WireArm): DecodedRequest {
  const { view, refs } = sealRequests([ex])
  const r = refs[0] ?? null
  const raw = r ? view.rawBodyText(r, 'request') : null
  const unobserved = raw === null || ('kind' in raw && raw.suffix !== 'envelope_absent')
  const d = decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.requestHeaders ?? {},
    body: raw && !('kind' in raw) ? view.read(raw) : undefined,
  })
  return unobserved ? { ...d, isBatch: true } : d
}
/**
 * C60-S5: the observed decoded operation of an arm, shared with the readback views (multiplexed transports carry
 * `#<opId>`), decoded by the view from raw wire custody only. `null` = unobserved or contradicted, fail closed: a
 * repeated JSON / query key (the codec folds last-wins while a first-wins server may act on the shadowed operation or
 * field), a lossy body or a codec sentinel opId.
 */
export function observedOp(ex: WireArm): DecodedRequest | null {
  const { view, refs } = sealRequests([ex])
  const r = refs[0] ?? null
  const d = r ? view.decodedOperation(r) : null
  return d?.ok ? d.value : null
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
  return H.finite(m.mintedSeq) && mintPrecedes(m.mintedSeq, probe)
}

const ORDER_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-mass-premise-mint' })

/**
 * The host mint landed before the probe was sent, judged by the sealed view's host-window order: the mint is a bare
 * completion seq (unstamped), so only a wholly unstamped probe orders against it (seq-only); a stamped probe is a mixed
 * comparison and never orders (a mint that landed mid-flight referenced no existing foreign object at send time).
 */
function mintPrecedes(mintedSeq: number, probe: H.ProtocolExchange): boolean {
  const view = sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: ORDER_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [
      { exchangeId: 'mint', seq: mintedSeq, method: 'GET', pathAndQuery: '/', status: 0 },
      { ...probe, exchangeId: 'probe', status: 0 },
    ],
  })
  const [mint, prb] = [view.ref('mint'), view.ref('probe')]
  return !('kind' in mint) && !('kind' in prb) && view.order(mint, prb) === 'before'
}

const WRAPPER_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-mass-premise-wrapper' })

/**
 * The readback's decoded payload root (matching `readView`: REST JSON directly; GraphQL / tRPC unwrapped through
 * `decodeProtocolResponse`), read from the sealed wire text. A cut, repeated-key, non-JSON or unobserved-operation
 * body yields `null` (never assumed to be a bare wrapper).
 */
function readbackRoot(ex: WireArm): unknown {
  const d = observedOp(ex)
  if (!d) return null
  const view = sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: WRAPPER_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [{ ...ex, exchangeId: 'readback', seq: 0, sentOrder: null, doneOrder: null }],
  })
  const r = view.ref('readback')
  if ('kind' in r) return null
  const text = view.rawBodyText(r, 'response')
  if ('kind' in text) return null
  const rawText = view.read(text)
  const root = creditReading(parseWireJsonText(rawText))?.value
  if (root === undefined) return null
  if (d.transport === 'rest') return root
  if (d.transport !== 'graphql' && d.transport !== 'trpc') return null
  const decoded = decodeProtocolResponse(d, {
    status: view.read(view.status(r)),
    headers: ex.responseHeaders ?? {},
    body: rawText,
    json: root,
  })
  return decoded.outcome === 'ok' ? decoded.dataPayload : null
}

/**
 * Every readback payload is an object whose sole member `key` holds the record: a wrapper with no id or field of its
 * own. Read from the sealed wire text; a cut, repeated-key or non-JSON body is no wrapper.
 */
function soleWrapper(key: string, readbacks: readonly WireArm[]): boolean {
  return readbacks.every(ex => {
    const root = readbackRoot(ex)
    if (!root || typeof root !== 'object' || Array.isArray(root)) return false
    const keys = Object.keys(root)
    return keys.length === 1 && keys[0] === key
  })
}

/** The readback addresses the written resource itself or a path below it, never a parent that embeds it. */
function readsWrittenResource(probe: WireArm, readback: WireArm): boolean {
  const [w, r] = [H.targetOf(probe), H.targetOf(readback)]
  if (!w || !r) return false
  const [ws, rs] = [H.pathSegments(w.path), H.pathSegments(r.path)]
  return ws.length <= rs.length && ws.every((seg, i) => seg === rs[i])
}

/**
 * The write sets the record's own primary id: a root request field read back at the root, or inside one bare wrapper
 * (`{ data: { id } }`) served by the written resource. An id beside any outer field (`{ id, role: { id } }`), or embedded
 * in a parent of the written sub-resource, is a relation's. The key (case, `_` and `-` ignored) is judged by the kernel's
 * shared own-id reader (`id` / `_id` / `uuid`); `uid` or `object_id` can reference another record beside the own id.
 */
function isOwnRecordId({ wp, rp, arms }: MassPremiseContext): boolean {
  if (wp.length !== 1) return false
  const key = wp[0]!.trim().toLowerCase().replaceAll('_', '').replaceAll('-', '')
  if (readOwnPrimaryId({ [key]: key }) === null) return false
  if (rp.length === 1) return true
  return (
    rp.length === 2 &&
    readsWrittenResource(arms[3]!, arms[4]!) &&
    soleWrapper(rp[0]!, [arms[0]!, arms[2]!, arms[4]!])
  )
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
  // The benign twin names the probe's own OBSERVED operation (the sealed view's `operation` binding over raw wire
  // bodies: codec sentinels such as `gql:truncated` never bind, and transport + origin must agree), not merely an
  // equal raw operation key.
  const { view, refs } = sealRequests([probe, ctx.arms[1]!])
  const [pr, tr] = [refs[0] ?? null, refs[1] ?? null]
  if (!pr || !tr || 'kind' in view.bind(pr, tr, OPERATION, { baseline: null }))
    return 'twin_operation_mismatch'
  const [op, twinOp] = [observedOp(probe), observedOp(ctx.arms[1]!)]
  if (!op || !twinOp || op.operationKey !== twinOp.operationKey) return 'twin_operation_mismatch'
  if (!PATH_BOUND.has(op.transport) && H.cleanStr(p.target?.opId) !== op.opId)
    return 'restricted_premise_unbound'
  // These kinds only prove the server normally sets the field. For a record's own primary id that is no boundary: a
  // caller choosing an unused id for its own record gains nothing, so only a foreign host mint proves harm.
  const serverSet = p.kind === 'schema_read_only' || p.kind === 'whitebox_server_managed'
  if (serverSet && isOwnRecordId(ctx)) return 'restricted_premise_identity_field'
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
